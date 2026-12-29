"""Generic x64 PE static analysis and SQLite indexing engine.

Works on any Windows x64 MSVC PE binary (.exe / .dll):
  - Section headers & RVA <-> file offset mapping
  - .pdata (EXCEPTION_DIRECTORY) function table
  - MSVC x64 RTTI: TypeDescriptor, CompleteObjectLocator, ClassHierarchy,
    BaseClassDescriptor (multiple-inheritance subobject offsets), and vtables
  - ASCII & UTF-16LE string extraction
  - Fast .text scan for String Xrefs, VTable Xrefs, and direct Call/Tail-JMP Graph
"""

from __future__ import annotations

import bisect
import math
import os
import re
import sqlite3
import struct
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class Section:
    name: str
    rva: int
    vsize: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def is_exec(self) -> bool:
        return bool(self.characteristics & 0x20000000)

    @property
    def is_write(self) -> bool:
        return bool(self.characteristics & 0x80000000)


class PEImage:
    """Lightweight, zero-copy-friendly x64 PE reader."""

    def __init__(self, path: str) -> None:
        self.path = os.path.abspath(path)
        with open(self.path, "rb") as f:
            self.data = f.read()
        self.file_size = len(self.data)
        self.mtime = os.path.getmtime(self.path)
        self.sections: List[Section] = []
        self.image_base: int = 0
        self.size_of_image: int = 0
        self.pdata_rva: int = 0
        self.pdata_size: int = 0
        self._parse_headers()

    def _parse_headers(self) -> None:
        d = self.data
        if d[:2] != b"MZ":
            raise ValueError(f"Not a valid PE file (missing MZ): {self.path}")
        e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
        if d[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"Invalid PE signature: {self.path}")

        coff_off = e_lfanew + 4
        machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from(
            "<HHIIIHH", d, coff_off
        )
        if machine != 0x8664:
            raise ValueError(
                f"Only x64 PE binaries (0x8664) are supported (got 0x{machine:X})"
            )

        opt_off = coff_off + 20
        magic = struct.unpack_from("<H", d, opt_off)[0]
        if magic != 0x20B:
            raise ValueError(f"Expected PE32+ (0x20B), got 0x{magic:X}")

        self.image_base = struct.unpack_from("<Q", d, opt_off + 24)[0]
        self.size_of_image = struct.unpack_from("<I", d, opt_off + 56)[0]
        num_rva_and_sizes = struct.unpack_from("<I", d, opt_off + 108)[0]
        dd_off = opt_off + 112
        if num_rva_and_sizes > 3:
            self.pdata_rva, self.pdata_size = struct.unpack_from(
                "<II", d, dd_off + 3 * 8
            )

        sec_off = opt_off + opt_size
        for i in range(num_sections):
            off = sec_off + i * 40
            raw_name, vsize, rva, raw_size, raw_ptr, _, _, _, _, chars = (
                struct.unpack_from("<8sIIIIIIHHI", d, off)
            )
            name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            self.sections.append(
                Section(name, rva, vsize, raw_ptr, raw_size, chars)
            )

    def rva_to_offset(self, rva: int) -> Optional[int]:
        for s in self.sections:
            span = max(s.vsize, s.raw_size)
            if s.rva <= rva < s.rva + span:
                delta = rva - s.rva
                if delta < s.raw_size:
                    return s.raw_offset + delta
                return None
        return None

    def read_rva(self, rva: int, size: int) -> Optional[bytes]:
        off = self.rva_to_offset(rva)
        if off is None or off + size > self.file_size:
            return None
        return self.data[off : off + size]


def demangle_rtti_name(mangled: str) -> str:
    """Best-effort clean demangler for MSVC RTTI TypeDescriptor names."""
    s = mangled
    if s.startswith(".?AV") or s.startswith(".?AU") or s.startswith(".?AW4"):
        body = s[5:] if s.startswith(".?AW4") else s[4:]
    else:
        return s

    if body.endswith("@@"):
        body = body[:-2]

    parts: List[str] = []
    i = 0
    n = len(body)
    while i < n:
        if body[i : i + 2] == "?$":
            end_name = body.find("@", i + 2)
            if end_name == -1:
                parts.append(body[i + 2 :])
                break
            tname = body[i + 2 : end_name]
            # Find closing '@@' of this template instantiation, respecting nested '?$'
            depth = 1
            j = end_name + 1
            while j < n and depth > 0:
                if body[j : j + 2] == "?$":
                    depth += 1
                    j += 2
                elif body[j : j + 2] == "@@":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            parts.append(f"{tname}<...>")
            i = j
        else:
            nxt = body.find("@", i)
            if nxt == -1:
                seg = body[i:]
                if seg:
                    parts.append(seg)
                break
            seg = body[i:nxt]
            if seg:
                parts.append(seg)
            i = nxt + 1

    if not parts:
        return mangled
    parts.reverse()
    return "::".join(parts)


SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=OFF;
PRAGMA temp_store=MEMORY;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sections (
    name TEXT NOT NULL,
    rva INTEGER NOT NULL,
    vsize INTEGER NOT NULL,
    raw_offset INTEGER NOT NULL,
    raw_size INTEGER NOT NULL,
    characteristics INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS functions (
    begin_rva INTEGER PRIMARY KEY,
    end_rva INTEGER NOT NULL,
    size INTEGER NOT NULL,
    name TEXT,
    rtti_class TEXT,
    vtable_rva INTEGER,
    vtable_slot INTEGER
);

CREATE TABLE IF NOT EXISTS function_chunks (
    chunk_begin INTEGER PRIMARY KEY,
    chunk_end INTEGER NOT NULL,
    func_begin INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rtti_classes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mangled TEXT UNIQUE NOT NULL,
    demangled TEXT NOT NULL,
    td_rva INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rtti_bases (
    class_id INTEGER NOT NULL,
    base_mangled TEXT NOT NULL,
    base_demangled TEXT NOT NULL,
    mdisp INTEGER NOT NULL,
    pdisp INTEGER NOT NULL,
    vdisp INTEGER NOT NULL,
    attributes INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vtables (
    vtable_rva INTEGER PRIMARY KEY,
    col_rva INTEGER NOT NULL,
    class_id INTEGER NOT NULL,
    subobject_offset INTEGER NOT NULL,
    entry_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vtable_entries (
    vtable_rva INTEGER NOT NULL,
    slot INTEGER NOT NULL,
    func_rva INTEGER NOT NULL,
    PRIMARY KEY (vtable_rva, slot)
);

CREATE TABLE IF NOT EXISTS strings (
    rva INTEGER PRIMARY KEY,
    encoding TEXT NOT NULL,
    text TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS xrefs (
    from_func_rva INTEGER NOT NULL,
    instr_rva INTEGER NOT NULL,
    target_rva INTEGER NOT NULL,
    kind TEXT NOT NULL
);
"""

INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_rtti_demangled ON rtti_classes(demangled);
CREATE INDEX IF NOT EXISTS idx_rtti_bases_cls ON rtti_bases(class_id);
CREATE INDEX IF NOT EXISTS idx_rtti_bases_base ON rtti_bases(base_demangled);
CREATE INDEX IF NOT EXISTS idx_vtables_cls ON vtables(class_id);
CREATE INDEX IF NOT EXISTS idx_vtable_entries_func ON vtable_entries(func_rva);
CREATE INDEX IF NOT EXISTS idx_functions_cls ON functions(rtti_class);
CREATE INDEX IF NOT EXISTS idx_func_chunks_owner ON function_chunks(func_begin);
CREATE INDEX IF NOT EXISTS idx_strings_text ON strings(text);
CREATE INDEX IF NOT EXISTS idx_xrefs_from ON xrefs(from_func_rva, kind);
CREATE INDEX IF NOT EXISTS idx_xrefs_target ON xrefs(target_rva, kind);
"""


def _extract_pdata_functions(
    pe: PEImage,
) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int, int]]]:
    """Parse .pdata and merge UNW_FLAG_CHAININFO child chunks into their primary function.

    Returns:
      funcs: sorted list of (primary_begin_rva, contiguous_end_rva)
      chunks: sorted list of (chunk_begin, chunk_end, primary_begin_rva)
    """
    if not pe.pdata_rva or not pe.pdata_size:
        return [], []
    raw = pe.read_rva(pe.pdata_rva, pe.pdata_size)
    if not raw:
        return [], []

    entries: Dict[int, Tuple[int, int]] = {}  # begin_rva -> (end_rva, unwind_rva)
    for begin_rva, end_rva, unwind_rva in struct.iter_unpack(
        "<III", raw[: (len(raw) // 12) * 12]
    ):
        if begin_rva == 0 or end_rva <= begin_rva:
            continue
        prev = entries.get(begin_rva)
        if prev is None or end_rva > prev[0]:
            entries[begin_rva] = (end_rva, unwind_rva)

    # Resolve UNW_FLAG_CHAININFO (flags & 0x04) parent pointers
    parent_map: Dict[int, int] = {}
    for begin_rva, (_, unwind_rva) in entries.items():
        if not unwind_rva:
            continue
        hdr = pe.read_rva(unwind_rva, 4)
        if not hdr:
            continue
        flags = hdr[0] >> 3
        if not (flags & 0x04):
            continue
        code_count = hdr[2]
        aligned_codes = (code_count + 1) & ~1
        chain_off = unwind_rva + 4 + aligned_codes * 2
        chain_raw = pe.read_rva(chain_off, 12)
        if not chain_raw:
            continue
        p_begin, _, _ = struct.unpack("<III", chain_raw)
        if p_begin and p_begin != begin_rva and p_begin in entries:
            parent_map[begin_rva] = p_begin

    def _find_root(rva: int) -> int:
        cur = rva
        for _ in range(16):
            nxt = parent_map.get(cur)
            if nxt is None or nxt == cur:
                break
            cur = nxt
        return cur

    by_root: Dict[int, List[Tuple[int, int]]] = {}
    chunks: List[Tuple[int, int, int]] = []
    for begin_rva, (end_rva, _) in entries.items():
        root = _find_root(begin_rva)
        chunks.append((begin_rva, end_rva, root))
        by_root.setdefault(root, []).append((begin_rva, end_rva))

    # Compute contiguous span starting at root (merges adjacent shrink-wrapped chunks)
    funcs: List[Tuple[int, int]] = []
    for root, spans in by_root.items():
        spans.sort()
        cur_end = entries[root][0]
        for s_begin, s_end in spans:
            if s_begin <= cur_end and s_end > cur_end:
                cur_end = s_end
        funcs.append((root, cur_end))

    funcs.sort()
    chunks.sort()
    return funcs, chunks


def _extract_rtti_and_vtables(
    pe: PEImage,
) -> Tuple[
    Dict[int, Tuple[str, str]],
    Dict[int, List[Tuple[str, str, int, int, int, int]]],
    List[Tuple[int, int, int, int, List[int]]],
]:
    """Extract MSVC x64 RTTI TypeDescriptors, base classes, and vtables.

    Returns:
      td_map: td_rva -> (mangled, demangled)
      bases_by_td: td_rva -> list of (base_mangled, base_demangled, mdisp, pdisp, vdisp, attr)
      vtables: list of (vtable_rva, col_rva, td_rva, subobject_offset, [func_rvas...])
    """
    td_pat = re.compile(rb"\.\?A[VU][^\x00]{1,256}\x00")
    td_map: Dict[int, Tuple[str, str]] = {}

    for sec in pe.sections:
        if sec.is_exec or sec.raw_size == 0:
            continue
        chunk = pe.data[sec.raw_offset : sec.raw_offset + sec.raw_size]
        for m in td_pat.finditer(chunk):
            name_off = m.start()
            if name_off < 16:
                continue
            td_rva = sec.rva + name_off - 16
            mangled = m.group(0)[:-1].decode("ascii", errors="replace")
            td_map[td_rva] = (mangled, demangle_rtti_name(mangled))

    # Scan non-executable read-only sections for CompleteObjectLocator (signature == 1, pSelf == col_rva)
    col_map: Dict[int, Tuple[int, int, int]] = {}  # col_rva -> (td_rva, chd_rva, offset)
    for sec in pe.sections:
        if sec.is_exec or sec.is_write or sec.raw_size < 24:
            continue
        chunk = pe.data[sec.raw_offset : sec.raw_offset + sec.raw_size]
        n = len(chunk) - 24
        # COL is 4-byte aligned, signature == 1
        pos = 0
        while True:
            pos = chunk.find(b"\x01\x00\x00\x00", pos, n + 1)
            if pos == -1:
                break
            if (pos & 3) == 0:
                sig, offset, cd_offset, td_rva, chd_rva, pself = struct.unpack_from(
                    "<IIIIII", chunk, pos
                )
                col_rva = sec.rva + pos
                if sig == 1 and pself == col_rva and td_rva in td_map and cd_offset == 0:
                    col_map[col_rva] = (td_rva, chd_rva, offset)
            pos += 4

    # Build lookup of COL VAs (image_base + col_rva) -> col_rva
    col_va_to_rva: Dict[int, int] = {
        pe.image_base + col_rva: col_rva for col_rva in col_map
    }

    # Scan read-only sections (8-byte aligned) for pointers to COL VA; vtable starts at +8
    vtables: List[Tuple[int, int, int, int, List[int]]] = []
    seen_vtables: Set[int] = set()
    img_base = pe.image_base

    exec_ranges = [
        (s.rva, s.rva + max(s.vsize, s.raw_size))
        for s in pe.sections
        if s.is_exec
    ]

    def _is_exec(rva: int) -> bool:
        for lo, hi in exec_ranges:
            if lo <= rva < hi:
                return True
        return False

    for sec in pe.sections:
        if sec.is_exec or sec.is_write or sec.raw_size < 16:
            continue
        chunk = pe.data[sec.raw_offset : sec.raw_offset + sec.raw_size]
        aligned_len = (len(chunk) // 8) * 8
        for idx, (val,) in enumerate(struct.iter_unpack("<Q", chunk[:aligned_len])):
            col_rva = col_va_to_rva.get(val)
            if col_rva is None:
                continue
            vtable_off = (idx + 1) * 8
            vtable_rva = sec.rva + vtable_off
            if vtable_rva in seen_vtables:
                continue
            seen_vtables.add(vtable_rva)

            entries: List[int] = []
            cur = vtable_off
            while cur + 8 <= len(chunk):
                ptr = struct.unpack_from("<Q", chunk, cur)[0]
                if ptr in col_va_to_rva:
                    break
                fn_rva = ptr - img_base
                if fn_rva <= 0 or not _is_exec(fn_rva):
                    break
                entries.append(fn_rva)
                cur += 8
                if len(entries) >= 1024:
                    break

            if entries:
                td_rva, chd_rva, sub_offset = col_map[col_rva]
                vtables.append((vtable_rva, col_rva, td_rva, sub_offset, entries))

    # Parse ClassHierarchyDescriptor for each primary COL (offset == 0, or first seen)
    bases_by_td: Dict[int, List[Tuple[str, str, int, int, int, int]]] = {}
    for col_rva, (td_rva, chd_rva, sub_offset) in col_map.items():
        if td_rva in bases_by_td and sub_offset != 0:
            continue
        chd_raw = pe.read_rva(chd_rva, 16)
        if not chd_raw:
            continue
        _, _, num_bases, bca_rva = struct.unpack("<IIII", chd_raw)
        if num_bases == 0 or num_bases > 256:
            continue
        bca_raw = pe.read_rva(bca_rva, num_bases * 4)
        if not bca_raw:
            continue
        base_list: List[Tuple[str, str, int, int, int, int]] = []
        for (bcd_rva,) in struct.iter_unpack("<I", bca_raw):
            bcd_raw = pe.read_rva(bcd_rva, 28)
            if not bcd_raw:
                continue
            b_td_rva, _, mdisp, pdisp, vdisp, attrs, _ = struct.unpack(
                "<IIiiiII", bcd_raw
            )
            b_info = td_map.get(b_td_rva)
            if b_info:
                base_list.append((b_info[0], b_info[1], mdisp, pdisp, vdisp, attrs))
        if base_list:
            bases_by_td[td_rva] = base_list

    return td_map, bases_by_td, vtables


def _extract_strings(pe: PEImage, min_len: int = 5) -> Dict[int, Tuple[str, str]]:
    """Extract readable ASCII and UTF-16LE strings from non-exec read-only sections."""
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,256}\x00" % min_len)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,160}\x00\x00" % min_len)
    out: Dict[int, Tuple[str, str]] = {}

    for sec in pe.sections:
        if sec.is_exec or sec.raw_size == 0:
            continue
        # Primarily .rdata / read-only sections; skip huge pure-write data if desired
        if sec.is_write and sec.name not in (".data",):
            continue
        chunk = pe.data[sec.raw_offset : sec.raw_offset + sec.raw_size]
        for m in ascii_re.finditer(chunk):
            rva = sec.rva + m.start()
            s = m.group(0)[:-1].decode("ascii", errors="ignore")
            if not s.startswith(".?A"):  # RTTI already indexed separately
                out[rva] = ("ascii", s)
        if not sec.is_write:
            for m in utf16_re.finditer(chunk):
                rva = sec.rva + m.start()
                if rva not in out:
                    s = m.group(0)[:-2].decode("utf-16le", errors="ignore")
                    out[rva] = ("utf16", s)
    return out


def _scan_text_xrefs(
    pe: PEImage,
    chunk_begins: List[int],
    chunk_ends: List[int],
    chunk_owners: List[int],
    func_start_set: Set[int],
    string_rvas: Set[int],
    vtable_rvas: Set[int],
) -> List[Tuple[int, int, int, str]]:
    """Fast scan of executable sections for direct CALL/JMP and RIP-relative LEA xrefs."""
    xrefs: List[Tuple[int, int, int, str]] = []
    interesting_lea = string_rvas | vtable_rvas

    def _find_owner_func(rva: int) -> int:
        idx = bisect.bisect_right(chunk_begins, rva) - 1
        if idx >= 0 and rva < chunk_ends[idx]:
            return chunk_owners[idx]
        return 0

    lea_re = re.compile(
        rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4})", re.DOTALL
    )

    for sec in pe.sections:
        if not sec.is_exec or sec.raw_size == 0:
            continue
        chunk = pe.data[sec.raw_offset : sec.raw_offset + sec.raw_size]
        sec_rva = sec.rva
        n = len(chunk)

        # 1. Direct CALL (0xE8 rel32)
        pos = 0
        limit = n - 5
        while pos <= limit:
            pos = chunk.find(b"\xe8", pos)
            if pos == -1 or pos > limit:
                break
            rel = struct.unpack_from("<i", chunk, pos + 1)[0]
            instr_rva = sec_rva + pos
            target_rva = instr_rva + 5 + rel
            if target_rva in func_start_set:
                owner = _find_owner_func(instr_rva)
                if owner and owner != target_rva:
                    xrefs.append((owner, instr_rva, target_rva, "call"))
            pos += 1

        # 2. Tail JMP (0xE9 rel32) to another function entry
        pos = 0
        while pos <= limit:
            pos = chunk.find(b"\xe9", pos)
            if pos == -1 or pos > limit:
                break
            rel = struct.unpack_from("<i", chunk, pos + 1)[0]
            instr_rva = sec_rva + pos
            target_rva = instr_rva + 5 + rel
            if target_rva in func_start_set:
                owner = _find_owner_func(instr_rva)
                if owner and owner != target_rva:
                    xrefs.append((owner, instr_rva, target_rva, "tail_jmp"))
            pos += 1

        # 3. LEA reg, [rip + rel32] referencing strings or vtables
        for m in lea_re.finditer(chunk):
            rel = struct.unpack("<i", m.group(1))[0]
            instr_rva = sec_rva + m.start()
            target_rva = instr_rva + 7 + rel
            if target_rva in interesting_lea:
                owner = _find_owner_func(instr_rva)
                if owner:
                    kind = "vtable" if target_rva in vtable_rvas else "str"
                    xrefs.append((owner, instr_rva, target_rva, kind))

    return xrefs


def build_pe_index(
    pe_path: str,
    db_path: str,
    verbose: bool = True,
) -> Dict[str, int]:
    """Build (or rebuild) the complete SQLite index for a PE binary."""
    t0 = time.perf_counter()
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        p = db_path + suffix
        if os.path.exists(p):
            os.remove(p)

    pe = PEImage(pe_path)
    if verbose:
        print(
            f"[index] Loaded {os.path.basename(pe.path)} "
            f"({pe.file_size / (1024*1024):.1f} MB, ImageBase=0x{pe.image_base:X})"
        )

    funcs, chunks = _extract_pdata_functions(pe)
    chunk_begins = [c[0] for c in chunks]
    chunk_ends = [c[1] for c in chunks]
    chunk_owners = [c[2] for c in chunks]
    func_start_set = {f[0] for f in funcs}
    if verbose:
        print(
            f"[index] .pdata functions: {len(funcs):,} ({len(chunks):,} chunks) "
            f"({time.perf_counter()-t0:.1f}s)"
        )

    td_map, bases_by_td, vtables = _extract_rtti_and_vtables(pe)
    if verbose:
        print(
            f"[index] RTTI classes: {len(td_map):,}, vtables: {len(vtables):,} "
            f"({time.perf_counter()-t0:.1f}s)"
        )

    strings = _extract_strings(pe)
    if verbose:
        print(f"[index] Strings: {len(strings):,} ({time.perf_counter()-t0:.1f}s)")

    vtable_rvas = {v[0] for v in vtables}
    xrefs = _scan_text_xrefs(
        pe, chunk_begins, chunk_ends, chunk_owners, func_start_set, set(strings.keys()), vtable_rvas
    )
    if verbose:
        print(f"[index] Xrefs (call/tail/str/vtable): {len(xrefs):,} ({time.perf_counter()-t0:.1f}s)")

    # Map function -> primary RTTI owner via vtable entries (prefer offset == 0)
    func_owner: Dict[int, Tuple[str, int, int]] = {}
    for vtable_rva, _, td_rva, sub_offset, entries in sorted(
        vtables, key=lambda x: (x[3] != 0, x[0])
    ):
        cls_name = td_map[td_rva][1]
        for slot, fn_rva in enumerate(entries):
            if fn_rva not in func_owner:
                func_owner[fn_rva] = (cls_name, vtable_rva, slot)

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.executescript(SCHEMA_SQL)
    cur.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('index_complete', '0')")
    conn.commit()

    cur.executemany(
        "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
        [
            ("mode", "pe"),
            ("binary_path", pe.path),
            ("file_size", str(pe.file_size)),
            ("mtime", str(int(pe.mtime))),
            ("image_base", str(pe.image_base)),
            ("built_at", str(int(time.time()))),
        ],
    )

    cur.executemany(
        "INSERT INTO sections VALUES (?, ?, ?, ?, ?, ?)",
        [
            (s.name, s.rva, s.vsize, s.raw_offset, s.raw_size, s.characteristics)
            for s in pe.sections
        ],
    )

    # Insert RTTI classes
    td_to_id: Dict[int, int] = {}
    for td_rva, (mangled, demangled) in td_map.items():
        cur.execute(
            "INSERT OR IGNORE INTO rtti_classes(mangled, demangled, td_rva) VALUES (?, ?, ?)",
            (mangled, demangled, td_rva),
        )
    for row_id, td_rva in cur.execute("SELECT id, td_rva FROM rtti_classes"):
        td_to_id[td_rva] = row_id

    # Insert RTTI base classes
    base_rows = []
    for td_rva, blist in bases_by_td.items():
        cid = td_to_id.get(td_rva)
        if cid is None:
            continue
        for bm, bd, mdisp, pdisp, vdisp, attrs in blist:
            base_rows.append((cid, bm, bd, mdisp, pdisp, vdisp, attrs))
    cur.executemany(
        "INSERT INTO rtti_bases VALUES (?, ?, ?, ?, ?, ?, ?)", base_rows
    )

    # Insert vtables & entries
    vt_rows = []
    vte_rows = []
    for vtable_rva, col_rva, td_rva, sub_offset, entries in vtables:
        cid = td_to_id.get(td_rva)
        if cid is None:
            continue
        vt_rows.append((vtable_rva, col_rva, cid, sub_offset, len(entries)))
        for slot, fn_rva in enumerate(entries):
            vte_rows.append((vtable_rva, slot, fn_rva))
    cur.executemany("INSERT OR IGNORE INTO vtables VALUES (?, ?, ?, ?, ?)", vt_rows)
    cur.executemany("INSERT OR IGNORE INTO vtable_entries VALUES (?, ?, ?)", vte_rows)

    # Insert functions
    fn_rows = []
    for begin_rva, end_rva in funcs:
        owner = func_owner.get(begin_rva)
        if owner:
            cls_name, vt_rva, slot = owner
            fn_rows.append(
                (
                    begin_rva,
                    end_rva,
                    end_rva - begin_rva,
                    f"{cls_name}::vfunc_{slot}",
                    cls_name,
                    vt_rva,
                    slot,
                )
            )
        else:
            fn_rows.append(
                (begin_rva, end_rva, end_rva - begin_rva, None, None, None, None)
            )
    cur.executemany("INSERT OR REPLACE INTO functions VALUES (?, ?, ?, ?, ?, ?, ?)", fn_rows)
    cur.executemany("INSERT OR REPLACE INTO function_chunks VALUES (?, ?, ?)", chunks)

    cur.executemany(
        "INSERT OR IGNORE INTO strings VALUES (?, ?, ?)",
        [(rva, enc, txt) for rva, (enc, txt) in strings.items()],
    )

    cur.executemany("INSERT INTO xrefs VALUES (?, ?, ?, ?)", xrefs)
    cur.executescript(INDEXES_SQL)
    cur.executemany(
        "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
        [("pe_complete", "1"), ("index_complete", "1")],
    )
    conn.commit()
    conn.close()

    elapsed = time.perf_counter() - t0
    if verbose:
        print(f"[index] Done in {elapsed:.1f}s -> {db_path}")

    return {
        "functions": len(funcs),
        "rtti_classes": len(td_map),
        "vtables": len(vtables),
        "strings": len(strings),
        "xrefs": len(xrefs),
    }


def init_empty_db(
    db_path: str,
    binary_path: str = "",
    force: bool = False,
) -> None:
    """Create (or reset) a lightweight SQLite DB for adapter-only workspaces."""
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    if force:
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        meta_rows = [
            ("mode", "adapter-only"),
            ("image_base", "0"),
            ("built_at", str(int(time.time()))),
            ("index_complete", "1"),
        ]
        if binary_path:
            meta_rows.append(("binary_path", os.path.abspath(binary_path)))
        conn.executemany("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", meta_rows)
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Lightweight Anti-Cheat & Packer/DRM Protection Heuristics (Part A.2)
# ---------------------------------------------------------------------------

_ANTICHEAT_PATTERNS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("EasyAntiCheat", ("easyanticheat", "start_protected_game.exe")),
    ("BattlEye", ("battleye", "beclient_x64.dll", "beclient.dll", "beservice.exe", "bedaisy.sys")),
    ("Riot Vanguard", ("vanguard", "vgk.sys", "vgc.exe")),
    ("ACE (Anti-Cheat Expert)", ("anti-cheat expert", "ace-base", "ace_guard", "sguard64.exe", "sguardsvc64.exe")),
    ("nProtect GameGuard", ("gameguard", "gamemon.des", "npggnt.des")),
    ("XIGNCODE3", ("xigncode", "x3.xem")),
    ("Denuvo Anti-Cheat", ("denuvo-anti-cheat", "denuvo_anti_cheat")),
    ("EA AntiCheat", ("eaanticheat", "ea_anticheat")),
    ("BlackCipher / NGS", ("blackcipher", "nexongamesecurity")),
    ("PunkBuster", ("punkbuster", "pbsvc.exe")),
    ("EQU8", ("equ8",)),
)

_SKIP_AC_DIRS = frozenset(
    {
        "data", "content", "assets", "paks", "movies", "video", "audio",
        "sound", "sounds", "localization", "locales", "re-cache", "re-kb",
        ".git", ".venv", "build", "dist", "mods", "saves", "screenshots",
    }
)

_HIGH_PACKER_SECTIONS: Tuple[Tuple[str, str], ...] = (
    (".vmp", "VMProtect"),
    ("vmp", "VMProtect"),
    (".themida", "Themida / WinLicense"),
    (".winlice", "Themida / WinLicense"),
    (".oreans", "Themida / WinLicense"),
    (".enigma", "Enigma Protector"),
    ("upx", "UPX"),
    (".upx", "UPX"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".mpress", "MPRESS"),
    (".petite", "Petite"),
    (".securom", "SecuROM"),
    (".obsidium", "Obsidium"),
    (".protect", "Commercial Protector"),
    (".denuvo", "Denuvo"),
)

_STANDARD_LARGE_SECTIONS = frozenset(
    {
        ".text", ".rdata", ".data", ".rsrc", ".reloc", ".pdata",
        ".tls", ".idata", ".edata", ".bss", ".didat", "code", "data", "rdata",
    }
)


def detect_anticheat(game_dir: str) -> List[Dict[str, str]]:
    """Scan a game install directory (depth <= 2) for known anti-cheat runtimes."""
    if not game_dir or not os.path.isdir(game_dir):
        return []

    root = os.path.abspath(game_dir)
    hits: Dict[str, str] = {}

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        depth = 0 if rel_dir == "." else rel_dir.count(os.sep) + 1

        # Match directory names before pruning
        kept_dirs: List[str] = []
        for d in dirnames:
            low = d.lower()
            rel_item = d if rel_dir == "." else f"{rel_dir}/{d}".replace("\\", "/")
            for ac_name, pats in _ANTICHEAT_PATTERNS:
                if ac_name not in hits and any(p in low for p in pats):
                    hits[ac_name] = rel_item
            if depth < 2 and low not in _SKIP_AC_DIRS:
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in filenames:
            low = fn.lower()
            if not low.endswith((".exe", ".dll", ".sys", ".des", ".xem", ".bin")):
                continue
            rel_item = fn if rel_dir == "." else f"{rel_dir}/{fn}".replace("\\", "/")
            for ac_name, pats in _ANTICHEAT_PATTERNS:
                if ac_name not in hits and any(p in low for p in pats):
                    hits[ac_name] = rel_item

    return [
        {
            "level": "high",
            "code": "anticheat",
            "message": f"Anti-cheat runtime detected: {name} ({rel_path})",
        }
        for name, rel_path in sorted(hits.items())
    ]


def _shannon_entropy(sample: bytes) -> float:
    n = len(sample)
    if n == 0:
        return 0.0
    ent = 0.0
    for b in range(256):
        c = sample.count(b)
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _sample_section_bytes(
    f,
    raw_offset: int,
    raw_size: int,
    file_size: int,
    max_sample: int = 2 * 1024 * 1024,
) -> bytes:
    if raw_offset < 0 or raw_size <= 0 or raw_offset >= file_size:
        return b""
    avail = min(raw_size, file_size - raw_offset)
    if avail <= max_sample:
        f.seek(raw_offset)
        return f.read(avail)

    # Evenly sample 8 slices across the section for constant-time entropy checks
    slices = 8
    chunk_sz = max_sample // slices
    step = (avail - chunk_sz) // (slices - 1)
    parts: List[bytes] = []
    for i in range(slices):
        f.seek(raw_offset + i * step)
        parts.append(f.read(chunk_sz))
    return b"".join(parts)


def _read_sections_from_file(f, file_size: int) -> List[Section]:
    """Read only PE section headers from an open binary file handle."""
    dos = f.read(0x40)
    if len(dos) < 0x40 or dos[:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    if e_lfanew + 24 > file_size:
        return []
    f.seek(e_lfanew)
    hdr = f.read(24)
    if len(hdr) < 24 or hdr[:4] != b"PE\x00\x00":
        return []
    _, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", hdr, 4)
    sec_off = e_lfanew + 24 + opt_size
    if sec_off + num_sections * 40 > file_size:
        return []
    f.seek(sec_off)
    raw_secs = f.read(num_sections * 40)

    sections: List[Section] = []
    for i in range(num_sections):
        raw_name, vsize, rva, raw_size, raw_ptr, _, _, _, _, chars = struct.unpack_from(
            "<8sIIIIIIHHI", raw_secs, i * 40
        )
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        sections.append(Section(name, rva, vsize, raw_ptr, raw_size, chars))
    return sections


def scan_pe_protection(
    path: str,
    stats: Optional[Dict[str, int]] = None,
) -> List[Dict[str, str]]:
    """Fast heuristic check for packers, DRM/anti-tamper, and high-entropy code sections.

    Intentionally avoids flagging RTTI==0 alone (normal for UE shipping, IL2CPP, and /GR- builds).
    """
    if not path or not os.path.isfile(path):
        return []

    findings: List[Dict[str, str]] = []
    total_exec_raw = 0

    try:
        file_size = os.path.getsize(path)
        with open(path, "rb") as f:
            sections = _read_sections_from_file(f, file_size)
            if not sections:
                return []

            for s in sections:
                low = s.name.strip().lower()
                span = max(s.vsize, s.raw_size)
                if s.is_exec:
                    total_exec_raw += s.raw_size

                if low == ".bind":
                    findings.append(
                        {
                            "level": "medium",
                            "code": "packer_section",
                            "message": f"SteamStub section '{s.name}' detected (light DRM wrapper; runtime dump may be needed if stubbed)",
                        }
                    )
                else:
                    for prefix, label in _HIGH_PACKER_SECTIONS:
                        if low.startswith(prefix):
                            findings.append(
                                {
                                    "level": "high",
                                    "code": "packer_section",
                                    "message": f"Known protector/packer section '{s.name}' ({label}, {span / (1024*1024):.1f} MB)",
                                }
                            )
                            break

                if s.is_exec and s.is_write and span >= 4096:
                    findings.append(
                        {
                            "level": "high",
                            "code": "rwx_section",
                            "message": f"Writable+Executable (RWX) section '{s.name}' ({span / (1024*1024):.1f} MB) — strong packer/self-modifying code indicator",
                        }
                    )

                if s.is_exec and s.raw_size >= 64 * 1024:
                    ent = _shannon_entropy(_sample_section_bytes(f, s.raw_offset, s.raw_size, file_size))
                    if ent >= 7.20:
                        findings.append(
                            {
                                "level": "high",
                                "code": "high_entropy_exec",
                                "message": f"Executable section '{s.name}' has high entropy ({ent:.2f}/8.00, {s.raw_size / (1024*1024):.1f} MB) — likely encrypted/packed",
                            }
                        )
                elif s.raw_size >= 16 * 1024 * 1024 and low not in _STANDARD_LARGE_SECTIONS:
                    ent = _shannon_entropy(_sample_section_bytes(f, s.raw_offset, s.raw_size, file_size))
                    if ent >= 7.50:
                        findings.append(
                            {
                                "level": "high",
                                "code": "large_high_entropy_section",
                                "message": f"Large non-standard section '{s.name}' ({s.raw_size / (1024*1024):.1f} MB, entropy {ent:.2f}/8.00) — possible DRM/VM protection payload",
                            }
                        )
    except OSError:
        return []

    if stats and total_exec_raw >= 10 * 1024 * 1024:
        fn_cnt = stats.get("functions", 0)
        xref_cnt = stats.get("xrefs", 0)
        str_cnt = stats.get("strings", 0)
        if fn_cnt < 200 or xref_cnt < 500 or str_cnt < 200:
            findings.append(
                {
                    "level": "medium",
                    "code": "low_index_density",
                    "message": (
                        f"Large executable code ({total_exec_raw / (1024*1024):.1f} MB) but very sparse static index "
                        f"(functions={fn_cnt}, strings={str_cnt}, xrefs={xref_cnt}) — binary may be packed or heavily obfuscated"
                    ),
                }
            )

    return findings
