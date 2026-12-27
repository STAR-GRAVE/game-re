"""Capstone-powered x64 disassembly, field-access state audit, and AOB generator."""

from __future__ import annotations

import sqlite3
from typing import Dict, List, Optional, Set, Tuple

from pe_engine import PEImage

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86 import (
        X86_OP_IMM,
        X86_OP_MEM,
        X86_OP_REG,
        X86_REG_RIP,
    )

    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


def _make_cs() -> "Cs":
    if not HAS_CAPSTONE:
        raise RuntimeError(
            "capstone is not installed. Run the skill's scripts/bootstrap.ps1 to initialize .venv."
        )
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return md


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    return (
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        is not None
    )


def _lookup_symbol_label(conn: sqlite3.Connection, rva: int) -> Optional[str]:
    row = conn.execute(
        "SELECT name, rtti_class, vtable_slot FROM functions WHERE begin_rva = ?",
        (rva,),
    ).fetchone()
    id_row = (
        conn.execute("SELECT id, name FROM address_lib WHERE rva = ? LIMIT 1", (rva,)).fetchone()
        if _has_table(conn, "address_lib")
        else None
    )

    parts: List[str] = []
    if id_row:
        if id_row[1]:
            parts.append(id_row[1])
        parts.append(f"ID:{id_row[0]}")
    if row and row[0]:
        if not parts or row[0] not in parts[0]:
            parts.append(row[0])
    if parts:
        return " | ".join(parts)
    return None


def disassemble_function(
    pe: PEImage,
    conn: sqlite3.Connection,
    func_rva: int,
    max_insns: int = 220,
) -> List[str]:
    """Return annotated x64 disassembly lines for a function."""
    md = _make_cs()
    row = conn.execute(
        "SELECT begin_rva, end_rva, name FROM functions WHERE begin_rva <= ? AND end_rva > ? "
        "ORDER BY begin_rva DESC LIMIT 1",
        (func_rva, func_rva),
    ).fetchone()
    if row:
        begin_rva, end_rva, fn_name = row
    else:
        begin_rva, end_rva, fn_name = func_rva, func_rva + 0x400, None

    size = min(end_rva - begin_rva, 0x8000)
    code = pe.read_rva(begin_rva, size)
    if not code:
        raise ValueError(f"Could not read bytes at RVA 0x{begin_rva:X}")

    header_label = _lookup_symbol_label(conn, begin_rva) or fn_name or f"sub_{begin_rva:X}"
    lines = [
        f"; Function {header_label}",
        f"; RVA: 0x{begin_rva:X} .. 0x{end_rva:X} ({end_rva - begin_rva} bytes)",
    ]

    for idx, insn in enumerate(md.disasm(code, begin_rva)):
        if idx >= max_insns:
            lines.append(f"; ... truncated after {max_insns} instructions (use --max to see more)")
            break

        notes: List[str] = []
        # Resolve direct call/jmp targets
        if insn.mnemonic in ("call", "jmp") and insn.operands:
            op0 = insn.operands[0]
            if op0.type == X86_OP_IMM:
                target_rva = op0.imm
                lbl = _lookup_symbol_label(conn, target_rva)
                if lbl:
                    notes.append(f"-> {lbl}")
                else:
                    notes.append(f"-> sub_{target_rva:X}")

        # Resolve RIP-relative references (strings, vtables, globals)
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                target_rva = insn.address + insn.size + op.mem.disp
                srow = conn.execute(
                    "SELECT text FROM strings WHERE rva = ?", (target_rva,)
                ).fetchone()
                if srow:
                    preview = srow[0][:80].replace("\n", "\\n")
                    notes.append(f'str "{preview}"')
                else:
                    vrow = conn.execute(
                        "SELECT c.demangled, v.subobject_offset FROM vtables v "
                        "JOIN rtti_classes c ON c.id = v.class_id WHERE v.vtable_rva = ?",
                        (target_rva,),
                    ).fetchone()
                    if vrow:
                        off_s = f"+0x{vrow[1]:X}" if vrow[1] else ""
                        notes.append(f"vtable {vrow[0]}{off_s}")
                    else:
                        id_row = (
                            conn.execute(
                                "SELECT id, name FROM address_lib WHERE rva = ? LIMIT 1",
                                (target_rva,),
                            ).fetchone()
                            if _has_table(conn, "address_lib")
                            else None
                        )
                        if id_row:
                            notes.append(
                                f"global 0x{target_rva:X} ({id_row[1] or ''} ID:{id_row[0]})"
                            )
                        else:
                            notes.append(f"rip->0x{target_rva:X}")

        comment = f"  ; {' | '.join(notes)}" if notes else ""
        lines.append(
            f"  0x{insn.address:08X} (+0x{insn.address - begin_rva:03X}): "
            f"{insn.mnemonic:<8} {insn.op_str:<42}{comment}"
        )

    return lines


# 64-bit canonical register normalization map (tracks rcx / saved this registers)
_REG_GROUPS = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "r8": "r8", "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9": "r9", "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "r10": "r10", "r10d": "r10", "r10w": "r10", "r10b": "r10",
    "r11": "r11", "r11d": "r11", "r11w": "r11", "r11b": "r11",
    "r12": "r12", "r12d": "r12", "r12w": "r12", "r12b": "r12",
    "r13": "r13", "r13d": "r13", "r13w": "r13", "r13b": "r13",
    "r14": "r14", "r14d": "r14", "r14w": "r14", "r14b": "r14",
    "r15": "r15", "r15d": "r15", "r15w": "r15", "r15b": "r15",
}
_VOLATILE_REGS = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}


def audit_fields_for_functions(
    pe: PEImage,
    conn: sqlite3.Connection,
    func_items: List[Tuple[int, str, int]],
) -> Dict[int, Dict[str, object]]:
    """Audit [this + offset] accesses across a list of (func_rva, label, base_delta).

    base_delta is the subobject offset (e.g. +0x58 if the method belongs to a
    secondary multiple-inheritance vtable) so offsets normalize to the primary class!
    """
    md = _make_cs()
    fields: Dict[int, Dict[str, object]] = {}

    def _rec(off: int) -> Dict[str, object]:
        if off not in fields:
            fields[off] = {
                "sizes": set(),
                "readers": set(),
                "writers": set(),
                "cmps": set(),
                "imms": set(),
            }
        return fields[off]

    for func_rva, label, base_delta in func_items:
        row = conn.execute(
            "SELECT begin_rva, end_rva FROM functions WHERE begin_rva = ?",
            (func_rva,),
        ).fetchone()
        if not row:
            continue
        begin_rva, end_rva = row
        size = min(end_rva - begin_rva, 0x4000)
        code = pe.read_rva(begin_rva, size)
        if not code:
            continue

        # Map canonical reg name -> offset relative to primary class `this`
        tracked: Dict[str, int] = {"rcx": base_delta}

        for insn in md.disasm(code, begin_rva):
            mnem = insn.mnemonic
            ops = insn.operands

            # Call clobbers volatile registers (rcx no longer guaranteed to be this)
            if mnem == "call":
                for vr in _VOLATILE_REGS:
                    tracked.pop(vr, None)
                continue

            # Record memory accesses (skip `lea`, which computes an address without dereferencing)
            if ops and mnem != "lea":
                for op_idx, op in enumerate(ops):
                    if op.type == X86_OP_MEM and op.mem.base != 0 and op.mem.index == 0:
                        bname = _REG_GROUPS.get(insn.reg_name(op.mem.base))
                        if bname in tracked:
                            eff_off = tracked[bname] + op.mem.disp
                            if 0 <= eff_off <= 0x4000:
                                rec = _rec(eff_off)
                                if op.size:
                                    rec["sizes"].add(op.size)
                                is_write = op_idx == 0 and mnem in (
                                    "mov", "movzx", "movsx", "movss", "movsd",
                                    "movaps", "movups", "movd", "movq",
                                    "add", "sub", "or", "and", "xor", "inc", "dec",
                                    "xchg", "lock",
                                )
                                is_cmp = mnem in ("cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd")
                                if is_cmp:
                                    rec["cmps"].add(label)
                                    if len(ops) >= 2 and ops[1].type == X86_OP_IMM:
                                        rec["imms"].add(f"cmp:{ops[1].imm}")
                                elif is_write:
                                    rec["writers"].add(label)
                                    if len(ops) >= 2 and ops[1].type == X86_OP_IMM:
                                        rec["imms"].add(f"set:{ops[1].imm}")
                                else:
                                    rec["readers"].add(label)

            # Update register tracking for mov / lea
            if len(ops) >= 2 and ops[0].type == X86_OP_REG:
                dst = _REG_GROUPS.get(insn.reg_name(ops[0].reg))
                if dst:
                    if mnem == "mov" and ops[1].type == X86_OP_REG:
                        src = _REG_GROUPS.get(insn.reg_name(ops[1].reg))
                        if src in tracked:
                            tracked[dst] = tracked[src]
                        else:
                            tracked.pop(dst, None)
                    elif mnem == "lea" and ops[1].type == X86_OP_MEM and ops[1].mem.index == 0:
                        src = _REG_GROUPS.get(insn.reg_name(ops[1].mem.base))
                        if src in tracked:
                            tracked[dst] = tracked[src] + ops[1].mem.disp
                        else:
                            tracked.pop(dst, None)
                    elif mnem not in ("cmp", "test"):
                        tracked.pop(dst, None)

    return fields


def generate_unique_aob(
    pe: PEImage,
    func_rva: int,
    min_bytes: int = 16,
    max_bytes: int = 96,
) -> Tuple[str, int, int]:
    """Generate a wildcarded AOB signature for func_rva and verify uniqueness across .text.

    Returns (pattern_str, byte_length, match_count).
    """
    md = _make_cs()
    code = pe.read_rva(func_rva, max_bytes + 16)
    if not code:
        raise ValueError(f"Cannot read code at RVA 0x{func_rva:X}")

    tokens: List[Optional[int]] = []
    for insn in md.disasm(code, func_rva):
        if len(tokens) >= max_bytes:
            break
        raw = list(insn.bytes)
        wild_indices: Set[int] = set()

        # Wildcard RIP-relative displacements and relative call/jmp offsets
        has_rip = any(
            op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
            for op in insn.operands
        )
        is_rel_branch = insn.mnemonic.startswith("j") or insn.mnemonic == "call"
        if is_rel_branch and insn.operands and insn.operands[0].type == X86_OP_IMM:
            # Opcode is 1-2 bytes, remaining bytes are relative target
            op_len = 2 if raw[0] == 0x0F else 1
            for k in range(op_len, len(raw)):
                wild_indices.add(k)
        elif has_rip:
            disp_off = getattr(insn, "disp_offset", 0)
            disp_sz = getattr(insn, "disp_size", 0)
            if disp_off and disp_sz:
                for k in range(disp_off, min(disp_off + disp_sz, len(raw))):
                    wild_indices.add(k)
            else:
                for k in range(max(len(raw) - 4, 0), len(raw)):
                    wild_indices.add(k)

        for i, b in enumerate(raw):
            tokens.append(None if i in wild_indices else b)

    # Concatenate executable sections for uniqueness search
    exec_chunks = [
        pe.data[s.raw_offset : s.raw_offset + s.raw_size]
        for s in pe.sections
        if s.is_exec and s.raw_size > 0
    ]

    def _count_matches(pat: List[Optional[int]]) -> int:
        best_run = (0, 0)
        cur_start = None
        for i, v in enumerate(pat):
            if v is not None:
                if cur_start is None:
                    cur_start = i
                if (i - cur_start + 1) > best_run[1]:
                    best_run = (cur_start, i - cur_start + 1)
            else:
                cur_start = None
        anchor_off, anchor_len = best_run
        if anchor_len == 0:
            return 999
        anchor_bytes = bytes(pat[anchor_off : anchor_off + anchor_len])
        plen = len(pat)
        checks = [(i, v) for i, v in enumerate(pat) if v is not None]
        hits = 0
        for chunk in exec_chunks:
            pos = 0
            clen = len(chunk)
            while True:
                idx = chunk.find(anchor_bytes, pos)
                if idx == -1:
                    break
                start = idx - anchor_off
                if start >= 0 and start + plen <= clen:
                    if all(chunk[start + i] == v for i, v in checks):
                        hits += 1
                        if hits > 1:
                            return hits
                pos = idx + 1
        return hits

    chosen = tokens[:min_bytes]
    matches = _count_matches(chosen)
    cur_len = min_bytes
    while matches != 1 and cur_len < len(tokens):
        cur_len = min(cur_len + 8, len(tokens))
        chosen = tokens[:cur_len]
        matches = _count_matches(chosen)

    pat_str = " ".join("??" if b is None else f"{b:02X}" for b in chosen)
    return pat_str, len(chosen), matches
