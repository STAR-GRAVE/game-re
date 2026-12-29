#!/usr/bin/env python3
"""game-re: Pure, cross-game reverse engineering CLI with dynamic workspace adapters."""

from __future__ import annotations

import argparse
import importlib.util
import inspect
import json
import os
import sqlite3
import sys
from collections import deque
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SKILL_ROOT = os.path.dirname(SCRIPT_DIR)
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from disasm_tools import (
    HAS_CAPSTONE,
    audit_fields_for_functions,
    disassemble_function,
    generate_unique_aob,
    has_table,
)
from ghidra_bridge import (
    decompile_rvas,
    find_ghidra_headless,
    format_tool_status,
    get_ghidra_root,
    init_ghidra_project,
)
from pe_engine import (
    PEImage,
    build_pe_index,
    detect_anticheat,
    init_empty_db,
    scan_pe_protection,
)


def find_profile(explicit: Optional[str] = None) -> Tuple[str, Dict[str, Any]]:
    if explicit:
        p = os.path.abspath(explicit)
        if not os.path.isfile(p):
            raise FileNotFoundError(f"Profile not found: {p}")
        with open(p, "r", encoding="utf-8-sig") as f:
            return os.path.dirname(p), json.load(f)

    cur = os.path.abspath(os.getcwd())
    while True:
        cand = os.path.join(cur, "re-profile.json")
        if os.path.isfile(cand):
            with open(cand, "r", encoding="utf-8-sig") as f:
                return cur, json.load(f)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    raise FileNotFoundError(
        "No re-profile.json found in current directory or ancestors. "
        "Run `game_re.py init --game-dir <dir>` or pass --profile <path>."
    )


def get_analysis_mode(profile: Dict[str, Any]) -> str:
    mode = (profile.get("mode") or "pe").strip().lower()
    return "adapter-only" if mode == "adapter-only" else "pe"


def select_binary(
    profile: Dict[str, Any],
    workspace: str,
    bin_key: Optional[str] = None,
    required: bool = False,
) -> Tuple[str, str]:
    """Resolve (db_key, binary_path). Returns (sanitized_game_key, '') when binaries is empty and required=False."""
    bins = profile.get("binaries", {})
    if not bins:
        if required:
            raise ValueError(
                "This command requires a configured PE binary in re-profile.json "
                "(current workspace is in adapter-only mode or has no binaries)."
            )
        raw_name = bin_key or profile.get("game") or "workspace"
        safe_key = "".join(c if (c.isalnum() or c in "-_") else "_" for c in raw_name).strip("_") or "workspace"
        return safe_key, ""
    if bin_key:
        if bin_key not in bins:
            raise ValueError(f"Unknown binary '{bin_key}'. Available: {list(bins.keys())}")
        key = bin_key
    else:
        key = next((k for k, v in bins.items() if v.get("default")), next(iter(bins)))
    raw_path = bins[key]["path"]
    full = raw_path if os.path.isabs(raw_path) else os.path.join(workspace, raw_path)
    return key, os.path.abspath(full)


def get_cache_dir(profile: Dict[str, Any], workspace: str) -> str:
    raw = profile.get("cache_dir", "re-cache")
    return raw if os.path.isabs(raw) else os.path.join(workspace, raw)


def get_db_path(cache_dir: str, bin_key: str) -> str:
    return os.path.join(cache_dir, f"{bin_key}.sqlite")


def open_db(db_path: str) -> sqlite3.Connection:
    if not os.path.isfile(db_path):
        raise FileNotFoundError(f"Index not built yet: {db_path}\nRun: game_re.py index")
    return sqlite3.connect(db_path)


def _read_db_meta(
    db_path: str,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, str]:
    if conn is not None:
        return dict(conn.execute("SELECT key, value FROM meta").fetchall())
    c = sqlite3.connect(db_path)
    try:
        return dict(c.execute("SELECT key, value FROM meta").fetchall())
    finally:
        c.close()


def _is_same_path(a: str, b: str) -> bool:
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def _set_index_complete(db_path: str, value: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('index_complete', ?)",
            (value,),
        )
        conn.commit()
    finally:
        conn.close()


def _check_db_health(
    db_path: str,
    prof: Dict[str, Any],
    bin_path: str,
    conn: Optional[sqlite3.Connection] = None,
) -> Tuple[List[str], bool]:
    """Lightweight (<1ms) health & staleness check on the SQLite index.
    Returns (warnings, is_corrupted).
    """
    warnings: List[str] = []
    if not os.path.isfile(db_path):
        return warnings, False

    try:
        meta = _read_db_meta(db_path, conn=conn)
    except sqlite3.Error as exc:
        warnings.append(
            f"Index DB appears corrupted or unreadable ({exc}). "
            "Suggest re-running `game_re.py index --force`."
        )
        return warnings, True

    if meta.get("index_complete") == "0" or (
        "index_complete" not in meta and not meta.get("built_at")
    ):
        warnings.append(
            "Prior indexing appears incomplete or interrupted. "
            "Suggest re-running `game_re.py index`."
        )

    prof_mode = get_analysis_mode(prof)
    db_mode = meta.get("mode", "")
    if db_mode and db_mode != prof_mode:
        warnings.append(
            f"Workspace mode changed (index={db_mode}, re-profile.json={prof_mode}). "
            "Suggest re-running `game_re.py index --force`."
        )

    if prof_mode == "pe" and bin_path:
        if not os.path.isfile(bin_path):
            warnings.append(
                f"Configured PE binary is missing on disk: {bin_path}. "
                "Verify re-profile.json or re-run Part A setup."
            )
        else:
            stored_path = meta.get("binary_path", "")
            if stored_path and not _is_same_path(stored_path, bin_path):
                warnings.append(
                    f"Target binary path changed since index was built ({stored_path} -> {bin_path}). "
                    "Suggest re-running `game_re.py index --force`."
                )
            else:
                try:
                    st = os.stat(bin_path)
                    if (meta.get("file_size") and meta.get("file_size") != str(st.st_size)) or (
                        meta.get("mtime") and meta.get("mtime") != str(int(st.st_mtime))
                    ):
                        warnings.append(
                            "Target binary changed on disk since index was built (game patch/update?). "
                            "Index and cached decompilations may be stale; suggest re-running `game_re.py index --force`."
                        )
                except OSError:
                    pass

    return warnings, False


@contextmanager
def _open_session(
    args: argparse.Namespace,
    require_binary: bool = False,
) -> Iterator[Tuple[str, Dict[str, Any], str, str, sqlite3.Connection]]:
    ws, prof = find_profile(args.profile)
    bin_key, bin_path = select_binary(prof, ws, args.binary, required=require_binary)
    if require_binary and not os.path.isfile(bin_path):
        raise FileNotFoundError(f"Configured PE binary not found on disk: {bin_path}")
    db_path = get_db_path(get_cache_dir(prof, ws), bin_key)
    conn = open_db(db_path)
    try:
        health_warnings, is_corrupted = _check_db_health(db_path, prof, bin_path, conn=conn)
        if is_corrupted:
            raise RuntimeError(f"[STALE / SETUP WARNING] {health_warnings[0]}")
        for msg in health_warnings:
            print(f"[STALE / SETUP WARNING] {msg}", file=sys.stderr)
        yield ws, prof, bin_key, bin_path, conn
    finally:
        conn.close()


def get_image_base(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT value FROM meta WHERE key='image_base'").fetchone()
    return int(row[0]) if row else 0


def resolve_rva(conn: sqlite3.Connection, token: str) -> int:
    """Resolve VA ('0x182B0060F'), RVA ('0x2B0060F'), or adapter ID ('id:123' / '123') to RVA."""
    s = token.strip()
    img_base = get_image_base(conn)
    has_al = has_table(conn, "address_lib")

    if s.lower().startswith("id:"):
        if not has_al:
            raise ValueError("No address_lib table indexed; load an address-library workspace adapter first")
        aid = int(s[3:])
        row = conn.execute(
            "SELECT rva FROM address_lib WHERE id = ? AND rva IS NOT NULL LIMIT 1",
            (aid,),
        ).fetchone()
        if not row:
            raise ValueError(f"Symbol ID {aid} not found or has no RVA")
        return int(row[0])

    if s.lower().startswith("0x"):
        v = int(s, 16)
        return v - img_base if img_base and v >= img_base else v

    if s.isdigit() and has_al:
        row = conn.execute(
            "SELECT rva FROM address_lib WHERE id = ? AND rva IS NOT NULL LIMIT 1",
            (int(s),),
        ).fetchone()
        if row:
            return int(row[0])

    v = int(s, 16)
    return v - img_base if img_base and v >= img_base else v


def fmt_func_tag(conn: sqlite3.Connection, rva: int) -> str:
    fn = conn.execute("SELECT name, size FROM functions WHERE begin_rva = ?", (rva,)).fetchone()
    al = (
        conn.execute("SELECT id, name FROM address_lib WHERE rva = ? LIMIT 1", (rva,)).fetchone()
        if has_table(conn, "address_lib")
        else None
    )
    parts = [f"0x{rva:X}"]
    if al:
        parts.append(f"ID:{al[0]}")
        if al[1]:
            parts.append(al[1])
    if fn and fn[0]:
        parts.append(fn[0])
    if fn and fn[1]:
        parts.append(f"({fn[1]}B)")
    return "  ".join(parts)


# ---------------------------------------------------------------------------
# Dynamic plugin adapter discovery (zero game-specific code in core repo)
# ---------------------------------------------------------------------------


def _adapter_search_dirs(workspace: Optional[str]) -> List[Tuple[str, str]]:
    dirs: List[Tuple[str, str]] = []
    if workspace:
        ws_dir = os.path.join(workspace, ".re-adapters")
        if os.path.isdir(ws_dir):
            dirs.append(("workspace", ws_dir))
    local_dir = os.path.join(SKILL_ROOT, "local_adapters")
    if os.path.isdir(local_dir):
        dirs.append(("local", local_dir))
    return dirs


_ADAPTER_CACHE: Dict[Optional[str], List[Tuple[str, str, str, Any, Dict[str, Any]]]] = {}


def discover_adapters(
    workspace: Optional[str] = None,
) -> List[Tuple[str, str, str, Any, Dict[str, Any]]]:
    """Load adapter plugins from `<workspace>/.re-adapters/` and `<skill>/local_adapters/`."""
    cache_key = os.path.abspath(workspace) if workspace else None
    if cache_key in _ADAPTER_CACHE:
        return _ADAPTER_CACHE[cache_key]

    found: List[Tuple[str, str, str, Any, Dict[str, Any]]] = []
    seen_names: Set[str] = set()

    for scope, adir in _adapter_search_dirs(workspace):
        for fn in sorted(os.listdir(adir)):
            if not fn.endswith(".py") or fn.startswith("_"):
                continue
            mod_key = fn[:-3]
            full_path = os.path.join(adir, fn)
            mod_name = f"game_re_adapter_{scope}_{mod_key}"
            try:
                spec = importlib.util.spec_from_file_location(mod_name, full_path)
                if not spec or not spec.loader:
                    continue
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
            except Exception as exc:
                print(f"[adapter] Warning: failed to load {full_path}: {exc}", file=sys.stderr)
                continue
            meta = getattr(mod, "ADAPTER_META", None)
            if isinstance(meta, dict):
                aname = meta.get("name", mod_key)
                if aname in seen_names:
                    continue
                seen_names.add(aname)
                found.append((scope, mod_key, full_path, mod, meta))
    _ADAPTER_CACHE[cache_key] = found
    return found


def make_adapter_ctx() -> SimpleNamespace:
    return SimpleNamespace(
        skill_root=SKILL_ROOT,
        find_profile=find_profile,
        get_analysis_mode=get_analysis_mode,
        select_binary=select_binary,
        get_cache_dir=get_cache_dir,
        get_db_path=get_db_path,
        open_db=open_db,
        get_image_base=get_image_base,
        resolve_rva=resolve_rva,
        fmt_func_tag=fmt_func_tag,
    )


# ---------------------------------------------------------------------------
# Auto-detection & init
# ---------------------------------------------------------------------------

_IGNORE_BIN_PREFIXES = (
    "nvngx_", "libxess", "dxcompiler", "dxil", "amd_fidelityfx",
    "gfsdk_", "openexr", "fmod", "anselsdk", "crash", "unins",
    "vc_redist", "d3d", "vulkan", "steam_api", "eossdk", "galaxy",
    "bink", "physx", "openvr", "sl.", "pros.sdk", "dbghelp",
    "msvcp", "vcruntime", "ucrtbase", "concrt", "qt5", "qt6",
)


def _detect_game_layout(
    game_dir: str,
    workspace: str,
    engine: str = "native-cpp",
    explicit_binary: Optional[str] = None,
    mode: Optional[str] = None,
) -> Dict[str, Any]:
    gdir = os.path.abspath(game_dir)
    game_name = os.path.basename(gdir.rstrip("\\/")) or os.path.basename(workspace)

    primary_key = "Game"
    primary_path = ""

    if explicit_binary:
        cand = explicit_binary if os.path.isabs(explicit_binary) else os.path.join(gdir, explicit_binary)
        if not os.path.isfile(cand):
            raise FileNotFoundError(f"Specified binary not found: {cand}")
        primary_path = os.path.abspath(cand)
        primary_key = os.path.splitext(os.path.basename(primary_path))[0]
    else:
        exe_cands: List[Tuple[int, str]] = []
        dll_cands: List[Tuple[int, str]] = []
        for dirpath, dirnames, filenames in os.walk(gdir):
            if os.path.relpath(dirpath, gdir).count(os.sep) > 4:
                dirnames[:] = []
                continue
            for fn in filenames:
                low = fn.lower()
                if not low.endswith((".exe", ".dll")):
                    continue
                if any(low.startswith(p) for p in _IGNORE_BIN_PREFIXES):
                    continue
                if any(w in low for w in ("launcher", "redist", "setup")):
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    sz = os.path.getsize(full)
                except OSError:
                    continue
                (exe_cands if low.endswith(".exe") else dll_cands).append((sz, full))

        exe_cands.sort(reverse=True)
        dll_cands.sort(reverse=True)
        if exe_cands and exe_cands[0][0] >= 5 * 1024 * 1024:
            primary_path = exe_cands[0][1]
        elif dll_cands:
            primary_path = dll_cands[0][1]
        elif exe_cands:
            primary_path = exe_cands[0][1]
        if primary_path:
            primary_key = os.path.splitext(os.path.basename(primary_path))[0]

    sdk_dirs: List[str] = []
    for dirpath, dirnames, _ in os.walk(workspace):
        rel = os.path.relpath(dirpath, workspace).replace("\\", "/")
        if rel.startswith(("re-cache", ".re-adapters", ".git", "build", "dist", "deps/vcpkg")) or rel.count("/") > 3:
            dirnames[:] = []
            continue
        if os.path.basename(dirpath).lower() == "include" and any(
            d in rel.lower() for d in ("lib", "sdk", "commonlib")
        ):
            sdk_dirs.append(rel)

    resolved_mode = mode if mode in ("pe", "adapter-only") else (
        "adapter-only" if (engine.lower() == "unity-mono" or not primary_path) else "pe"
    )
    ghidra_dir = ""
    if resolved_mode == "pe":
        detected_ghidra = find_ghidra_headless()
        ghidra_dir = get_ghidra_root(detected_ghidra).replace("\\", "/") if detected_ghidra else ""

    return {
        "game": game_name,
        "engine": engine,
        "mode": resolved_mode,
        "game_dir": gdir.replace("\\", "/"),
        "cache_dir": "re-cache",
        "kb_dir": "re-kb",
        "binaries": (
            {primary_key: {"path": primary_path.replace("\\", "/"), "default": True}}
            if primary_path
            else {}
        ),
        "sdk_dirs": sdk_dirs,
        "tools": {"ghidra_dir": ghidra_dir},
    }


# ---------------------------------------------------------------------------
# Core subcommand handlers
# ---------------------------------------------------------------------------


_NATIVE_GHIDRA_ENGINES = ("cryengine", "unreal", "unity-il2cpp", "creation", "native-cpp")
_ADAPTER_SUGGEST_ENGINES = ("cryengine", "creation", "unity-il2cpp", "unreal")

_CLASS_RANK_ORDER = (
    "CASE "
    "WHEN LOWER(c.demangled) = LOWER(?) THEN 0 "
    "WHEN LOWER(c.demangled) LIKE LOWER(?) THEN 1 "
    "ELSE 2 END ASC"
)


def _collect_protection_warnings(
    profile: Dict[str, Any],
    bin_path: str = "",
    stats: Optional[Dict[str, int]] = None,
) -> List[Dict[str, str]]:
    warnings: List[Dict[str, str]] = []
    gdir = profile.get("game_dir", "")
    if gdir and os.path.isdir(gdir):
        warnings.extend(detect_anticheat(gdir))
    if bin_path and os.path.isfile(bin_path):
        warnings.extend(scan_pe_protection(bin_path, stats=stats))
    return warnings


def _print_protection_warnings(warnings: List[Dict[str, str]]) -> None:
    for w in warnings:
        print(f"[PROTECTION WARNING][{w['level'].upper()}] {w['message']}")


def _print_tool_guardrails(
    engine: str,
    has_ghidra: bool,
    ghidra_proj_ready: Optional[bool] = None,
    has_adapters: Optional[bool] = None,
    pe_enabled: bool = True,
    protection_warnings: Optional[List[Dict[str, str]]] = None,
) -> None:
    eng = (engine or "").lower()
    prot = protection_warnings or []
    _print_protection_warnings(prot)

    has_high_ac = any(w.get("code") == "anticheat" for w in prot)
    has_high_packer = any(
        w.get("level") == "high" and w.get("code") != "anticheat" for w in prot
    )

    if pe_enabled and (has_high_ac or has_high_packer):
        print(
            "[ACTION REQUIRED] Anti-cheat or heavy packing/DRM detected. Per Part A.2, "
            'warn the user immediately — confirm whether to switch to `mode: "adapter-only"` '
            "(`--mode adapter-only`), target an offline mode, or stop. Never bypass DRM or anti-cheat."
        )
    elif has_high_ac:
        print(
            "[ACTION REQUIRED] Anti-cheat runtime detected. Per Part A.2, warn the user "
            "and confirm offline/anti-cheat-disabled mode or asset-only modding before proceeding."
        )

    if pe_enabled and not has_high_packer and eng in _NATIVE_GHIDRA_ENGINES:
        if not has_ghidra:
            print(
                "[SETUP NOTICE] Ghidra is not installed. Per Part A.3, during initial workspace setup "
                "inform the user of its benefits and install command (references/tools-setup.md) before falling back to Capstone-only."
            )
        elif ghidra_proj_ready is False:
            print(
                "[SETUP NOTICE] Ghidra project is NOT initialized for this binary. Per Part A.3, "
                "ask the user whether to run ghidra-init in the background, wait for it, or skip it for now (do not auto-launch)."
            )

    if has_adapters is False and (not pe_enabled or eng in _ADAPTER_SUGGEST_ENGINES):
        print(
            "[HINT] No active workspace adapters in .re-adapters/. "
            "Consider adding engine/SDK/script adapters (see references/adapter-spec.md)."
        )


def cmd_init(args: argparse.Namespace) -> None:
    ws = os.path.abspath(args.workspace or os.getcwd())
    game_dir = os.path.abspath(args.game_dir or ws)
    if not os.path.isdir(game_dir):
        raise FileNotFoundError(f"Game directory not found: {game_dir}")

    req_mode = "adapter-only" if args.no_pe else args.mode
    prof = _detect_game_layout(
        game_dir,
        ws,
        engine=args.engine,
        explicit_binary=args.main_binary,
        mode=req_mode,
    )
    prof_path = os.path.join(ws, "re-profile.json")
    mode = get_analysis_mode(prof)
    pe_enabled = mode == "pe"
    _, primary_bin = select_binary(prof, ws)

    print(f"[init] Game            : {prof['game']}")
    print(f"[init] Engine          : {prof['engine']}")
    print(f"[init] Mode            : {mode}")
    for k, v in prof["binaries"].items():
        print(f"[init] Primary binary  : [{k}] {v['path']}")
    if prof["sdk_dirs"]:
        print(f"[init] SDK dirs        : {', '.join(prof['sdk_dirs'])}")
    ghidra_dir = (prof.get("tools") or {}).get("ghidra_dir", "")
    if pe_enabled and ghidra_dir:
        print(f"[init] Ghidra          : {ghidra_dir}")

    if args.dry_run or not (args.index and pe_enabled):
        _print_protection_warnings(_collect_protection_warnings(prof, primary_bin))

    if args.dry_run:
        print("\n[init] Dry-run profile preview:")
        print(json.dumps(prof, indent=2, ensure_ascii=False))
        return

    if os.path.isfile(prof_path) and not args.force:
        print(f"[init] Already exists: {prof_path} (use --force to overwrite)")
    else:
        with open(prof_path, "w", encoding="utf-8") as f:
            json.dump(prof, f, indent=2, ensure_ascii=False)
            f.write("\n")
        print(f"[init] Wrote {prof_path}")

    kb_dir = os.path.join(ws, prof.get("kb_dir", "re-kb"))
    os.makedirs(kb_dir, exist_ok=True)
    overview = os.path.join(kb_dir, "00-engine-overview.md")
    if not os.path.isfile(overview):
        first_bin = next(iter(prof["binaries"].values()))["path"] if prof["binaries"] else "N/A (adapter-only)"
        with open(overview, "w", encoding="utf-8") as f:
            f.write(
                f"# {prof['game']} Reverse Engineering Knowledge Base\n\n"
                f"- **Engine**: `{prof['engine']}`\n"
                f"- **Mode**: `{mode}`\n"
                f"- **Primary Binary**: `{first_bin}`\n\n"
                f"## Verified Findings\n"
                f"*(Append verified vtables, struct offsets, reflection/script signatures, state machines, and pitfalls here.)*\n"
            )
        print(f"[init] Initialized {overview}")

    if args.index:
        cmd_index(
            argparse.Namespace(
                profile=prof_path,
                binary=None,
                force=False,
                skip="",
                no_pe=not pe_enabled,
            )
        )


def cmd_adapters(args: argparse.Namespace) -> None:
    ws, prof = None, None
    try:
        ws, prof = find_profile(args.profile)
    except FileNotFoundError:
        pass

    adapters = discover_adapters(ws)
    if not adapters:
        print("No adapters loaded. Place workspace adapters in <workspace>/.re-adapters/ (see references/adapter-spec.md).")
        return

    print(f"Loaded {len(adapters)} adapter(s):")
    for scope, mod_key, full_path, mod, meta in adapters:
        engines = ", ".join(meta.get("engines", [])) or "*"
        active_str = ""
        if prof is not None and ws is not None:
            matcher = getattr(mod, "matches", None)
            active_str = " [ACTIVE]" if (callable(matcher) and matcher(prof, ws)) else " [inactive]"
        hooks = [h for h in ("matches", "on_index", "register_cli") if callable(getattr(mod, h, None))]
        print(f"  - {meta.get('name', mod_key):<18} [{scope}] engines=[{engines}]{active_str}")
        print(f"      {meta.get('description', '')}")
        print(f"      path={full_path}  hooks={','.join(hooks) or 'library'}")


def cmd_status(args: argparse.Namespace) -> None:
    ws, prof = find_profile(args.profile)
    mode = get_analysis_mode(prof)
    pe_enabled = mode == "pe"
    bin_key, bin_path = select_binary(prof, ws, args.binary)
    cache_dir = get_cache_dir(prof, ws)
    db_path = get_db_path(cache_dir, bin_key)

    print(f"Skill Root: {SKILL_ROOT}")
    print(f"Workspace : {ws}")
    print(f"Game      : {prof.get('game', '?')} (engine={prof.get('engine', '?')})")
    print(f"Mode      : {mode}")
    if bin_path:
        print(f"Binary    : [{bin_key}] {bin_path} ({'OK' if os.path.isfile(bin_path) else 'MISSING'})")
    else:
        print(f"Binary    : none (db_key={bin_key})")
    if pe_enabled:
        print(f"Capstone  : {'OK' if HAS_CAPSTONE else 'MISSING'}")

    active = [
        f"{meta.get('name', mod_key)}({scope})"
        for scope, mod_key, _, mod, meta in discover_adapters(ws)
        if callable(getattr(mod, "matches", None)) and mod.matches(prof, ws)
    ]
    print(f"Adapters  : {', '.join(active) if active else ('none (PE core only)' if pe_enabled else 'none')}")

    ghidra: Optional[str] = None
    proj_ready: Optional[bool] = None
    if pe_enabled:
        ghidra, proj_ready, ghidra_str, jdk_str = format_tool_status(
            (prof.get("tools") or {}).get("ghidra_dir", ""),
            cache_dir=cache_dir,
            binary_key=bin_key,
        )
        print(f"Ghidra    : {ghidra_str}")
        print(f"JDK       : {jdk_str}")
    else:
        print("Ghidra    : skipped (mode=adapter-only)")

    counts: Optional[Dict[str, int]] = None
    health_warnings: List[str] = []
    if os.path.isfile(db_path):
        conn = sqlite3.connect(db_path)
        try:
            health_warnings, is_corrupted = _check_db_health(db_path, prof, bin_path, conn=conn)
            if is_corrupted:
                print(f"Index DB  : {db_path} (CORRUPTED)")
            else:
                all_tables = conn.execute(
                    "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
                vtab_names = {
                    name for name, sql in all_tables
                    if sql and sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE")
                }
                shadow_tables = {
                    f"{vt}_{suffix}"
                    for vt in vtab_names
                    for suffix in ("data", "idx", "content", "docsize", "config", "segments", "segdir", "stat")
                }
                skip_tables = {"meta", "sections", "rtti_bases", "vtable_entries", "function_chunks"} | shadow_tables
                counts = {}
                for tbl, _ in all_tables:
                    if tbl in skip_tables:
                        continue
                    try:
                        counts[tbl] = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0]
                    except sqlite3.Error:
                        continue
        finally:
            conn.close()
        if counts is not None:
            print(f"Index DB  : {db_path} ({os.path.getsize(db_path) / (1024*1024):.1f} MB)")
            shown_counts = (
                counts
                if pe_enabled
                else {k: v for k, v in counts.items() if v > 0 or k not in ("functions", "rtti_classes", "strings", "vtables", "xrefs")}
            )
            print("Stats     : " + (", ".join(f"{k}={v:,}" for k, v in shown_counts.items()) or "empty"))
    else:
        print("Index DB  : NOT BUILT (run `game_re.py index`)")

    for msg in health_warnings:
        print(f"[STALE / SETUP WARNING] {msg}")

    prot_warnings = _collect_protection_warnings(
        prof,
        bin_path if pe_enabled else "",
        stats=counts if pe_enabled else None,
    )
    _print_tool_guardrails(
        prof.get("engine", ""),
        bool(ghidra),
        ghidra_proj_ready=proj_ready,
        has_adapters=bool(active),
        pe_enabled=pe_enabled,
        protection_warnings=prot_warnings,
    )


def cmd_index(args: argparse.Namespace) -> None:
    ws, prof = find_profile(args.profile)
    pe_enabled = (get_analysis_mode(prof) == "pe") and not args.no_pe
    bin_key, bin_path = select_binary(prof, ws, args.binary, required=pe_enabled)
    db_path = get_db_path(get_cache_dir(prof, ws), bin_key)

    need_pe = False
    pe_stats: Optional[Dict[str, int]] = None
    if pe_enabled:
        if not os.path.isfile(bin_path):
            raise FileNotFoundError(
                f"Primary PE binary not found: {bin_path}. "
                'Set binaries in re-profile.json or switch to `mode: "adapter-only"` / `--no-pe`.'
            )
        need_pe = args.force or not os.path.isfile(db_path)
        if not need_pe:
            try:
                m = _read_db_meta(db_path)
                st = os.stat(bin_path)
                pe_done = m.get("pe_complete") == "1" or (
                    "pe_complete" not in m and bool(m.get("built_at"))
                )
                if (
                    m.get("mode") != "pe"
                    or not m.get("binary_path")
                    or not _is_same_path(m["binary_path"], bin_path)
                    or m.get("file_size") != str(st.st_size)
                    or m.get("mtime") != str(int(st.st_mtime))
                    or not pe_done
                ):
                    need_pe = True
            except sqlite3.Error:
                need_pe = True

        if need_pe:
            pe_stats = build_pe_index(bin_path, db_path, verbose=True)
        else:
            print(f"[index] PE index up-to-date: {db_path} (use --force to rebuild)")

        _print_protection_warnings(_collect_protection_warnings(prof, bin_path, stats=pe_stats))
    else:
        need_empty_init = args.force or not os.path.isfile(db_path)
        if not need_empty_init:
            try:
                m = _read_db_meta(db_path)
                if not args.no_pe and m.get("mode") != "adapter-only":
                    need_empty_init = True
            except sqlite3.Error:
                need_empty_init = True
        if need_empty_init:
            init_empty_db(db_path, binary_path=bin_path, force=True)
            print(f"[index] Initialized adapter-only DB (PE scan skipped): {db_path}")
        else:
            print(f"[index] Skipping PE binary scan (adapter-only mode): {db_path}")

    skip_set = {s.strip().lower() for s in (args.skip or "").split(",") if s.strip()}
    active_hooks = []
    for _, mod_key, _, mod, meta in discover_adapters(ws):
        name = meta.get("name", mod_key)
        if name.lower() in skip_set or mod_key.lower() in skip_set:
            continue
        matcher = getattr(mod, "matches", None)
        hook = getattr(mod, "on_index", None)
        if callable(hook) and (not callable(matcher) or matcher(prof, ws)):
            active_hooks.append(hook)

    if active_hooks:
        _set_index_complete(db_path, "0")
        for hook in active_hooks:
            sig = inspect.signature(hook)
            kwargs: Dict[str, Any] = {"verbose": True}
            if "force" in sig.parameters:
                kwargs["force"] = args.force or need_pe
            hook(db_path, prof, ws, bin_key, **kwargs)
    _set_index_complete(db_path, "1")


def cmd_class(args: argparse.Namespace) -> None:
    with _open_session(args) as (_, _, _, _, conn):
        wrapper_filter = (
            ""
            if args.all
            else "AND c.demangled NOT LIKE 'std::%_Ref_count%' "
        )
        suffix_pat = f"%::{args.query}"
        if args.exact:
            where_clause = "(LOWER(c.demangled) = LOWER(?) OR LOWER(c.demangled) LIKE LOWER(?))"
            where_params: Tuple[Any, ...] = (args.query, suffix_pat)
        else:
            where_clause = "(c.demangled LIKE ? OR c.mangled LIKE ?)"
            where_params = (f"%{args.query}%", f"%{args.query}%")

        rows = conn.execute(
            "SELECT c.id, c.demangled, COUNT(v.vtable_rva) AS vcnt "
            "FROM rtti_classes c LEFT JOIN vtables v ON v.class_id = c.id "
            f"WHERE {where_clause} {wrapper_filter}"
            f"GROUP BY c.id ORDER BY {_CLASS_RANK_ORDER}, LENGTH(c.demangled) ASC, vcnt DESC LIMIT ?",
            (*where_params, args.query, suffix_pat, args.limit),
        ).fetchall()
        if not rows:
            print(f"No RTTI classes matching '{args.query}'.")
            return

        for cid, demangled, vcnt in rows:
            print(f"\n[Class #{cid}] {demangled}  (vtables={vcnt})")
            if not args.detail:
                continue
            bases = conn.execute(
                "SELECT base_demangled, mdisp, pdisp, vdisp FROM rtti_bases WHERE class_id = ?",
                (cid,),
            ).fetchall()
            if bases:
                print("  Inheritance hierarchy:")
                for bd, mdisp, pdisp, vdisp in bases:
                    extra = f" (virtual pdisp={pdisp}, vdisp={vdisp})" if pdisp >= 0 else ""
                    print(f"    +0x{mdisp:04X}  {bd}{extra}")
            vts = conn.execute(
                "SELECT vtable_rva, subobject_offset, entry_count FROM vtables "
                "WHERE class_id = ? ORDER BY subobject_offset ASC",
                (cid,),
            ).fetchall()
            for vt_rva, sub_off, cnt in vts:
                print(f"  VTable 0x{vt_rva:X}  (subobject +0x{sub_off:X}, {cnt} slots):")
                slots = conn.execute(
                    "SELECT slot, func_rva FROM vtable_entries WHERE vtable_rva = ? ORDER BY slot LIMIT 40",
                    (vt_rva,),
                ).fetchall()
                for slot, fn_rva in slots:
                    print(f"    [{slot:3d}] (+0x{slot*8:03X})  {fmt_func_tag(conn, fn_rva)}")
                if cnt > 40:
                    print(f"    ... ({cnt - 40} more slots; run `game_re.py vtable 0x{vt_rva:X}`)")


def cmd_vtable(args: argparse.Namespace) -> None:
    with _open_session(args) as (_, _, _, _, conn):
        if args.target.lower().startswith("0x"):
            vt_rows = conn.execute(
                "SELECT v.vtable_rva, c.demangled, v.subobject_offset, v.entry_count "
                "FROM vtables v JOIN rtti_classes c ON c.id = v.class_id WHERE v.vtable_rva = ?",
                (resolve_rva(conn, args.target),),
            ).fetchall()
        else:
            suffix_pat = f"%::{args.target}"
            vt_rows = conn.execute(
                "SELECT v.vtable_rva, c.demangled, v.subobject_offset, v.entry_count "
                "FROM vtables v JOIN rtti_classes c ON c.id = v.class_id "
                f"WHERE c.demangled LIKE ? ORDER BY {_CLASS_RANK_ORDER}, LENGTH(c.demangled), v.subobject_offset LIMIT 8",
                (f"%{args.target}%", args.target, suffix_pat),
            ).fetchall()

        if not vt_rows:
            print(f"No vtables found for '{args.target}'.")
            return
        for vt_rva, demangled, sub_off, cnt in vt_rows:
            print(f"\nVTable 0x{vt_rva:X}  {demangled}  (subobject +0x{sub_off:X}, {cnt} slots)")
            for slot, fn_rva in conn.execute(
                "SELECT slot, func_rva FROM vtable_entries WHERE vtable_rva = ? ORDER BY slot LIMIT ?",
                (vt_rva, args.limit),
            ):
                print(f"  [{slot:3d}] (+0x{slot*8:03X})  {fmt_func_tag(conn, fn_rva)}")


def cmd_vtable_xrefs(args: argparse.Namespace) -> None:
    with _open_session(args) as (_, _, _, _, conn):
        if args.target.lower().startswith("0x"):
            vts = [(resolve_rva(conn, args.target), args.target, 0)]
        else:
            suffix_pat = f"%::{args.target}"
            vts = conn.execute(
                "SELECT v.vtable_rva, c.demangled, v.subobject_offset "
                "FROM vtables v JOIN rtti_classes c ON c.id = v.class_id "
                f"WHERE c.demangled LIKE ? ORDER BY {_CLASS_RANK_ORDER}, LENGTH(c.demangled), v.subobject_offset LIMIT 6",
                (f"%{args.target}%", args.target, suffix_pat),
            ).fetchall()
        for vt_rva, cls_name, sub_off in vts:
            refs = conn.execute(
                "SELECT DISTINCT from_func_rva, instr_rva FROM xrefs "
                "WHERE target_rva = ? AND kind = 'vtable' LIMIT 40",
                (vt_rva,),
            ).fetchall()
            print(f"\nVTable Xrefs for {cls_name} (+0x{sub_off:X}) @ 0x{vt_rva:X} ({len(refs)} refs):")
            for fn_rva, instr_rva in refs:
                print(f"  @0x{instr_rva:X} in {fmt_func_tag(conn, fn_rva)}")


def cmd_str(args: argparse.Namespace) -> None:
    with _open_session(args) as (_, _, _, _, conn):
        rows = conn.execute(
            "SELECT rva, encoding, text FROM strings WHERE text LIKE ? "
            "ORDER BY LENGTH(text) ASC LIMIT ?",
            (f"%{args.query}%", args.limit),
        ).fetchall()
        if not rows:
            print(f"No strings matching '{args.query}'.")
            return
        for rva, enc, txt in rows:
            preview = txt[:110].replace("\n", "\\n")
            print(f'0x{rva:08X} [{enc:5s}] "{preview}"')
            if args.xrefs:
                for fn_rva, instr_rva in conn.execute(
                    "SELECT DISTINCT from_func_rva, instr_rva FROM xrefs "
                    "WHERE target_rva = ? AND kind = 'str' LIMIT 15",
                    (rva,),
                ):
                    print(f"    <- @0x{instr_rva:X}  {fmt_func_tag(conn, fn_rva)}")


def _resolve_func_entry(conn: sqlite3.Connection, rva: int) -> Optional[int]:
    if has_table(conn, "function_chunks"):
        c = conn.execute(
            "SELECT func_begin FROM function_chunks WHERE chunk_begin <= ? AND chunk_end > ? "
            "ORDER BY chunk_begin DESC LIMIT 1",
            (rva, rva),
        ).fetchone()
        if c:
            return int(c[0])
    f = conn.execute(
        "SELECT begin_rva FROM functions WHERE begin_rva <= ? AND end_rva > ? "
        "ORDER BY begin_rva DESC LIMIT 1",
        (rva, rva),
    ).fetchone()
    return int(f[0]) if f else None


def cmd_func(args: argparse.Namespace) -> None:
    with _open_session(args) as (_, _, _, _, conn):
        rva = resolve_rva(conn, args.target)
        entry = _resolve_func_entry(conn, rva)
        row = (
            conn.execute(
                "SELECT begin_rva, end_rva, size, rtti_class, vtable_rva, vtable_slot "
                "FROM functions WHERE begin_rva = ?",
                (entry,),
            ).fetchone()
            if entry is not None
            else None
        )
        if not row:
            print(f"No .pdata function containing RVA 0x{rva:X}")
            return
        begin_rva, end_rva, size, rtti_cls, vt_rva, vt_slot = row
        img_base = get_image_base(conn)

        print(f"Function : {fmt_func_tag(conn, begin_rva)}")
        print(f"Range    : RVA 0x{begin_rva:X}..0x{end_rva:X} (VA 0x{img_base + begin_rva:X}, {size} bytes)")
        if rtti_cls:
            print(f"RTTI     : {rtti_cls} (vtable 0x{vt_rva:X} slot {vt_slot})")

        all_vts = conn.execute(
            "SELECT v.vtable_rva, c.demangled, v.subobject_offset, e.slot "
            "FROM vtable_entries e "
            "JOIN vtables v ON v.vtable_rva = e.vtable_rva "
            "JOIN rtti_classes c ON c.id = v.class_id "
            "WHERE e.func_rva = ? LIMIT 10",
            (begin_rva,),
        ).fetchall()
        if all_vts:
            print("VTable slots:")
            for vtr, cname, sub, slot in all_vts:
                print(f"  {cname} (+0x{sub:X}) vtable 0x{vtr:X} [slot {slot}]")

        strs = conn.execute(
            "SELECT DISTINCT s.rva, s.text FROM xrefs x JOIN strings s ON s.rva = x.target_rva "
            "WHERE x.from_func_rva = ? AND x.kind = 'str' LIMIT 20",
            (begin_rva,),
        ).fetchall()
        if strs:
            print(f"Strings referenced ({len(strs)}):")
            for srva, stxt in strs:
                print(f'  0x{srva:X}  "{stxt[:90]}"')

        callers = conn.execute(
            "SELECT DISTINCT from_func_rva, kind FROM xrefs "
            "WHERE target_rva = ? AND kind IN ('call','tail_jmp') LIMIT 25",
            (begin_rva,),
        ).fetchall()
        print(f"Callers ({len(callers)} shown):")
        for crva, kind in callers:
            print(f"  <- [{kind}] {fmt_func_tag(conn, crva)}")

        callees = conn.execute(
            "SELECT DISTINCT target_rva, kind FROM xrefs "
            "WHERE from_func_rva = ? AND kind IN ('call','tail_jmp') LIMIT 30",
            (begin_rva,),
        ).fetchall()
        print(f"Callees ({len(callees)} shown):")
        for trva, kind in callees:
            print(f"  -> [{kind}] {fmt_func_tag(conn, trva)}")


def _cmd_graph(args: argparse.Namespace, direction: str) -> None:
    with _open_session(args) as (_, _, _, _, conn):
        root = resolve_rva(conn, args.target)
        resolved = _resolve_func_entry(conn, root)
        if resolved is not None:
            root = resolved

        print(f"Root: {fmt_func_tag(conn, root)}")
        visited: Set[int] = {root}
        q = deque([(root, 0)])
        shown = 0
        arrow = "<-" if direction == "callers" else "->"
        sql = (
            "SELECT DISTINCT from_func_rva, kind FROM xrefs WHERE target_rva = ? AND kind IN ('call','tail_jmp') LIMIT ?"
            if direction == "callers"
            else "SELECT DISTINCT target_rva, kind FROM xrefs WHERE from_func_rva = ? AND kind IN ('call','tail_jmp') LIMIT ?"
        )
        while q and shown < args.limit:
            cur, depth = q.popleft()
            if depth >= args.depth:
                continue
            indent = "  " * (depth + 1)
            for nxt, kind in conn.execute(sql, (cur, args.limit)):
                shown += 1
                print(f"{indent}{arrow} [{kind}] {fmt_func_tag(conn, nxt)}")
                if nxt not in visited:
                    visited.add(nxt)
                    q.append((nxt, depth + 1))
                if shown >= args.limit:
                    break

        if direction == "callers" and shown == 0:
            vslots = conn.execute(
                "SELECT c.demangled, v.subobject_offset, v.vtable_rva, e.slot "
                "FROM vtable_entries e "
                "JOIN vtables v ON v.vtable_rva = e.vtable_rva "
                "JOIN rtti_classes c ON c.id = v.class_id "
                "WHERE e.func_rva = ? LIMIT 6",
                (root,),
            ).fetchall()
            if vslots:
                print("  (no direct call xrefs; virtual method — callers typically dispatch indirectly via vtable:)")
                for cname, sub_off, vt_rva, slot in vslots:
                    print(f"    {cname} (+0x{sub_off:X}) vtable 0x{vt_rva:X} slot [{slot}] (+0x{slot * 8:X})")


def cmd_disasm(args: argparse.Namespace) -> None:
    with _open_session(args, require_binary=True) as (_, _, _, bin_path, conn):
        rva = resolve_rva(conn, args.target)
        lines = disassemble_function(PEImage(bin_path), conn, rva, max_insns=args.max)
        print("\n".join(lines))


def _split_targets(targets: List[str]) -> List[str]:
    return [piece.strip() for raw in targets for piece in raw.split(",") if piece.strip()]


def cmd_fields(args: argparse.Namespace) -> None:
    with _open_session(args, require_binary=True) as (_, _, _, bin_path, conn):
        pe = PEImage(bin_path)
        func_items: List[Tuple[int, str, int]] = []
        seen_rvas: Set[int] = set()

        for tok in _split_targets(args.targets):
            if tok.lower().startswith(("0x", "id:")) or tok.isdigit():
                rva = resolve_rva(conn, tok)
                if rva not in seen_rvas:
                    seen_rvas.add(rva)
                    func_items.append((rva, f"0x{rva:X}", 0))
            else:
                suffix_pat = f"%::{tok}"
                rows = conn.execute(
                    "SELECT e.func_rva, c.demangled, v.subobject_offset, e.slot "
                    "FROM vtables v "
                    "JOIN rtti_classes c ON c.id = v.class_id "
                    "JOIN vtable_entries e ON e.vtable_rva = v.vtable_rva "
                    f"WHERE c.demangled LIKE ? ORDER BY {_CLASS_RANK_ORDER}, LENGTH(c.demangled), v.subobject_offset, e.slot",
                    (f"%{tok}%", tok, suffix_pat),
                ).fetchall()
                if not rows:
                    print(f"Warning: no RTTI vtable functions found for '{tok}'")
                    continue
                top_cls = rows[0][1]
                print(f"[fields] Auditing RTTI class: {top_cls}")
                for fn_rva, cname, sub_off, slot in rows:
                    if cname == top_cls and fn_rva not in seen_rvas:
                        seen_rvas.add(fn_rva)
                        sub_s = f"(+0x{sub_off:X})" if sub_off else ""
                        func_items.append((fn_rva, f"v[{slot}]{sub_s}@0x{fn_rva:X}", sub_off))

        if args.include_callees and func_items:
            extra: List[Tuple[int, str, int]] = []
            for fn_rva, _, sub_off in func_items:
                for (crva,) in conn.execute(
                    "SELECT DISTINCT target_rva FROM xrefs "
                    "WHERE from_func_rva = ? AND kind IN ('call','tail_jmp') LIMIT 15",
                    (fn_rva,),
                ):
                    if crva not in seen_rvas:
                        seen_rvas.add(crva)
                        extra.append((crva, f"callee@0x{crva:X}", sub_off))
            func_items.extend(extra[:60])

        if not func_items:
            print("No functions to audit.")
            return

        print(f"[fields] Scanning {len(func_items)} functions for [this + offset] accesses...")
        report = audit_fields_for_functions(pe, conn, func_items)
        if not report:
            print("No [this + offset] accesses detected.")
            return

        print(f"\n{'Offset':<10} {'Width':<10} {'Constants (set/cmp)':<28} {'Writers / Comparers / Readers'}")
        print("-" * 100)
        for off in sorted(report.keys()):
            info = report[off]
            sizes = ",".join(f"{s}B" for s in sorted(info["sizes"])) or "?"
            imms = ", ".join(sorted(info["imms"])[:6])
            parts = []
            if info["writers"]:
                parts.append(f"W:{','.join(sorted(info['writers'])[:3])}")
            if info["cmps"]:
                parts.append(f"CMP:{','.join(sorted(info['cmps'])[:3])}")
            if info["readers"]:
                parts.append(f"R:{','.join(sorted(info['readers'])[:3])}")
            print(f"+0x{off:<7X} {sizes:<10} {imms:<28} {' | '.join(parts)}")


def cmd_aob(args: argparse.Namespace) -> None:
    with _open_session(args, require_binary=True) as (_, _, _, bin_path, conn):
        rva = resolve_rva(conn, args.target)
        pat, blen, matches = generate_unique_aob(PEImage(bin_path), rva, min_bytes=args.min_bytes)
        print(f"Target  : {fmt_func_tag(conn, rva)}")
        print(f"Length  : {blen} bytes (matches in exec sections: {matches})")
        print(f"Pattern : {pat}")


def cmd_sdk(args: argparse.Namespace) -> None:
    ws, prof = find_profile(args.profile)
    sdk_dirs = prof.get("sdk_dirs", [])
    if not sdk_dirs:
        print("No sdk_dirs configured in re-profile.json")
        return
    q = args.query.lower()
    hits = 0
    for d in sdk_dirs:
        root = d if os.path.isabs(d) else os.path.join(ws, d)
        if not os.path.isdir(root):
            continue
        for dirpath, _, filenames in os.walk(root):
            for fn in filenames:
                if not fn.lower().endswith((".h", ".hpp", ".hxx", ".inl", ".cs")):
                    continue
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, ws).replace("\\", "/")
                if q in fn.lower():
                    print(f"[FILE] {rel}")
                    hits += 1
                    if hits >= args.limit:
                        return
                try:
                    with open(full, "r", encoding="utf-8", errors="ignore") as f:
                        for lineno, line in enumerate(f, 1):
                            if q in line.lower():
                                print(f"  {rel}:{lineno}: {line.strip()[:120]}")
                                hits += 1
                                if hits >= args.limit:
                                    return
                except OSError:
                    continue
    if hits == 0:
        print(f"No SDK matches for '{args.query}'.")


def cmd_ghidra_init(args: argparse.Namespace) -> None:
    ws, prof = find_profile(args.profile)
    bin_key, bin_path = select_binary(prof, ws, args.binary, required=True)
    headless = find_ghidra_headless((prof.get("tools") or {}).get("ghidra_dir", ""))
    if not headless:
        print(f"Ghidra not found. See {os.path.join(SKILL_ROOT, 'references', 'tools-setup.md')}")
        sys.exit(1)
    sys.exit(init_ghidra_project(headless, bin_path, get_cache_dir(prof, ws), bin_key, max_mem_gb=args.max_mem))


def cmd_decompile(args: argparse.Namespace) -> None:
    with _open_session(args, require_binary=True) as (ws, prof, bin_key, bin_path, conn):
        cache_dir = get_cache_dir(prof, ws)
        headless = find_ghidra_headless((prof.get("tools") or {}).get("ghidra_dir", ""))
        rvas = [resolve_rva(conn, tok) for tok in _split_targets(args.targets)]
        if not headless:
            print("Ghidra not installed; falling back to annotated disassembly.")
            pe = PEImage(bin_path)
            for rva in rvas:
                print("\n".join(disassemble_function(pe, conn, rva, max_insns=160)))
            return

    for rva, code in decompile_rvas(headless, bin_path, cache_dir, bin_key, rvas, force=args.force):
        print(f"\n{'=' * 72}\n// RVA 0x{rva:X}\n{'=' * 72}\n{code}")


def _pre_detect_workspace(argv: List[str]) -> Optional[str]:
    explicit = None
    for i, tok in enumerate(argv):
        if tok == "--profile" and i + 1 < len(argv):
            explicit = argv[i + 1]
            break
        if tok.startswith("--profile="):
            explicit = tok.split("=", 1)[1]
            break
    try:
        ws, _ = find_profile(explicit)
        return ws
    except FileNotFoundError:
        return None


def build_parser(workspace: Optional[str]) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="game_re",
        description="Cross-game reverse engineering index, audit, and decompilation CLI.",
    )
    p.add_argument("--profile", help="Explicit path to re-profile.json")
    p.add_argument("--binary", "-b", help="Target binary key from re-profile.json")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show workspace profile, index stats, active adapters, and tools")
    sub.add_parser("adapters", help="List all loaded workspace/local adapters")

    sp = sub.add_parser("init", help="Scaffold re-profile.json + re-kb/ for a game workspace")
    sp.add_argument("--game-dir", help="Path to installed game directory (defaults to cwd)")
    sp.add_argument("--workspace", help="Mod workspace root (defaults to cwd)")
    sp.add_argument("--engine", default="native-cpp", help="Engine label identified by the agent (e.g. unreal, unity-il2cpp, unity-mono, cryengine, re-engine, rage, native-cpp)")
    sp.add_argument("--main-binary", help="Explicit primary .exe/.dll path (absolute or relative to --game-dir)")
    sp.add_argument("--mode", choices=("pe", "adapter-only"), default=None, help="Analysis backend mode (defaults to 'adapter-only' for unity-mono or binary-less dirs, else 'pe')")
    sp.add_argument("--no-pe", action="store_true", help="Shorthand for --mode adapter-only")
    sp.add_argument("--index", action="store_true", help="Build SQLite index after creating profile")
    sp.add_argument("--force", action="store_true", help="Overwrite existing re-profile.json")
    sp.add_argument("--dry-run", action="store_true", help="Print profile without writing files")

    sp = sub.add_parser("index", help="Build or refresh SQLite static index + active adapters")
    sp.add_argument("--no-pe", action="store_true", help="Skip PE binary scan and run workspace adapters only")
    sp.add_argument("--force", action="store_true", help="Force rebuild of PE and adapter indexes")
    sp.add_argument("--skip", default="", help="Comma-separated adapter names to skip")

    sp = sub.add_parser("class", help="Search MSVC RTTI classes, inheritance, and vtables")
    sp.add_argument("query")
    sp.add_argument("--detail", "-d", action="store_true")
    sp.add_argument("--exact", "-e", action="store_true", help="Match exact class name (or trailing ::ClassName)")
    sp.add_argument("--all", action="store_true", help="Include std::_Ref_count wrapper classes")
    sp.add_argument("--limit", type=int, default=20)

    sp = sub.add_parser("vtable", help="Dump vtable slots for a class name or vtable RVA")
    sp.add_argument("target")
    sp.add_argument("--limit", type=int, default=160)

    sp = sub.add_parser("vtable-xrefs", help="Find constructors/functions referencing a class vtable")
    sp.add_argument("target")

    sp = sub.add_parser("str", help="Search indexed ASCII/UTF-16 strings")
    sp.add_argument("query")
    sp.add_argument("--xrefs", "-x", action="store_true")
    sp.add_argument("--limit", type=int, default=30)

    sp = sub.add_parser("func", help="Show function metadata, RTTI owner, strings, callers, and callees")
    sp.add_argument("target")

    for direction in ("callers", "callees"):
        sp = sub.add_parser(direction, help=f"Show {direction} of a function")
        sp.add_argument("target")
        sp.add_argument("--depth", type=int, default=1)
        sp.add_argument("--limit", type=int, default=40)

    sp = sub.add_parser("disasm", help="Annotated x64 disassembly of a function")
    sp.add_argument("target")
    sp.add_argument("--max", type=int, default=220)

    sp = sub.add_parser("fields", help="Audit [this + offset] accesses across a class or functions")
    sp.add_argument("targets", nargs="+", help="RTTI class name(s) and/or function RVAs / IDs")
    sp.add_argument("--include-callees", action="store_true")

    sp = sub.add_parser("aob", help="Generate a verified unique AOB signature pattern")
    sp.add_argument("target")
    sp.add_argument("--min-bytes", type=int, default=16)

    sp = sub.add_parser("sdk", help="Search configured SDK header directories")
    sp.add_argument("query")
    sp.add_argument("--limit", type=int, default=40)

    sp = sub.add_parser("ghidra-init", help="Run one-time Ghidra Headless analysis on target binary")
    sp.add_argument("--max-mem", type=int, default=None, help="Max JVM heap in GB (defaults to GHIDRA_HEADLESS_MAXMEM or 8)")

    sp = sub.add_parser("decompile", help="Decompile one or more functions via Ghidra (cached)")
    sp.add_argument("targets", nargs="+")
    sp.add_argument("--force", action="store_true")

    # Dynamically register subcommands from <workspace>/.re-adapters and <skill>/local_adapters
    ctx = make_adapter_ctx()
    for _, _, _, mod, _ in discover_adapters(workspace):
        reg = getattr(mod, "register_cli", None)
        if callable(reg):
            reg(sub, ctx)

    return p


def main() -> None:
    ws = _pre_detect_workspace(sys.argv[1:])
    parser = build_parser(ws)
    args = parser.parse_args()
    dispatch = {
        "init": cmd_init,
        "status": cmd_status,
        "adapters": cmd_adapters,
        "index": cmd_index,
        "class": cmd_class,
        "vtable": cmd_vtable,
        "vtable-xrefs": cmd_vtable_xrefs,
        "str": cmd_str,
        "func": cmd_func,
        "callers": lambda a: _cmd_graph(a, "callers"),
        "callees": lambda a: _cmd_graph(a, "callees"),
        "disasm": cmd_disasm,
        "fields": cmd_fields,
        "aob": cmd_aob,
        "sdk": cmd_sdk,
        "ghidra-init": cmd_ghidra_init,
        "decompile": cmd_decompile,
    }
    try:
        custom_handler = getattr(args, "_handler", None)
        if callable(custom_handler):
            custom_handler(args)
        else:
            dispatch[args.cmd](args)
    except Exception as exc:
        print(f"[error] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
