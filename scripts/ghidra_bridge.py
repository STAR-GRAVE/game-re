"""Generic Ghidra Headless bridge for project creation and cached C decompilation."""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import List, Optional, Tuple


COMMON_GHIDRA_SEARCH = [
    r"C:\Tools\ghidra",
    r"D:\Tools\ghidra",
    r"E:\Tools\ghidra",
    r"C:\ghidra",
    r"D:\ghidra",
    r"E:\ghidra",
]


def find_ghidra_headless(configured_dir: str = "") -> Optional[str]:
    """Locate analyzeHeadless.bat (Windows) or analyzeHeadless (POSIX)."""
    candidates: List[str] = []
    if configured_dir:
        candidates.append(configured_dir)
    env_home = os.environ.get("GHIDRA_HOME", "")
    if env_home:
        candidates.append(env_home)

    which = shutil.which("analyzeHeadless.bat") or shutil.which("analyzeHeadless")
    if which:
        return which

    candidates.extend(COMMON_GHIDRA_SEARCH)
    for base in candidates:
        if not base or not os.path.exists(base):
            continue
        for rel in (
            os.path.join("support", "analyzeHeadless.bat"),
            os.path.join("support", "analyzeHeadless"),
            "analyzeHeadless.bat",
            "analyzeHeadless",
        ):
            p = os.path.join(base, rel)
            if os.path.isfile(p):
                return p
        # Also check versioned child folders like E:\Tools\ghidra_11.2_PUBLIC
        try:
            for entry in os.listdir(base):
                if entry.lower().startswith("ghidra"):
                    p = os.path.join(base, entry, "support", "analyzeHeadless.bat")
                    if os.path.isfile(p):
                        return p
        except OSError:
            pass
    return None


def ghidra_project_paths(cache_dir: str, binary_key: str) -> Tuple[str, str]:
    proj_dir = os.path.abspath(os.path.join(cache_dir, "ghidra_proj"))
    proj_name = f"re_{binary_key}"
    return proj_dir, proj_name


def init_ghidra_project(
    headless_bin: str,
    binary_path: str,
    cache_dir: str,
    binary_key: str,
    max_mem_gb: int = 8,
) -> int:
    """Import and analyze a binary once into a persistent headless Ghidra project."""
    proj_dir, proj_name = ghidra_project_paths(cache_dir, binary_key)
    os.makedirs(proj_dir, exist_ok=True)
    cmd = [
        headless_bin,
        proj_dir,
        proj_name,
        "-import",
        os.path.abspath(binary_path),
        "-overwrite",
        "-analysisTimeoutPerFile",
        "7200",
    ]
    env = os.environ.copy()
    env.setdefault("MAXMEM", f"{max_mem_gb}G")
    print(f"[ghidra] Running: {' '.join(cmd)}")
    proc = subprocess.run(cmd, env=env)
    return proc.returncode


def decompile_rvas(
    headless_bin: str,
    binary_path: str,
    cache_dir: str,
    binary_key: str,
    rvas: List[int],
    force: bool = False,
) -> List[Tuple[int, str]]:
    """Decompile one or more RVAs via Ghidra Headless, caching output per RVA."""
    proj_dir, proj_name = ghidra_project_paths(cache_dir, binary_key)
    dec_dir = os.path.abspath(os.path.join(cache_dir, "decompiled", binary_key))
    os.makedirs(dec_dir, exist_ok=True)

    missing: List[int] = []
    for rva in rvas:
        out_file = os.path.join(dec_dir, f"0x{rva:X}.c")
        if force or not os.path.isfile(out_file):
            missing.append(rva)

    if missing:
        gpr = os.path.join(proj_dir, f"{proj_name}.gpr")
        if not os.path.isfile(gpr):
            raise RuntimeError(
                f"Ghidra project not initialized at {gpr}. Run `game_re.py ghidra-init` first."
            )
        script_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra_scripts")
        rva_arg = ",".join(f"0x{r:X}" for r in missing)
        prog_name = os.path.basename(binary_path)
        cmd = [
            headless_bin,
            proj_dir,
            proj_name,
            "-process",
            prog_name,
            "-noanalysis",
            "-scriptPath",
            script_dir,
            "-postScript",
            "DecompileFunctions.java",
            dec_dir,
            rva_arg,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Ghidra decompile failed (exit {proc.returncode}):\n{proc.stderr[-1500:]}"
            )

    results: List[Tuple[int, str]] = []
    for rva in rvas:
        out_file = os.path.join(dec_dir, f"0x{rva:X}.c")
        if os.path.isfile(out_file):
            with open(out_file, "r", encoding="utf-8", errors="replace") as f:
                results.append((rva, f.read()))
        else:
            results.append((rva, f"// Failed to decompile RVA 0x{rva:X} (not a valid function?)\n"))
    return results
