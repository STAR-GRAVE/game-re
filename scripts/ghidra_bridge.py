"""Generic Ghidra Headless bridge for project creation and cached C decompilation."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Dict, List, Optional, Tuple


COMMON_GHIDRA_SEARCH = [
    r"C:\Tools\ghidra",
    r"D:\Tools\ghidra",
    r"E:\Tools\ghidra",
    r"C:\ghidra",
    r"D:\ghidra",
    r"E:\ghidra",
]

COMMON_JDK_PARENTS = [
    r"C:\Program Files\Eclipse Adoptium",
    r"C:\Program Files\Java",
    r"C:\Program Files\Microsoft",
    r"C:\Program Files\Zulu",
]

_GHIDRA_SCRIPTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra_scripts")


def find_ghidra_headless(configured_dir: str = "") -> Optional[str]:
    """Locate analyzeHeadless.bat (Windows) or analyzeHeadless (POSIX)."""
    bin_names = (
        ("analyzeHeadless.bat", "analyzeHeadless")
        if os.name == "nt"
        else ("analyzeHeadless", "analyzeHeadless.bat")
    )
    candidates: List[str] = []
    if configured_dir:
        candidates.append(configured_dir)
    env_home = os.environ.get("GHIDRA_HOME", "")
    if env_home:
        candidates.append(env_home)

    for bn in bin_names:
        which = shutil.which(bn)
        if which:
            return which

    candidates.extend(COMMON_GHIDRA_SEARCH)
    for base in candidates:
        if not base or not os.path.exists(base):
            continue
        for rel in (
            *(os.path.join("support", bn) for bn in bin_names),
            *bin_names,
        ):
            p = os.path.join(base, rel)
            if os.path.isfile(p):
                return p
        # Also check versioned child folders like E:\Tools\ghidra_12.2_PUBLIC
        try:
            for entry in sorted(os.listdir(base), reverse=True):
                if entry.lower().startswith("ghidra"):
                    for bn in bin_names:
                        p = os.path.join(base, entry, "support", bn)
                        if os.path.isfile(p):
                            return p
        except OSError:
            pass
    return None


def get_ghidra_root(headless_bin: str) -> str:
    """Resolve the Ghidra installation root from analyzeHeadless(.bat)."""
    parent = os.path.dirname(os.path.abspath(headless_bin))
    return os.path.dirname(parent) if os.path.basename(parent).lower() == "support" else parent


def get_ghidra_requirements(headless_bin: str) -> Tuple[Optional[str], Optional[int]]:
    """Return (ghidra_version, min_java_major) parsed from Ghidra/application.properties."""
    app_props = os.path.join(get_ghidra_root(headless_bin), "Ghidra", "application.properties")
    version: Optional[str] = None
    min_java: Optional[int] = None
    if not os.path.isfile(app_props):
        return version, min_java
    try:
        with open(app_props, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = (p.strip() for p in line.split("=", 1))
                if k == "application.version":
                    version = v
                elif k == "application.java.min":
                    m = re.search(r"(\d+)", v)
                    if m:
                        min_java = int(m.group(1))
    except OSError:
        pass
    return version, min_java


def _probe_java_bin(java_bin: str) -> Optional[int]:
    """Run `java -version` and return the major JDK version."""
    if not java_bin or not os.path.isfile(java_bin):
        return None
    try:
        proc = subprocess.run(
            [java_bin, "-version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r'version\s+"(\d+)(?:\.(\d+))?', (proc.stderr or "") + "\n" + (proc.stdout or ""))
    if not m:
        return None
    first, second = int(m.group(1)), int(m.group(2) or 0)
    return second if first == 1 and second > 0 else first


def find_java_installations() -> List[Tuple[int, str]]:
    """Discover installed JDKs as [(major, java_home)] sorted newest-first."""
    exe_name = "java.exe" if os.name == "nt" else "java"
    cand_bins: List[str] = []

    env_home = os.environ.get("JAVA_HOME", "")
    if env_home:
        cand_bins.append(os.path.join(env_home, "bin", exe_name))

    which_java = shutil.which("java")
    if which_java:
        cand_bins.append(which_java)

    if os.name == "nt":
        for parent in COMMON_JDK_PARENTS:
            if not os.path.isdir(parent):
                continue
            try:
                for entry in os.listdir(parent):
                    cand_bins.append(os.path.join(parent, entry, "bin", exe_name))
            except OSError:
                pass

    seen_homes: set[str] = set()
    found: List[Tuple[int, str]] = []
    for jbin in cand_bins:
        abs_bin = os.path.abspath(jbin)
        home = os.path.dirname(os.path.dirname(abs_bin))
        norm = os.path.normcase(home)
        if norm in seen_homes:
            continue
        major = _probe_java_bin(abs_bin)
        if major is not None:
            seen_homes.add(norm)
            found.append((major, home))

    found.sort(key=lambda item: item[0], reverse=True)
    return found


def select_compatible_jdk(min_java: Optional[int] = None) -> Tuple[Optional[Tuple[int, str]], List[Tuple[int, str]]]:
    """Return (best_matching_jdk_or_None, all_discovered_jdks)."""
    jdks = find_java_installations()
    if not jdks:
        return None, []
    if min_java is None:
        return jdks[0], jdks
    for jdk in jdks:
        if jdk[0] >= min_java:
            return jdk, jdks
    return None, jdks


def ghidra_project_paths(cache_dir: str, binary_key: str) -> Tuple[str, str]:
    proj_dir = os.path.abspath(os.path.join(cache_dir, "ghidra_proj"))
    proj_name = f"re_{binary_key}"
    return proj_dir, proj_name


def has_ghidra_project(cache_dir: str, binary_key: str) -> bool:
    """Return True if a Ghidra headless project (.gpr) already exists for this binary."""
    proj_dir, proj_name = ghidra_project_paths(cache_dir, binary_key)
    return os.path.isfile(os.path.join(proj_dir, f"{proj_name}.gpr"))


def format_tool_status(
    configured_dir: str = "",
    cache_dir: Optional[str] = None,
    binary_key: Optional[str] = None,
) -> Tuple[Optional[str], Optional[bool], str, str]:
    """Return (headless_bin, proj_ready_or_None, ghidra_status_str, jdk_status_str)."""
    ghidra = find_ghidra_headless(configured_dir)
    if ghidra:
        gver, min_java = get_ghidra_requirements(ghidra)
        chosen, all_jdks = select_compatible_jdk(min_java)
        ver_tag = f" (v{gver}, requires JDK {min_java}+)" if gver and min_java else (f" (v{gver})" if gver else "")
        proj_ready: Optional[bool] = None
        proj_tag = ""
        if cache_dir and binary_key:
            proj_ready = has_ghidra_project(cache_dir, binary_key)
            proj_tag = " [project ready]" if proj_ready else " [project NOT initialized]"
        ghidra_str = f"{ghidra}{ver_tag}{proj_tag}"
        if chosen:
            ok_tag = " [OK]" if min_java is not None else ""
            jdk_str = f"JDK {chosen[0]} ({chosen[1]}){ok_tag}"
        else:
            found = ", ".join(f"JDK {m}" for m, _ in all_jdks) if all_jdks else "none"
            req = f"JDK {min_java}+" if min_java else "JDK"
            jdk_str = f"INCOMPATIBLE (detected: {found}; Ghidra requires {req})"
        return ghidra, proj_ready, ghidra_str, jdk_str

    _, all_jdks = select_compatible_jdk(None)
    jdk_str = f"JDK {all_jdks[0][0]} ({all_jdks[0][1]})" if all_jdks else "not installed"
    return None, None, "not installed (optional, see references/tools-setup.md)", jdk_str


def _build_ghidra_env(
    headless_bin: str,
    max_mem_gb: Optional[int] = None,
    default_mem_gb: int = 8,
) -> Dict[str, str]:
    """Validate JDK compatibility for Ghidra and build a ready subprocess environment."""
    ghidra_ver, min_java = get_ghidra_requirements(headless_bin)
    chosen, all_jdks = select_compatible_jdk(min_java)
    if chosen is None:
        found = ", ".join(f"JDK {m} ({h})" for m, h in all_jdks) if all_jdks else "none found"
        req = f"JDK {min_java}+" if min_java else "a 64-bit JDK"
        ver = f"Ghidra {ghidra_ver}" if ghidra_ver else "Installed Ghidra"
        install_hint = f"winget install --id EclipseAdoptium.Temurin.{min_java or 25}.JDK -e"
        raise RuntimeError(
            f"{ver} requires {req}, but no compatible JDK was found (detected: {found}).\n"
            f"Install with: {install_hint}"
        )

    env = os.environ.copy()
    _, java_home = chosen
    env["JAVA_HOME"] = java_home
    env["PATH"] = os.path.join(java_home, "bin") + os.pathsep + env.get("PATH", "")
    env.setdefault("GHIDRA_HOME", get_ghidra_root(headless_bin))

    # Ghidra 12+ reads GHIDRA_HEADLESS_MAXMEM / GHIDRA_MAXMEM (defaulting to 2G if unset);
    # older releases read MAXMEM. Set all three consistently.
    mem = (
        f"{max_mem_gb}G"
        if max_mem_gb is not None
        else (
            env.get("GHIDRA_HEADLESS_MAXMEM")
            or env.get("GHIDRA_MAXMEM")
            or env.get("MAXMEM")
            or f"{default_mem_gb}G"
        )
    )
    env["GHIDRA_HEADLESS_MAXMEM"] = mem
    env["GHIDRA_MAXMEM"] = mem
    env["MAXMEM"] = mem
    return env


def _run_ghidra(
    cmd: List[str],
    env: Dict[str, str],
    headless_bin: str,
    capture_output: bool = False,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=capture_output,
            text=capture_output,
        )
    except PermissionError as exc:
        raise RuntimeError(
            f"Permission denied launching Ghidra ({headless_bin}): {exc}\n"
            "If running inside a restricted terminal sandbox, retry outside the sandbox "
            "or grant execute access to the Ghidra and JDK directories."
        ) from exc


def init_ghidra_project(
    headless_bin: str,
    binary_path: str,
    cache_dir: str,
    binary_key: str,
    max_mem_gb: Optional[int] = None,
) -> int:
    """Import and analyze a binary once into a persistent headless Ghidra project."""
    proj_dir, proj_name = ghidra_project_paths(cache_dir, binary_key)
    env = _build_ghidra_env(headless_bin, max_mem_gb=max_mem_gb, default_mem_gb=8)
    os.makedirs(proj_dir, exist_ok=True)
    cmd = [
        headless_bin,
        proj_dir,
        proj_name,
        "-import",
        os.path.abspath(binary_path),
        "-overwrite",
        "-scriptPath",
        _GHIDRA_SCRIPTS_DIR,
        "-preScript",
        "ConfigureAnalysis.java",
        "-analysisTimeoutPerFile",
        "7200",
    ]
    print(f"[ghidra] JAVA_HOME: {env['JAVA_HOME']}")
    print(f"[ghidra] MAXMEM   : {env['GHIDRA_HEADLESS_MAXMEM']}")
    print(f"[ghidra] Running  : {' '.join(cmd)}")
    proc = _run_ghidra(cmd, env, headless_bin)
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

    missing = list(
        dict.fromkeys(
            rva
            for rva in rvas
            if force or not os.path.isfile(os.path.join(dec_dir, f"0x{rva:X}.c"))
        )
    )

    if missing:
        gpr = os.path.join(proj_dir, f"{proj_name}.gpr")
        if not os.path.isfile(gpr):
            raise RuntimeError(
                f"Ghidra project not initialized at {gpr}. Run `game_re.py ghidra-init` first."
            )
        env = _build_ghidra_env(headless_bin, default_mem_gb=4)
        prog_name = os.path.basename(binary_path)
        cmd = [
            headless_bin,
            proj_dir,
            proj_name,
            "-process",
            prog_name,
            "-readOnly",
            "-noanalysis",
            "-scriptPath",
            _GHIDRA_SCRIPTS_DIR,
            "-postScript",
            "DecompileFunctions.java",
            dec_dir,
            *(f"0x{r:X}" for r in missing),
        ]
        proc = _run_ghidra(cmd, env, headless_bin, capture_output=True)
        if proc.returncode != 0:
            err_out = (proc.stderr.strip() or proc.stdout.strip())[-1500:]
            raise RuntimeError(f"Ghidra decompile failed (exit {proc.returncode}):\n{err_out}")

    results: List[Tuple[int, str]] = []
    for rva in rvas:
        out_file = os.path.join(dec_dir, f"0x{rva:X}.c")
        if os.path.isfile(out_file):
            with open(out_file, "r", encoding="utf-8", errors="replace") as f:
                results.append((rva, f.read()))
        else:
            results.append((rva, f"// Failed to decompile RVA 0x{rva:X} (not a valid function?)\n"))
    return results
