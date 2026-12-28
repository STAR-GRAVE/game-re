# Installing Optional Decompiler (JDK + Ghidra)

Core indexing, RTTI/vtable inspection, Call Graph, annotated disassembly, field auditing, and AOB generation work with **zero** external tools.

Install **Ghidra** (free, open-source) if you want cached **C pseudocode decompilation** (`game_re.py decompile`) for complex PGO/LTCG-optimized native functions across any C++ or Unity IL2CPP game.

> **Verified baseline**: **Ghidra 12.2** + **JDK 25** (Eclipse Temurin). Prefer this version for fresh installs; newer major releases may bump the minimum JDK or change headless analyzer options (run `game_re.py status` to verify compatibility).

## 1. Install Matching JDK (Required by Ghidra)

Match the JDK major version to your Ghidra release:
- **Ghidra 12.x** (verified: **12.2**): requires **JDK 25+**
- **Ghidra 11.2+**: requires **JDK 21+**

Using `winget` in PowerShell (for Ghidra 12.2):
```powershell
winget install --id EclipseAdoptium.Temurin.25.JDK -e
```
Restart your terminal (or let `game_re.py` auto-detect it under `C:\Program Files\Eclipse Adoptium\`) and verify:
```powershell
java -version
```

## 2. Install Ghidra

1. Download **Ghidra 12.2** (recommended verified release) from GitHub Releases:
   https://github.com/NationalSecurityAgency/ghidra/releases
2. Extract to a clean path without spaces, e.g. `E:\ghidra` or `D:\Tools\ghidra` (containing `support\analyzeHeadless.bat`).
3. Set environment variable `GHIDRA_HOME=E:\ghidra` (or set `"ghidra_dir": "E:/ghidra"` in your workspace's `re-profile.json`).
4. Verify readiness and run one-time headless analysis for the target binary:
   ```powershell
   $skill = "<SKILL_DIR>"
   & "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" status
   & "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" ghidra-init
   ```
   > Large binaries (~80+ MB) take ~20–60 minutes on the first full analysis and benefit from 16GB+ RAM. Once initialized, `game_re.py decompile <rva>` returns cached C pseudocode in seconds.
