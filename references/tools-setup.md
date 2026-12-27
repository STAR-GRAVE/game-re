# Installing Optional Decompiler (JDK 21 + Ghidra)

Core indexing, RTTI/vtable inspection, Call Graph, annotated disassembly, field auditing, and AOB generation work with **zero** external tools.

Install **Ghidra** (free, open-source) if you want cached **C pseudocode decompilation** (`game_re.py decompile`) for complex PGO/LTCG-optimized native functions across any C++ or Unity IL2CPP game.

## 1. Install JDK 21 (Required by Ghidra)

Using `winget` in PowerShell:
```powershell
winget install --id EclipseAdoptium.Temurin.21.JDK -e
```
Restart your terminal and verify:
```powershell
java -version
```

## 2. Install Ghidra

1. Download the latest Ghidra release zip from GitHub:
   https://github.com/NationalSecurityAgency/ghidra/releases
2. Extract to a clean path without spaces, e.g. `D:\Tools\ghidra` (containing `support\analyzeHeadless.bat`).
3. Set environment variable `GHIDRA_HOME=D:\Tools\ghidra` (or set `"ghidra_dir": "D:/Tools/ghidra"` in your workspace's `re-profile.json`).
4. Run one-time headless analysis for the target binary:
   ```powershell
   $skill = Join-Path $HOME '.gemini\config\skills\game-re'
   & "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" ghidra-init
   ```
   > Large binaries (~80+ MB) take ~20–60 minutes on the first full analysis and benefit from 16GB+ RAM. Once initialized, `game_re.py decompile <rva>` returns cached C pseudocode in seconds.
