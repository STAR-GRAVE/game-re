# game-re

Cross-game reverse engineering skill and local indexing toolkit for PC game modding (CryEngine, Unreal Engine 4/5, Unity Mono/IL2CPP, Creation Engine, and bare MSVC x64 C++ games).

Designed to work as a global Antigravity skill at `~/.gemini/config/skills/game-re` with zero per-machine hardcoded paths.

## What It Provides

- **Structured RE Workflow (`SKILL.md`)**: Four-source parallel discovery, mandatory 4-point closure gate (inheritance, state machine/lifecycle, callers/callees, threading), RE contract template, Probe-First verification, and per-game `re-kb/` knowledge compounding.
- **Fast x64 PE Static Indexer (`scripts/pe_engine.py`)**: Indexes `.pdata` functions, MSVC RTTI inheritance hierarchies & multiple-inheritance subobject offsets, vtables, strings, String/VTable Xrefs, and direct Call Graph into local SQLite in seconds.
- **Disassembly & Audit Tools (`scripts/disasm_tools.py`)**: Annotated x64 disassembly, `[this + offset]` state-machine field auditing, and verified unique AOB signature generation.
- **Pluggable Workspace Adapters**: Core stays 100% engine-agnostic; per-game/engine adapters live in `<workspace>/.re-adapters/` (or gitignored `local_adapters/`) and auto-register indexing hooks and CLI commands per `references/adapter-spec.md`.
- **Optional Ghidra Bridge (`scripts/ghidra_bridge.py`)**: Cached headless C pseudocode decompilation when Ghidra is installed.

## Install on a New Machine

Clone into your global Antigravity skills directory:

```powershell
git clone https://github.com/STAR-GRAVE/game-re.git "$HOME\.gemini\config\skills\game-re"
powershell -ExecutionPolicy Bypass -File "$HOME\.gemini\config\skills\game-re\scripts\bootstrap.ps1"
```

## Quick Usage

Inside any game mod workspace (or let the agent run `init` automatically):

```powershell
$skill = Join-Path $HOME '.gemini\config\skills\game-re'
$re = { & "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" @args }

& $re init --game-dir "D:\Games\MyGame" --engine native-cpp --index
& $re status
& $re class MyClass --detail
& $re fields MyClass
& $re func 0x123456
& $re disasm 0x123456
& $re aob 0x123456
```

See [references/tools-setup.md](./references/tools-setup.md) to optionally enable Ghidra (`decompile`).
