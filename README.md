# game-re

English | [简体中文](./README.zh-CN.md)

Cross-game reverse engineering skill and local indexing toolkit for PC game modding (CryEngine, Unreal Engine 4/5, Unity Mono/IL2CPP, Creation Engine, and bare MSVC x64 C++ games).

Built in the open **Agent Skills** format (`SKILL.md` + `scripts/` + `references/`) so it works with **any** AI coding agent (Claude Code, Codex, Cursor, Antigravity, Gemini CLI, etc.) or directly as a standalone CLI, with zero per-machine hardcoded paths.

## What It Provides

- **Three-Part RE Workflow (`SKILL.md`)**: One-time workspace initialization (engine/binary detection, protection scan, tool onboarding, adapters), a risk-scaled daily RE workflow (multi-source discovery, 4-point closure audit, RE contract template, Probe-First verification, `re-kb/` compounding), and an on-demand toolchain/setup upgrade review—across both native C++ and reflection/script-layer modding.
- **Anti-Cheat & Protection Guardrails**: Automatically detects anti-cheat runtimes (EAC, BattlEye, Vanguard, ACE, etc.) and PE packer/DRM indicators (protector sections, RWX, high-entropy code) during `init`, `status`, and `index`.
- **Optional x64 PE Static Indexer (`scripts/pe_engine.py`)**: Indexes `.pdata` functions, MSVC RTTI hierarchies & subobject offsets, vtables, strings, xrefs, and Call Graph into SQLite in seconds—or pass `--mode adapter-only` (`--no-pe`) for Unity Mono, protected games (via Dumper-7/REFramework/NativeDB exports), or asset-only mods.
- **Disassembly & Audit Tools (`scripts/disasm_tools.py`)**: Annotated x64 disassembly, `[this + offset]` state-machine field auditing, and verified unique AOB signature generation.
- **Pluggable Workspace Adapters**: Core stays 100% engine-agnostic; per-game/engine adapters live in `<workspace>/.re-adapters/` (or gitignored `local_adapters/`) and auto-register indexing hooks and CLI commands per `references/adapter-spec.md`.
- **Optional Ghidra Bridge (`scripts/ghidra_bridge.py`)**: Cached headless C pseudocode decompilation when Ghidra is installed.

## Install

Pick the global skills directory for your agent (or any folder for standalone / project-local use):

| Agent | Global Skills Path (`$skill`) |
|---|---|
| **Claude Code** | `$HOME\.claude\skills\game-re` |
| **Codex / Open Agent Skills** | `$HOME\.agents\skills\game-re` |
| **Cursor** | `$HOME\.cursor\skills\game-re` |
| **Antigravity** | `$HOME\.gemini\config\skills\game-re` |
| **Gemini CLI** | `$HOME\.gemini\skills\game-re` |
| **Other Agents / Standalone** | Any directory (point the agent to `SKILL.md`) |

Clone the repo and run the one-time bootstrap script (creates an isolated Python 3.11 `.venv` with `capstone`):

```powershell
$skill = "$HOME\.agents\skills\game-re"   # replace with your agent's path from the table above
git clone https://github.com/STAR-GRAVE/game-re.git $skill
powershell -ExecutionPolicy Bypass -File "$skill\scripts\bootstrap.ps1"
```

## Quick Usage

Inside any game mod workspace (or let your agent run `init` automatically):

```powershell
$skill = "<path-to-game-re>"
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
