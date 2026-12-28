---
name: game-re
description: >-
  Systematic, cross-game reverse engineering workflow and local indexing toolkit
  for PC game modding (CryEngine, Unreal Engine 4/5, Unity Mono/IL2CPP,
  Creation Engine, and bare MSVC x64 C++ games). Use whenever analyzing original
  game binaries, locating hooks/vtables/offsets/interfaces, decoding state machines,
  inspecting UI/Scaleform/assets, or auditing completeness before implementing a mod.
---

# Game Reverse Engineering (`game-re`)

This skill enforces a fast, thorough, cross-game reverse engineering pipeline designed to **cut exploration time** and **eliminate missed interfaces, edge branches, and rework loops**.

## Tool Entry Point (Portable Across Machines)

Let `<SKILL_DIR>` be the directory containing this `SKILL.md`.
Always invoke the CLI via the skill's isolated virtual environment so it runs offline with zero workspace pollution:

```powershell
# PowerShell (Windows):
$skill = "<SKILL_DIR>"
& "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" <command> [args]
```

## Phase -1: New Machine Cold-Start Bootstrap

On a brand-new machine (or whenever `<SKILL_DIR>\.venv\Scripts\python.exe` does not yet exist):

1. Run the portable bootstrap script once:
   ```powershell
   powershell -ExecutionPolicy Bypass -File "<SKILL_DIR>\scripts\bootstrap.ps1"
   ```
   - This creates the isolated `.venv` (`capstone`) and checks whether optional `JDK` / `Ghidra` is available on this machine.
2. **Missing Static RE Tool Policy (Ask Before Falling Back)**:
   - When the detected engine or current RE task would strongly benefit from an external static RE tool that is **not installed** on this machine (e.g., **Ghidra** for complex PGO/LTCG native functions, **Cpp2IL / Il2CppDumper** for Unity IL2CPP, **ilspycmd** for Unity Mono, **Dumper-7 / UE4SS** for Unreal Engine, or **JPEXS `ffdec`** for Scaleform UI):
     1. **Pause and ask the user first** — state concisely which tool is missing, what accuracy/speed gain it gives, and the shortest install command/link.
     2. **Only after the user declines or asks to proceed without installing**, fall back to zero-dependency alternatives (annotated Capstone disassembly, writing a lightweight pure-Python parser adapter in `<workspace>/.re-adapters/`, etc.).
   - Core indexing, RTTI/vtable inspection, Call Graph, annotated disassembly, Field-Access auditing, and AOB generation always work out of the box with zero external tools.

## Phase 0: New Game Cold-Start & Engine Routing

1. Check if the current workspace root has `re-profile.json`.
   - If present, `game_re.py` loads the configured binaries, SDK roots, active adapters, and `.re-cache/` index automatically.
   - If absent, **do not ask the user to hand-write JSON**. First inspect the game directory layout yourself (top-level folders, `Bin`/`Binaries`/`*_Data` DLLs/EXEs, asset packages, script folders) to accurately identify the engine (e.g., `unreal`, `unity-il2cpp`, `unity-mono`, `cryengine`, `creation`, `re-engine`, `native-cpp`) and primary binary, then initialize the workspace in one command:
     ```powershell
     & "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" init --game-dir "<installed-game-dir>" --engine "<engine>" --main-binary "<relative-or-abs-bin>" --index
     ```
     (See [engine-playbooks.md](./references/engine-playbooks.md) for engine-specific workflows and optional tool recommendations.)
2. **Early Anti-Cheat & Packer/DRM Check**:
   - While inspecting the game directory (and right after `index`/`status`), watch for **anti-cheat runtimes** (e.g., `EasyAntiCheat`, `BattlEye`, `Vanguard`) or **heavy packing/DRM** (e.g., abnormally large protection sections, encrypted `.text`, near-zero valid RTTI/strings/disassembly).
   - If detected, **warn the user immediately** before spending time on deep binary RE or proposing runtime hooks/probes — confirm whether to target an official offline/anti-cheat-disabled mode, pivot to data/asset-only modding, or stop. Never attempt to bypass DRM or anti-cheat.
3. **Workspace Adapter Discovery & Authoring Protocol (for game/engine-specific formats)**:
   - The core `game-re` repo stays adapter-free. Run `game_re.py adapters` to inspect adapters loaded from `<workspace>/.re-adapters/` (and optional gitignored `<SKILL_DIR>/local_adapters/`).
   - If the game uses engine-specific symbols, reflection SDKs, or archives (e.g., Address Library CSV, `.pak`/`.ba2`, Scaleform `.gfx`, Unity IL2CPP `script.json`, UE5 Dumper-7):
     1. Read [adapter-spec.md](./references/adapter-spec.md).
     2. Create a self-contained adapter in `<workspace>/.re-adapters/<format>.py` implementing `ADAPTER_META`, `matches`, `on_index`, and/or `register_cli`.
     3. `game_re.py` auto-discovers it with zero edits to the core skill; run `game_re.py index` to enrich SQLite (e.g. `functions.name` or adapter-owned tables).
4. Always check `<workspace>/re-kb/` **before** reversing anything from scratch.

## Phase 1: Four-Source Parallel Discovery

Never rely on a single layer (e.g., raw disassembly alone). Gather clues across all applicable layers in parallel (when your agent supports parallel read-only subagents, fan out across layers in parallel):

1. **SDK & Symbols**: Search community headers / SDK (`game_re.py sdk`) and symbol/ID adapters (if configured).
2. **Binary Static Index**: Query SQLite (`game_re.py class`, `vtable`, `vtable-xrefs`, `str`, `func`, `callers`, `callees`, `disasm`, `decompile`).
3. **Assets / Scripts / UI**: Search game archives, data tables, scripts, blueprints, or UI assets using workspace adapters (if configured).
4. **Prior Mods & `re-kb/`**: Reuse verified hooks, overlay/input bridges, and known engine quirks in the workspace.

## Phase 2: Mandatory Closure Audit (Exit Gate Before Coding)

**DO NOT write feature implementation code until all 4 closure checks pass.** Most mod rework happens because one of these four boundaries was left open:

1. **Class & Inheritance Closure**
   - Dump the full RTTI hierarchy, subobject offsets, and **every** vtable (primary + secondary multiple-inheritance sub-vtables) via `game_re.py class <pattern> --detail`.
   - Confirm exact `this` pointer adjustment when hooking an interface method vs concrete class method.
2. **State Machine & Lifecycle Closure**
   - Run `game_re.py fields <class_or_rva> [...]` to list **every read/write/compare** against `[this + offset]` across the class's methods.
   - Map all state enum values and explicitly verify all 5 lifecycle paths:
     `Enter/Start -> Active/Tick -> Normal Complete -> Cancel/Interrupt -> Abort / Save-Load / Level Unload`.
3. **Caller & Callee Boundary Closure**
   - **All Callers** (`game_re.py callers <rva>`): Check every caller of your hook target. Is the function reused by non-target features (e.g., cutscenes, NPCs, reading, fast travel)? Define exact filter conditions.
   - **All Callees** (`game_re.py callees <rva>`): If you suppress, skip, or replace an original function, inspect every callee it would have executed so you do not leak locks, input blocks, dialogs, audio, or camera states.
4. **Threading & Timing Closure**
   - Identify whether each hook runs on Main/Game Thread, Render/Present Thread, or Worker/Job Thread. Never invoke non-thread-safe engine/UI/Scaleform calls from the render thread—bridge via a main-thread tick queue.

## Phase 3: Sign the Reverse Engineering Contract

Before coding, write a concise RE Contract following [re-contract-template.md](./references/re-contract-template.md):

- Exact target table (`Symbol`, `RVA`, `Stable ID / AOB Pattern`, `Calling Convention & Signature`, `Hook Purpose`).
- Verified struct/offset table (distinguish **exact binary-verified** vs **SDK-assumed**).
- State machine diagram (Mermaid) & caller filter rules.
- Explicit **`[UNVERIFIED]`** list for every runtime assumption that static analysis cannot prove 100%.

## Phase 4: Probe-First Verification (When `[UNVERIFIED]` Exists)

If Phase 3 leaves critical `[UNVERIFIED]` runtime assumptions (e.g., enum runtime values, coordinate space units, callback firing order, pointer validity at hook time):

1. Build a **minimal logging probe** (hook + logger dumping args, key struct offsets, and call order) before writing full UI/business logic.
2. Have the user trigger the target flow once in-game and collect the log.
3. Resolve every `[UNVERIFIED]` item in one pass, then implement the full feature cleanly.

## Phase 5: Knowledge Base Compounding

After in-game verification succeeds, append newly verified, reusable engine facts (undocumented vtable slots, struct offsets, state machines, global singletons, engine pitfalls) to `<workspace>/re-kb/<subsystem>.md`.

## CLI Quick Reference

| Command | Purpose |
|---|---|
| `init --game-dir <dir> --engine <e> [--main-binary <p>] [--index]` | Scaffold `re-profile.json` + `re-kb/` with agent-identified engine & binary |
| `status` | Show active `re-profile.json`, index stats, active adapters, and installed tools |
| `adapters` | List all loaded workspace (`.re-adapters/`) and local (`local_adapters/`) adapters |
| `index [--force]` | Build/update SQLite index (PE + all matching adapters' `on_index` hooks) |
| `class <query> [--detail]` | Search RTTI classes, inheritance offsets, and vtable slots |
| `vtable <rva_or_class>` / `vtable-xrefs` | Dump full vtable slots or find constructors/destructors referencing a vtable |
| `str <query> [--xrefs]` | Search indexed strings and show functions referencing them |
| `func <rva_or_id>` | Show function metadata, bounds, RTTI owner, callers & callees |
| `callers <rva_or_id>` / `callees <rva_or_id>` | Inspect call graph neighborhood (supports `--depth 2`) |
| `disasm <rva_or_id> [--max 220]` | Annotated x64 disassembly (resolves strings, vtables, callees, symbols) |
| `fields <class_or_rva> [...]` | Audit `[this + offset]` reads/writes/immediates across a class or one/more RVAs (space- or comma-separated) |
| `aob <rva_or_id>` | Generate a unique wildcarded AOB signature pattern |
| `sdk <query>` | Search configured SDK headers |
| `ghidra-init` / `decompile <rva_or_id...>` | Initialize Ghidra project or decompile target functions to C pseudocode (cached) |

*(Engine/game-specific commands such as `id`, `pak-search`, `swf-search` are registered dynamically by workspace `.re-adapters/` plugins.)*

## References

- Engine-specific playbooks: [engine-playbooks.md](./references/engine-playbooks.md)
- Writing new engine adapters: [adapter-spec.md](./references/adapter-spec.md)
- RE Contract template: [re-contract-template.md](./references/re-contract-template.md)
- Installing optional Ghidra decompiler: [tools-setup.md](./references/tools-setup.md)
