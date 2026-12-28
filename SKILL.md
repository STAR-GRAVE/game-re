---
name: game-re
description: >-
  Systematic, cross-game reverse engineering workflow and local indexing toolkit
  for PC game modding (CryEngine, Unreal Engine 4/5, Unity Mono/IL2CPP,
  Creation Engine, and bare MSVC x64 C++ games). Use whenever designing a new mod
  feature that depends on game internals/assets/tables, verifying community SDK
  headers/offsets/ABIs, analyzing original game binaries, locating
  hooks/vtables/interfaces, decoding state machines, inspecting UI/Scaleform/archives,
  or auditing completeness before implementing a mod.
---

# Game Reverse Engineering (`game-re`)

This skill enforces a fast, thorough, cross-game reverse engineering pipeline designed to **cut exploration time** and **eliminate missed interfaces, edge branches, and rework loops**.

## Core Rules

1. **No Ad-Hoc RE Scripts**: Never write throwaway inline Python/Capstone/PowerShell scripts for PE parsing, disassembly, or repeated archive/CSV scans—run `game_re.py init --index` and put format parsers in `<workspace>/.re-adapters/`.
2. **Ask Before Skipping Tools or `ghidra-init`**: If `status`/`init` reports a missing static RE tool or an uninitialized Ghidra project, pause and ask the user before falling back or skipping (Phase 1.4).
3. **Hard Stop Before Coding**: Complete Phase 3 (Closure Audit) and get user sign-off on Phase 4 (RE Contract) before editing mod code—including read-only engine calls backed by a community SDK.

## Tool Entry Point (Portable Across Machines)

Let `<SKILL_DIR>` be the directory containing this `SKILL.md`.
Always invoke the CLI via the skill's isolated virtual environment so it runs offline with zero workspace pollution:

```powershell
# PowerShell (Windows):
$skill = "<SKILL_DIR>"
& "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" <command> [args]
```

## Phase 1: Environment, Workspace Init & Tool Readiness

Run this phase at the start of any RE or mod-design task (skip only steps already verified in the current workspace):

1. **Bootstrap Isolated `.venv` (New Machine Only)**:
   - If `<SKILL_DIR>\.venv\Scripts\python.exe` does not exist, run once:
     ```powershell
     powershell -ExecutionPolicy Bypass -File "<SKILL_DIR>\scripts\bootstrap.ps1"
     ```
2. **Initialize Workspace Profile & Static Index**:
   - Check whether the workspace root has `re-profile.json`.
   - If present, run `game_re.py status` to verify the binary, `re-cache/` index, active adapters, JDK, and Ghidra status.
   - If absent, **do not ask the user to hand-write JSON**. Inspect the game directory layout yourself (top-level folders, `Bin`/`Binaries`/`*_Data` DLLs/EXEs, asset archives, scripts) to identify the engine (`unreal`, `unity-il2cpp`, `unity-mono`, `cryengine`, `creation`, `re-engine`, `native-cpp`) and primary binary, then initialize and index in one command:
     ```powershell
     & "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" init --game-dir "<installed-game-dir>" --engine "<engine>" --main-binary "<relative-or-abs-bin>" --index
     ```
     Then run `game_re.py status`. (See [engine-playbooks.md](./references/engine-playbooks.md) for engine-specific workflows.)
3. **Early Anti-Cheat & Packer/DRM Check**:
   - Watch for **anti-cheat runtimes** (`EasyAntiCheat`, `BattlEye`, `Vanguard`) or **heavy packing/DRM** (abnormally large protection sections, encrypted `.text`, near-zero valid RTTI/strings/disassembly).
   - If detected, **warn the user immediately** before deep RE or proposing runtime hooks—confirm whether to target an offline/anti-cheat-disabled mode, pivot to data/asset-only modding, or stop. Never attempt to bypass DRM or anti-cheat.
4. **Static RE Tool & `ghidra-init` Policy (HARD STOP — Ask User First)**:
   - **Missing tool**: When the detected engine or current task would strongly benefit from an external static RE tool that is **not installed** (e.g., **Ghidra** for PGO/LTCG native binaries, **Cpp2IL / Il2CppDumper** for Unity IL2CPP, **ilspycmd** for Unity Mono, **Dumper-7 / UE4SS** for Unreal Engine, or **JPEXS `ffdec`** for Scaleform UI):
     1. **Pause and ask the user first** — state concisely which tool is missing, what accuracy/speed gain it gives, and the shortest install command/link (see [tools-setup.md](./references/tools-setup.md)).
     2. **Only after the user declines or asks to proceed without installing**, fall back to zero-dependency alternatives (annotated Capstone disassembly, pure-Python `.re-adapters/` parser, etc.).
   - **Ghidra installed, but project not initialized (`[project NOT initialized]`)**: Never silently skip or auto-launch `ghidra-init` (large binaries take ~20–60 min). Pause and ask the user with these 4 preset options:
     1. Run `ghidra-init` in the background while continuing the task
     2. Wait for `ghidra-init` to finish before continuing
     3. Skip `ghidra-init` for now and continue
     4. Other
   - Core indexing, RTTI/vtable inspection, Call Graph, annotated disassembly, Field-Access auditing, and AOB generation always work out of the box with zero external tools.
5. **Workspace Adapter Discovery & Authoring Protocol**:
   - The core `game-re` repo stays adapter-free. Run `game_re.py adapters` to inspect adapters in `<workspace>/.re-adapters/` (and optional gitignored `<SKILL_DIR>/local_adapters/`).
   - If the game uses engine-specific symbols, reflection SDKs, or archives (e.g., Address Library CSV, `.pak`/`.ba2`, Scaleform `.gfx`, Unity IL2CPP `script.json`, UE5 Dumper-7):
     1. Read [adapter-spec.md](./references/adapter-spec.md).
     2. Create a self-contained adapter in `<workspace>/.re-adapters/<format>.py` implementing `ADAPTER_META`, `matches`, `on_index`, and/or `register_cli`.
     3. Run `game_re.py index` to enrich SQLite (`functions.name`, `address_lib`, `pak_files`, etc.) with zero edits to core `game_re.py`.
6. **Check Existing Knowledge Base**:
   - Always inspect `<workspace>/re-kb/` **before** reversing anything from scratch.

## Phase 2: Four-Source Parallel Discovery

Never rely on a single layer (e.g., raw disassembly or community headers alone). Gather clues across all applicable layers in parallel:

1. **SDK & Symbols**: Search community headers / SDK (`game_re.py sdk`) and symbol/ID adapters (if configured).
2. **Binary Static Index**: Query SQLite (`game_re.py class`, `vtable`, `vtable-xrefs`, `str`, `func`, `callers`, `callees`, `disasm`, `decompile`).
3. **Assets / Scripts / UI**: Search game archives, data tables, scripts, blueprints, or UI assets using workspace adapters (e.g., `pak-search`, `pak-cat`).
4. **Prior Mods & `re-kb/`**: Reuse verified hooks, overlay/input bridges, and known engine quirks in the workspace.

## Phase 3: Mandatory Closure Audit (Exit Gate Before Coding)

**DO NOT write feature implementation code until all 4 closure checks pass.** Most mod rework happens because one of these boundaries was left open (this applies to **both hooked functions and read-only engine calls**—never trust SDK comments blindly for calling conventions, hidden `sret` returns, or vtable slot indices):

1. **Class, Inheritance & ABI Closure**
   - Dump the full RTTI hierarchy, subobject offsets, and **every** vtable (primary + secondary multiple-inheritance sub-vtables) via `game_re.py class <pattern> --detail --exact`.
   - Confirm exact `this` pointer adjustment (interface vs concrete class) and verify **exact x64 calling convention / hidden `sret` return pointers** via `disasm` / `decompile`.
2. **State Machine & Lifecycle Closure**
   - Run `game_re.py fields <class_or_rva> [...]` to list **every read/write/compare** against `[this + offset]` across the class's methods.
   - Map all state enum values / cooldown math and verify all 5 lifecycle paths:
     `Enter/Start -> Active/Tick -> Normal Complete -> Cancel/Interrupt -> Abort / Save-Load / Level Unload`.
3. **Caller & Callee Boundary Closure**
   - **All Callers** (`game_re.py callers <rva>`): For hooked functions, check every caller and define exact filter conditions so non-target flows (cutscenes, NPCs, reading, fast travel) pass through untouched. *(For pure read-only calls with no hooks, mark caller filtering N/A and verify instead how native callers invoke the API.)*
   - **All Callees** (`game_re.py callees <rva>`): Inspect callees of any suppressed/replaced function (to avoid leaking locks/UI/input/audio) AND callees of read-only helpers (to catch lazy updates or side effects, e.g., calendar/cooldown recalculation).
4. **Threading & Timing Closure**
   - Identify whether each hook or call runs on Main/Game Thread, Render/Present Thread, or Worker/Job Thread. Never invoke non-thread-safe engine/UI/Scaleform calls from the render thread—bridge via a main-thread tick queue and snapshot sharing.

## Phase 4: Sign the Reverse Engineering Contract (HARD STOP)

Before editing any mod source code:

1. Write a concise RE Contract in `<workspace>/re-kb/<feature>.md` following [re-contract-template.md](./references/re-contract-template.md):
   - Exact target table (`Symbol`, `RVA`, `Stable ID / AOB Pattern`, `Calling Convention & Signature`, `Purpose`, `Status`).
   - Verified struct/offset table (explicitly distinguishing **binary-verified** vs **SDK-assumed**).
   - State machine / lifecycle closure & caller/callee audit summary.
   - Explicit **`[UNVERIFIED]`** list for every runtime assumption that static analysis cannot prove 100%.
2. **HARD STOP — Present to User for Sign-Off**:
   - Summarize the RE Contract (highlighting verified pitfalls and any `[UNVERIFIED]` items) and **wait for the user's explicit approval** before modifying mod business logic (unless the user explicitly instructed to proceed straight to implementation without review).

## Phase 5: Probe-First Verification (When `[UNVERIFIED]` Exists)

If Phase 4 leaves critical `[UNVERIFIED]` runtime assumptions (e.g., enum runtime values, coordinate space units, callback firing order, pointer validity at hook time):

1. Build a **minimal logging probe** (hook/tick + logger dumping args, key struct offsets, and call order) before writing full UI/business logic.
2. Have the user trigger the target flow once in-game and collect the log.
3. Resolve every `[UNVERIFIED]` item in one pass, then implement the full feature cleanly.

## Phase 6: Knowledge Base Compounding

After in-game verification succeeds, append newly verified, reusable engine facts (undocumented vtable slots, ABI quirks, struct offsets, state machines, global singletons, engine pitfalls) to `<workspace>/re-kb/<subsystem>.md`.

## CLI Quick Reference

| Command | Purpose |
|---|---|
| `init --game-dir <dir> --engine <e> [--main-binary <p>] [--index]` | Scaffold `re-profile.json` + `re-kb/` + `re-cache/` with agent-identified engine & binary |
| `status` | Show active `re-profile.json`, index stats, active adapters, JDK/Ghidra readiness, and guardrails |
| `adapters` | List all loaded workspace (`.re-adapters/`) and local (`local_adapters/`) adapters |
| `index [--force]` | Build/update SQLite index (PE + all matching adapters' `on_index` hooks) |
| `class <query> [--detail] [--exact]` | Search RTTI classes (exact/suffix matches ranked first), inheritance offsets, and vtable slots |
| `vtable <rva_or_class>` / `vtable-xrefs` | Dump full vtable slots or find constructors/destructors referencing a vtable |
| `str <query> [--xrefs]` | Search indexed strings and show functions referencing them |
| `func <rva_or_id>` | Show function metadata, bounds, RTTI owner, callers & callees |
| `callers <rva_or_id>` / `callees <rva_or_id>` | Inspect call graph neighborhood (supports `--depth 2`; annotates virtual methods with no direct xrefs) |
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
