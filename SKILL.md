---
name: game-re
description: >-
  Systematic, cross-game reverse engineering workflow and local indexing toolkit
  for PC game modding (CryEngine, Unreal Engine 4/5, Unity Mono/IL2CPP,
  Creation Engine, and bare MSVC x64 C++ games). Use whenever designing a new mod
  feature that depends on game internals/assets/tables, verifying community SDK
  headers/offsets/ABIs, analyzing original game binaries, locating
  hooks/vtables/interfaces, decoding state machines, inspecting UI/Scaleform/archives,
  auditing completeness before implementing a mod, or reviewing/upgrading an existing
  game RE workspace's tools, SDKs, and adapters.
---

# Game Reverse Engineering (`game-re`)

This skill provides a fast, cross-game reverse engineering & mod-engineering toolkit and workflow designed to **cut exploration time** and **eliminate missed interfaces, edge branches, and rework loops**.

It supports **two interchangeable backends**:

- **`mode: "pe"`** *(default for unpacked native C++ games)*: Offline x64 PE index (`.pdata`, RTTI, vtables, strings, xrefs, call graph), Capstone disassembly/field audit, and optional Ghidra decompilation.
- **`mode: "adapter-only"`** *(`--mode adapter-only` / `--no-pe`)*: Skips disk PE/Ghidra analysis and indexes offline artifacts exported by runtime/script frameworks (Unity Mono C#, Dumper-7/UE4SS SDK, REFramework TDB, ScriptHook NativeDB + `.ysc`, or pure assets) via `<workspace>/.re-adapters/`.

## Tool Entry Point & Routing

Let `<SKILL_DIR>` be the directory containing this `SKILL.md`. Always invoke the CLI via the skill's isolated virtual environment so it runs offline with zero workspace pollution:

```powershell
# PowerShell (Windows):
$skill = "<SKILL_DIR>"
& "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" <command> [args]
```

**Before starting any task, route by workspace state:**
1. **New machine** (no `<SKILL_DIR>\.venv\Scripts\python.exe`): run `powershell -ExecutionPolicy Bypass -File "<SKILL_DIR>\scripts\bootstrap.ps1"` once.
2. **Uninitialized workspace** (no `re-profile.json` in workspace root): **must complete [Part A: Workspace Initialization](#part-a-workspace-initialization-one-time-required) first.**
3. **Initialized workspace** (`re-profile.json` exists): go straight to **[Part B: RE & Modding Workflow](#part-b-re--modding-workflow-daily-use)**.
4. **Setup / toolchain review requested** (user asks what tools to add or how to upgrade/migrate their RE stack): run **[Part C: Toolchain & Setup Review](#part-c-toolchain--setup-review-on-demand)**.

---

## Core Principles

1. **Prefer Indexed Tooling**: Use `game_re.py` and `<workspace>/.re-adapters/` over throwaway PE/disasm/archive parsers; promote repeated ad-hoc queries into adapters.
2. **Scale Verification to Risk**: Run full closure & contract alignment for new features/hooks; use lightweight inline checks for small fixes or proven `re-kb/` / sibling-mod facts.
3. **Keep Clean Boundaries**: Never unpack/bypass anti-cheat or DRM; keep game-specific logic in `<workspace>/.re-adapters/` rather than editing core `game_re.py`.

---

## Part A: Workspace Initialization (One-Time, Required)

Run this full sequence whenever a game workspace has no `re-profile.json` yet (or when the user asks to re-initialize):

1. **Auto-Detect Game Layout & Build Initial Index**:
   - **Do not ask the user to hand-write `re-profile.json`.** Inspect the installed game directory (top-level folders, `Bin`/`Binaries`/`*_Data` DLLs/EXEs, asset archives, scripts) to identify the engine (`unreal`, `unity-il2cpp`, `unity-mono`, `cryengine`, `creation`, `re-engine`, `rage`, `native-cpp`) and primary binary, then initialize and index in one command:
     ```powershell
     # Unpacked native C++ binary (mode: "pe"):
     & "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" init --game-dir "<installed-game-dir>" --engine "<engine>" --main-binary "<relative-or-abs-bin>" --index
     # Protected / Denuvo / Arxan / Unity Mono / script-layer game (mode: "adapter-only"):
     & "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" init --game-dir "<installed-game-dir>" --engine "<engine>" --mode adapter-only --index
     ```
     Then run `game_re.py status`. (See [engine-playbooks.md](./references/engine-playbooks.md) for engine-specific layouts.)
2. **Anti-Cheat & Packer/DRM Check**:
   - `init`, `status`, and `index` automatically scan for anti-cheat runtimes and PE protection indicators (protector sections, RWX, high-entropy code/payload sections, sparse post-index density) and emit `[PROTECTION WARNING]` / `[ACTION REQUIRED]`.
   - Custom obfuscators (e.g., Arxan in RAGE) may leave partial plaintext on disk—combine automated warnings with engine knowledge and disassembly sanity checks.
   - If anti-cheat or heavy packing/DRM is present, **warn the user immediately** before deep RE or proposing hooks—confirm whether to switch to `mode: "adapter-only"` over exported reflection/script/asset artifacts, target an offline/anti-cheat-disabled mode, or stop.
3. **Engine Tool Onboarding & `ghidra-init` Prompt**:
   - *(Applies only when the tool fits the active backend—skip Ghidra prompts on `adapter-only` or protected disk binaries.)*
   - **Surface missing high-leverage tools**: Briefly inform the user about optional engine tools they may not know exist (e.g., **Ghidra** for unpacked PGO/LTCG binaries, **Cpp2IL / Il2CppDumper** for Unity IL2CPP, **ilspycmd** for Unity Mono, **Dumper-7 / UE4SS** for Unreal Engine, **JPEXS `ffdec`** for Scaleform UI), their benefit, and the shortest install command/link (see [tools-setup.md](./references/tools-setup.md)), letting them choose to install or proceed with zero-dependency fallbacks.
   - **Ghidra installed, `[project NOT initialized]`**: Do not auto-launch `ghidra-init` (large binaries take ~20–60 min) or silently skip it—ask the user whether to run it in the background, wait for it, or skip it for now.
4. **Initial Workspace Adapters (`.re-adapters/`)**:
   - Run `game_re.py adapters` to inspect existing adapters in `<workspace>/.re-adapters/` (and optional gitignored `<SKILL_DIR>/local_adapters/`).
   - If the game uses standard engine symbol/reflection/archive formats (e.g., Address Library CSV, `.pak`/`.ba2`, Unity IL2CPP `script.json`, UE5 Dumper-7), read [adapter-spec.md](./references/adapter-spec.md), add a self-contained adapter in `<workspace>/.re-adapters/<format>.py`, and run `game_re.py index`.

---

## Part B: RE & Modding Workflow (Daily Use)

For already-initialized workspaces, skip Part A onboarding prompts and work directly through the steps below (adding new `.re-adapters/` on demand if a task introduces a new asset/UI format):

> **Broken or Stale Setup Notice**: `game_re.py` checks index health on every query and prints `[STALE / SETUP WARNING]` to `stderr` if the DB is corrupted/incomplete or the binary/mode changed. On that warning, **boldly ask the user if they want to re-run `index` or Part A**, without blocking the current task.

### Step 1: Check `re-kb/` & Multi-Source Discovery

Always check `<workspace>/re-kb/` before reversing anything from scratch. Avoid relying on a single layer when behavior or semantics are non-obvious—cross-check across applicable layers in parallel:

1. **SDK & Symbols**: Search community headers / SDK (`game_re.py sdk`) and symbol/ID adapters (if configured).
2. **Binary Static Index**: Query SQLite (`game_re.py class`, `vtable`, `vtable-xrefs`, `str`, `func`, `callers`, `callees`, `disasm`, `decompile`).
3. **Assets / Scripts / UI**: Search game archives, data tables, scripts, blueprints, or UI assets using workspace adapters (e.g., `pak-search`, `pak-cat`).
4. **Prior Mods & `re-kb/`**: Reuse verified hooks, overlay/input bridges, and known engine quirks in the workspace.

### Step 2: Four-Point Closure Audit

Most mod rework happens because one of these four boundaries was left open. Run the full 4-point audit before implementing new features, hooks, or state-machine changes; for small bugfixes or defensive checks, verify just the relevant boundary (facts already proven in `re-kb/` or working sibling mods can be reused directly):

> **SDK "Pseudo-`VERIFIED`" Tip**: SDK/Wiki `VERIFIED` tags often only prove the *offset/slot*, not the *semantics or truth polarity*. Before relying on an unfamiliar boolean flag, enum, or getter (including mid-fix or in subagents), check at least one real writer or native caller via `game_re.py`.

1. **Interface, Inheritance & ABI Closure**
   - *PE backend*: Dump the full RTTI hierarchy, subobject offsets, and **every** vtable (primary + secondary) via `game_re.py class <pattern> --detail --exact`; confirm `this` pointer adjustment and **exact x64 calling convention / hidden `sret`** via `disasm` / `decompile`.
   - *Adapter-only backend*: Verify exact class/interface hierarchy, `UFunction` / TDB / Native hash & signature, parameter/return types, version mapping, and framework ABI rules (e.g., `ProcessEvent` params, Native arg packing, Harmony overloads).
2. **State Machine & Lifecycle Closure**
   - *PE backend*: Run `game_re.py fields <class_or_rva> [...]` to list every read/write/compare against `[this + offset]`.
   - *Adapter-only backend*: Trace all reads/writes of target state properties/flags across decompiled scripts/blueprints/C# (`.ysc`, `Assembly-CSharp`, Lua/TDB).
   - Map all state enum values / cooldown math and verify all 5 lifecycle paths:
     `Enter/Start -> Active/Tick -> Normal Complete -> Cancel/Interrupt -> Abort / Save-Load / Level Unload`.
3. **Caller & Callee Boundary Closure**
   - **All Callers** (`game_re.py callers <rva>`, or script/reflection xref search): For hooked functions, check every caller and define exact filter conditions so non-target flows (cutscenes, NPCs, reading, fast travel) pass through untouched. *(For pure read-only/Native calls with no hooks, mark caller filtering N/A and verify instead how vanilla callers/scripts invoke the API and handle preconditions.)*
   - **All Callees** (`game_re.py callees <rva>`, or inspecting target script/method body): Inspect callees of any suppressed/replaced function (to avoid leaking locks/UI/input/audio) AND callees/side effects of read-only helpers (e.g., lazy recalculation or global state mutation).
4. **Threading & Timing Closure**
   - Identify whether each hook or call runs on Main/Game Thread, Script/Fiber Thread, Render/Present Thread, or Worker/Job Thread. Never invoke non-thread-safe engine/UI/Scaleform/Native APIs from the render thread—bridge via a main-thread tick queue and snapshot sharing.

### Step 3: Reverse Engineering Contract (For New Features & Hooks)

For new features, new hooks, or risky architectural changes (skip full contract sign-off for small localized fixes or when the user asks to go straight to implementation):

1. Write a concise RE Contract in `<workspace>/re-kb/<feature>.md` following [re-contract-template.md](./references/re-contract-template.md):
   - Exact target table (`Symbol`, `RVA`, `Stable ID / AOB Pattern`, `Calling Convention & Signature`, `Purpose`, `Status`).
   - Verified struct/offset table (explicitly distinguishing **binary-verified** vs **SDK-assumed**).
   - State machine / lifecycle closure & caller/callee audit summary.
   - Explicit **`[UNVERIFIED]`** list for every runtime assumption that static analysis cannot prove 100%.
2. **Align With the User Before Coding**:
   - Summarize the RE Contract (highlighting verified pitfalls and any `[UNVERIFIED]` items) and confirm with the user before writing feature implementation code.

### Step 4: Probe-First Verification (When `[UNVERIFIED]` Exists)

If Step 3 leaves critical `[UNVERIFIED]` runtime assumptions (e.g., enum runtime values, coordinate space units, callback firing order, pointer validity at hook time):

1. Build a **minimal logging probe** (hook/tick + logger dumping args, key struct offsets, and call order) before writing full UI/business logic.
2. Have the user trigger the target flow once in-game and collect the log.
3. Resolve every `[UNVERIFIED]` item in one pass, then implement the full feature cleanly.

### Step 5: Knowledge Base Compounding

After in-game verification succeeds, append newly verified, reusable engine facts (undocumented vtable slots, ABI quirks, struct offsets, state machines, global singletons, engine pitfalls) to `<workspace>/re-kb/<subsystem>.md`.

---

## Part C: Toolchain & Setup Review (On-Demand)

Run this advisory review only when the user asks to check what RE tools they can add or whether their current workspace stack/adapters can be upgraded or simplified:

1. **Inventory Current Stack**: Run `game_re.py status` and `game_re.py adapters`; inspect `re-profile.json`, `.re-adapters/`, `sdk_dirs`, and `re-kb/`.
2. **Re-Surface Uninstalled / Uninitialized Tools**: Compare against [engine-playbooks.md](./references/engine-playbooks.md) and [tools-setup.md](./references/tools-setup.md) and clearly explain what optional tools are still missing or uninitialized (e.g., Ghidra / `ghidra-init`, Cpp2IL, ilspycmd, Dumper-7 / UE4SS, `ffdec`, FModel), what concrete workflow gap each solves, and the shortest setup step.
3. **Check Ecosystem & Migration Opportunities**: Inspect local SDK/adapter age and (if web search is available) check whether the game's modding ecosystem now offers better community SDKs, Address Libraries, dumpers, or script frameworks that could replace fragile custom `.re-adapters/` workarounds or improve coverage.
4. **Present a Prioritized Advisory List**: Group recommendations into **High-Value Additions / Upgrades**, **Optional Nice-to-Haves**, and **Already Optimal**—let the user decide what to install or migrate without making unrequested changes.

---

## CLI Quick Reference

| Command | Purpose |
|---|---|
| `init --game-dir <dir> --engine <e> [--main-binary <p>] [--mode pe\|adapter-only] [--index]` | Scaffold `re-profile.json` + `re-kb/` + `re-cache/` (runs anti-cheat/packer check; `--no-pe` is shorthand for `--mode adapter-only`) |
| `status` | Show active `re-profile.json`, backend mode, protection warnings, index stats, adapters, and tool guardrails |
| `adapters` | List all loaded workspace (`.re-adapters/`) and local (`local_adapters/`) adapters |
| `index [--no-pe] [--force]` | Build/update SQLite index (PE scan when enabled + all matching adapters' `on_index` hooks) |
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
