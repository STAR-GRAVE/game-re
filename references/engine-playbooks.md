# Engine-Specific Reverse Engineering Playbooks

Use this guide during **Part A (Workspace Initialization)** to choose the right discovery layers and workspace `.re-adapters/` for any PC game engine.

---

## 1. CryEngine / Warhorse-Style C++ Engines

- **Primary Binaries**: Main game DLL / EXE (e.g. `Bin/Win64*/<Game>.dll` or `CrySystem.dll`).
- **Characteristics**:
  - Heavy MSVC C++ with deep multiple inheritance (`I_*` interfaces implemented by `C_*` classes; secondary vtables have non-zero subobject offsets).
  - Often compiled with PGO/LTCG (inlined helpers, out-of-order basic blocks, aggressive register reuse).
  - UI layer is commonly Scaleform GFx (`.gfx`/`.swf` inside ZIP-based `.pak` archives); data layer is XML/Lua inside `Data/*.pak`.
- **Recommended Workspace Adapters (`.re-adapters/`)**:
  - Address Library CSV adapter (if community script extender provides stable IDs).
  - ZIP `.pak` archive indexer (`pak-search` / `pak-cat`).
  - Scaleform SWF exporter (via JPEXS `ffdec`, if modding Flash UI).
- **Common Pitfalls**:
  - Multiple-inheritance `this` pointer shift between interface (`I_*`) and concrete (`C_*`) pointers.
  - Render thread (`Present`) vs Main thread (`Update`) separation—never invoke non-thread-safe UI/3D engine APIs directly from `Present`.
  - Level unload / save-load invalidating cached entity or UI pointers.

---

## 2. Unreal Engine 4 / 5

- **Primary Binaries**: `<Game>/Binaries/Win64/<Game>-Win64-Shipping.exe`.
- **Characteristics**:
  - Rich runtime reflection (`GObjects`, `GNames`/`FNamePool`, `GWorld`, `UClass`, `UFunction`, `ProcessEvent`).
  - Blueprint logic + C++ native functions; UI is UMG / Slate.
- **Recommended Workflow**:
  - Use **Dumper-7** or **UE4SS** to dump C++ SDK headers & `UFunction` offsets, then point `sdk_dirs` in `re-profile.json` to the dumped SDK.
  - Use `game_re.py` PE index + Ghidra for native C++ internals outside reflection.
  - Prefer `ProcessEvent` or `UFunction` native function pointers before raw AOB hooks.
  - Assets: `FModel` / `retoc` for `.pak` / `.utoc` / `.ucas`.

---

## 3. Unity (Mono vs IL2CPP)

### 3a. Unity Mono
- **Detection**: `<Game>_Data/Managed/Assembly-CSharp.dll` exists.
- **Workflow**:
  - Skip x64 binary RE for managed game logic; decompile `Assembly-CSharp.dll` with `ilspycmd` (and mod via BepInEx + Harmony).
  - Still apply **Step 2 Closure Checks** (state machines, all callers, scene unload) and `re-kb/` documentation.

### 3b. Unity IL2CPP
- **Detection**: `GameAssembly.dll` + `<Game>_Data/il2cpp_data/Metadata/global-metadata.dat`.
- **Workflow**:
  - Prefer **Cpp2IL** (supports modern Unity 6 / metadata v31+) or **Il2CppDumper** (v24–v29) to produce `dump.cs` / `script.json` (ask the user if they want to install one first before falling back).
  - If the user prefers zero external tools and metadata is unencrypted, build a lightweight pure-Python workspace adapter in `.re-adapters/` that parses `global-metadata.dat` + `Il2CppCodeGenModule` tables in `GameAssembly.dll`.
  - Populate `functions.name` (including leaf functions via `INSERT OR IGNORE` + `UPDATE`) and optionally import `script.json` into Ghidra.

---

## 4. Creation Engine (Bethesda)

- **Primary Binaries**: Main x64 `.exe`.
- **Workflow**:
  - Add a workspace Address Library adapter + point `sdk_dirs` to `CommonLib*`.
  - Add a `.bsa`/`.ba2` archive adapter in `.re-adapters/` if inspecting UI SWF or Papyrus scripts.

---

## 5. Protected / Denuvo / Anti-Tamper Games (`mode: "adapter-only"`)

When `game_re.py status` reports heavy packing/DRM (e.g., Denuvo, VMProtect, Themida, Arxan/Digital.ai), **do not waste time running static PE indexing or Ghidra on the encrypted/obfuscated disk binary**, and never attempt to unpack or bypass DRM. Instead, initialize with `--mode adapter-only` (or `--no-pe`) and index **offline artifacts exported by established community runtime frameworks**:

- **Protected UE4 / UE5 (Denuvo)**: Dump SDK headers / `UClass` / `UFunction` tables at runtime using **Dumper-7** or **UE4SS**, point `sdk_dirs` to the dump, and index Blueprints/assets (`FModel`) via `.re-adapters/`.
- **RE Engine (Denuvo + Capcom titles)**: Use **REFramework** to dump the runtime TDB reflection metadata (`il2cpp_dump.json` / TDB JSON), then index TDB types/methods and `.pak` assets via `.re-adapters/`.
- **RAGE / Big-Studio Script Ecosystems (e.g., RDR2 / GTA V with Arxan)**: Skip `RDR2.exe` PE analysis; build `.re-adapters/` to index **ScriptHook NativeDB** headers, decompiled vanilla `.ysc` scripts, and **LML** `.meta`/`.xml` data files.
- **Keep Part B workflow principles intact**: Closure audits (5-path lifecycle, vanilla script caller conventions, thread/fiber safety), RE Contracts for new features/hooks, Probe-First logging, and `re-kb/` compounding apply identically.

---

## 6. Bare MSVC x64 C++ / Proprietary Engines (Unpacked)

- **Detection**: Unpacked native x64 binary with no community SDK or reflection dump available.
- **Workflow**:
  - Run `game_re.py init --game-dir "<GameDir>" --index` for instant RTTI hierarchy, vtables, strings, xrefs, call graph, and field audits.
  - Use `game_re.py aob <rva>` to generate version-resilient AOB patterns.
  - Use `game_re.py decompile <rva>` (Ghidra) for complex optimized functions.

---

## Minimal Baseline `re-profile.json` Schema

```json
{
  "game": "MyGame",
  "engine": "native-cpp",
  "mode": "pe",
  "game_dir": "D:/Games/MyGame",
  "cache_dir": "re-cache",
  "kb_dir": "re-kb",
  "binaries": {
    "Game": {
      "path": "D:/Games/MyGame/Game.exe",
      "default": true
    }
  },
  "sdk_dirs": [],
  "tools": {
    "ghidra_dir": ""
  }
}
```
*(Set `"mode": "adapter-only"`—or initialize with `--mode adapter-only` / `--no-pe`—for Unity Mono, protected/Denuvo/Arxan games, or pure reflection/script/asset workspaces. Workspace adapters in `.re-adapters/` may read additional keys such as `address_library`, `pak_dirs`, etc.)*
