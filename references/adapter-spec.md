# Adapter Extension Specification (`game-re`)

The core `game-re` repository stays **100% engine-agnostic** and does not track game/engine-specific adapters.
Custom adapters live outside the core repo in either:

1. **`<workspace>/.re-adapters/*.py`** *(Recommended)* — lives alongside `re-profile.json` and `re-kb/` in the game's mod workspace.
2. **`<SKILL_DIR>/local_adapters/*.py`** *(Optional, gitignored)* — machine-local adapters shared across multiple workspaces of the same engine.

## 1. Zero-Touch Plugin Discovery

`game_re.py` automatically scans `<workspace>/.re-adapters/*.py` (highest priority) and `<SKILL_DIR>/local_adapters/*.py` (excluding `_*.py`). You never edit core `game_re.py`.

### Required Metadata
```python
ADAPTER_META = {
    "name": "unity-il2cpp",
    "engines": ["unity-il2cpp"],          # or ["*"] for universal adapters
    "description": "Imports Il2CppDumper script.json symbols into SQLite index",
    "config_key": "il2cpp",               # optional key in re-profile.json
}
```

### Optional Lifecycle Hooks
```python
def matches(profile: dict, workspace: str) -> bool:
    """Return True if this adapter applies to the active re-profile.json."""
    return profile.get("engine") in ADAPTER_META["engines"] or bool(profile.get("il2cpp"))

def on_index(
    db_path: str,
    profile: dict,
    workspace: str,
    bin_key: str,
    verbose: bool = True,
    force: bool = False,
) -> None:
    """Called automatically during `game_re.py index`.
    Store a signature in `meta` to skip redundant work when `force=False`.
    """
    ...

def register_cli(subparsers, ctx) -> None:
    """Register adapter-specific subcommands on `game_re.py` (e.g. `id`, `pak-search`, `swf-search`).
    `ctx` exposes:
      ctx.skill_root, ctx.find_profile, ctx.select_binary, ctx.get_cache_dir,
      ctx.get_db_path, ctx.open_db, ctx.get_image_base, ctx.resolve_rva, ctx.fmt_func_tag
    """
    sp = subparsers.add_parser("my-cmd", help="...")
    sp.set_defaults(_handler=lambda args: ...)
```

## 2. SQLite Integration Rules

The core PE indexer creates only pure PE tables (`meta`, `sections`, `functions`, `rtti_classes`, `rtti_bases`, `vtables`, `vtable_entries`, `strings`, `xrefs`).
Each adapter is responsible for creating its own tables (`CREATE TABLE IF NOT EXISTS ...`) during `on_index`. To automatically enrich core commands (`disasm`, `func`, `callers`, `callees`, `fields`):

| Data Kind | Table Convention | Effect |
|---|---|---|
| Function / Method names by RVA (Il2CppDumper, PDB, MAP, UE SDK) | `UPDATE functions SET name = ? WHERE begin_rva = ?` | Immediately annotates `disasm`, `func`, `callers`, `callees` |
| Optional Stable Symbol IDs (KCSE, SKSE, SFSE) | Create & populate `address_lib(id, rva, name, kind, extra)` | Core auto-detects table presence to resolve numeric IDs and annotate calls |
| Custom archives / assets (`.pak`, `.bsa`, `.ba2`, `.utoc`) | Create adapter-owned table (e.g. `pak_files`) | Automatically counted in `game_re.py status` and queried by adapter CLI commands |

## 3. Common Engine Adapter Blueprints

| Engine / Format | Suggested Module | Responsibilities |
|---|---|---|
| **CSV Address Library** (KCSE / SKSE) | `address_lib.py` | Index CSV -> `address_lib`; register `id` command |
| **ZIP `.pak` Archives** (CryEngine) | `pak_index.py` | Index `.pak` -> `pak_files`; register `pak-search` / `pak-cat` |
| **Scaleform GFx** (CryEngine / Creation) | `scaleform_ffdec.py` | Wrap JPEXS `ffdec`; register `swf-export` / `swf-search` |
| **Unity IL2CPP** | `unity_il2cpp.py` | Import Il2CppDumper `script.json` -> `functions.name` |
| **Unity Mono** | `unity_mono.py` | Wrap `ilspycmd` on `Assembly-CSharp.dll`; register `mono-search` |
| **Unreal Engine 4/5** | `unreal_sdk.py` | Parse Dumper-7 / UE4SS SDK offsets & `UClass`/`UFunction` maps |
| **Bethesda Creation** | `creation_ba2.py` | Index `.bsa`/`.ba2` -> `pak_files`; extract Papyrus/SWF |
