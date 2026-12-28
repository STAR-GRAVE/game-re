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
    """Register adapter-specific subcommands on `game_re.py`.
    Exact `ctx` helper signatures:
      ctx.skill_root: str
      ctx.find_profile(explicit: Optional[str] = None) -> Tuple[str, Dict[str, Any]]  # (workspace, profile)
      ctx.get_analysis_mode(profile: Dict[str, Any]) -> str                         # "pe" or "adapter-only"
      ctx.select_binary(profile: Dict[str, Any], workspace: str, bin_key: Optional[str] = None, required: bool = False) -> Tuple[str, str]  # (db_key, abs_path_or_empty)
      ctx.get_cache_dir(profile: Dict[str, Any], workspace: str) -> str
      ctx.get_db_path(cache_dir: str, bin_key: str) -> str
      ctx.open_db(db_path: str) -> sqlite3.Connection
      ctx.get_image_base(conn: sqlite3.Connection) -> int
      ctx.resolve_rva(conn: sqlite3.Connection, token: str) -> int
      ctx.fmt_func_tag(conn: sqlite3.Connection, rva: int) -> str
    """
    sp = subparsers.add_parser("my-cmd", help="...")
    sp.set_defaults(_handler=lambda args: ...)
```

## 2. SQLite Integration Rules

The core PE indexer creates only pure PE tables (`meta`, `sections`, `functions`, `function_chunks`, `rtti_classes`, `rtti_bases`, `vtables`, `vtable_entries`, `strings`, `xrefs`).
In **`"mode": "adapter-only"` (`--mode adapter-only` / `--no-pe`)**, core `game_re.py index` skips the PE scan and initializes the same empty schema (including `meta`), then invokes every matching adapter's `on_index` identically—so adapters can target runtime-dumped reflection JSON/SDKs, decompiled scripts, or archives even on protected/Denuvo/Mono games.
Each adapter is responsible for creating its own tables (`CREATE TABLE IF NOT EXISTS ...`) during `on_index`. To automatically enrich core commands (`disasm`, `func`, `callers`, `callees`, `fields`):

| Data Kind | Table Convention | Effect |
|---|---|---|
| Function / Method names by RVA (Il2CppDumper, Cpp2IL, PDB, MAP, UE SDK) | `INSERT OR IGNORE INTO functions(begin_rva, end_rva, size, name) VALUES (rva, rva + 1, 0, name)` followed by `UPDATE functions SET name = ? WHERE begin_rva = ?` | Annotates both `.pdata` functions and **leaf (no-`.pdata`) functions** in `disasm`, `func`, `callers`, `callees` |
| Optional Stable Symbol IDs (KCSE, SKSE, SFSE) | Create & populate `address_lib(id, rva, name, kind, extra)` | Core auto-detects table presence to resolve numeric IDs (`id:123` / `123`) and annotate calls |
| Custom archives / assets (`.pak`, `.bsa`, `.ba2`, `.utoc`) | Create adapter-owned table (e.g. `pak_files`) | Automatically counted in `game_re.py status` and queried by adapter CLI commands |

### Exact Schemas & Incremental Skip Pattern

Core `game_re.py` queries `address_lib` directly with `SELECT rva FROM address_lib WHERE id = ?` and `SELECT id, name FROM address_lib WHERE rva = ?`. Use this exact schema and incremental `meta` signature check in `on_index`:

```sql
CREATE TABLE IF NOT EXISTS address_lib (
    id INTEGER PRIMARY KEY,
    rva INTEGER,
    name TEXT,
    kind TEXT,
    extra TEXT
);
CREATE INDEX IF NOT EXISTS idx_address_lib_rva ON address_lib(rva);

-- Example archive table (adapter-owned):
CREATE TABLE IF NOT EXISTS pak_files (
    pak TEXT NOT NULL,
    entry TEXT NOT NULL,
    size INTEGER NOT NULL,
    PRIMARY KEY (pak, entry)
);
CREATE INDEX IF NOT EXISTS idx_pak_files_entry ON pak_files(entry);
```

```python
# Incremental skip pattern inside on_index(db_path, profile, workspace, bin_key, verbose=True, force=False):
sig_key = "adapter_sig_<name>"
row = conn.execute("SELECT value FROM meta WHERE key = ?", (sig_key,)).fetchone()
if not force and row and row[0] == current_sig:
    return
# ... rebuild table ...
conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (sig_key, current_sig))
conn.commit()
```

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
