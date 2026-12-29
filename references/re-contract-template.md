# Reverse Engineering Contract Template

Use this template at the end of **Step 2 (Closure Audit)** to align with the user in **Step 3 (RE Contract)** before implementing new features, hooks, or risky engine-level changes.

---

## 1. Feature Goal & Scope
- **Target Feature**: `<concise description>`
- **Game / Version / Backend**: `<game & version>` | `<PE + Ghidra | Adapter-Only (UE4SS / REFramework / ScriptHook / Mono / Assets)>`
- **Subsystems Touched**: `<C++ classes / UObjects / TDB types / Native APIs / UI / Scripts / Data>`

## 2. Target Interfaces, Calls & Hooks

*(For Native PE backend fill `Binary / RVA / Stable ID or AOB / Calling Conv`; for Adapter-Only backend fill `Module or Framework / Target Path or Native Hash / Signature`.)*

| Symbol / Role | Binary / Framework | RVA / Hash / Path | Stable ID / AOB / Mapping | Signature & Calling Conv | Purpose (Hook / Read-Only Call / Asset) | Status |
|---|---|---|---|---|---|---|
| `C_Foo::Start` | `Game.dll` | `0x...` | `Symbol ID / 48 89 5C ...` | `bool(__fastcall*)(void*, int)` | Entry hook / Read-only call | `[VERIFIED]` |

## 3. Data Layout, Inheritance & Key State
- Primary class / type / script owner: `C_Foo` (vtable `0x...` or reflection/script type)
- Secondary interfaces / base classes (if applicable): `I_Bar` at `C_Foo + 0x??`
- Key fields / state properties (from `game_re.py fields` + disassembly, or reflection/decompiled script trace):

| Base / Owner | Offset / Property | Type | Meaning | Readers / Writers | Status |
|---|---|---|---|---|---|
| `C_Foo` | `+0x48` / `m_state` | `int32_t` | `0=Idle, 1=Dialog, 2=Active, 3=Sync` | `Start`, `Update`, `Stop`, `PostSync` | `[VERIFIED]` |

## 4. State Machine & 5-Path Lifecycle Closure

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Active : Start()
    Active --> Idle : Complete / Cancel / LevelUnload
```

- **Enter / Start**: `<entry point & preconditions>`
- **Active / Tick**: `<update loop & thread>`
- **Normal Complete**: `<completion callback & cleanup>`
- **Cancel / Interrupt**: `<user abort or forced interrupt>`
- **Abnormal / Save-Load / Level Unload**: `<how pointers/state reset safely>`

## 5. Caller & Callee Boundary Audit
- **All Callers of Hooked Functions** *(or native call-site verification for read-only calls)*:
  - `<caller 1>` -> target flow? (Yes/No, filter rule)
  - `<caller 2>` -> non-target flow (e.g., cutscene/reading) -> **MUST PASS THROUGH**
- **Suppressed / Invoked Callees & Side Effects**:
  - When bypassing `<orig fn>`, confirm whether `<lock/input/UI/audio cleanup>` still needs to run.
  - When calling a read-only engine helper, confirm whether its callees mutate state or recalculate lazy fields.

## 6. Threading & Safety
- Hook thread(s): `<Main / Render / Job>`
- Cross-thread synchronization plan: `<atomic / mutex / main-thread queue>`

## 7. Open `[UNVERIFIED]` Assumptions & Probe Plan
- [ ] `<Assumption 1>` -> Verify via minimal probe log in one test run.
- [ ] `<Assumption 2>` -> Verify via minimal probe log in one test run.
