# Reverse Engineering Contract Template

Fill this out at the end of **Phase 2** before writing mod business logic.

---

## 1. Feature Goal & Scope
- **Target Feature**: `<concise description>`
- **Game / Binary Version**: `<game & binary hash/version>`
- **Subsystems Touched**: `<C++ classes, UI/SWF, Data/XML>`

## 2. Target Interfaces & Hooks

| Symbol / Role | Binary | RVA | Stable ID / AOB | Signature & Calling Conv | Purpose | Status |
|---|---|---|---|---|---|---|
| `C_Foo::Start` | `Game.dll` | `0x...` | `Symbol ID / 48 89 5C ...` | `bool(__fastcall*)(void*, int)` | Entry hook | `[VERIFIED]` |

## 3. Class Layout & Multiple Inheritance
- Primary class: `C_Foo` (vtable `0x...`)
- Secondary interfaces: `I_Bar` at `C_Foo + 0x??` (vtable `0x...`)
- Key fields (from `game_re.py fields` + disassembly):

| Base | Offset | Type | Meaning | Readers / Writers | Status |
|---|---|---|---|---|---|
| `C_Foo` | `+0x48` | `int32_t` | `m_state` (`0=Idle, 1=Dialog, 2=Active, 3=Sync`) | `Start`, `Update`, `Stop`, `PostSync` | `[VERIFIED]` |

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
- **All Callers of Hooked Functions**:
  - `<caller 1>` -> target flow? (Yes/No, filter rule)
  - `<caller 2>` -> non-target flow (e.g., cutscene/reading) -> **MUST PASS THROUGH**
- **Suppressed Original Callees & Side Effects**:
  - When bypassing `<orig fn>`, confirm whether `<lock/input/UI/audio cleanup>` still needs to run.

## 6. Threading & Safety
- Hook thread(s): `<Main / Render / Job>`
- Cross-thread synchronization plan: `<atomic / mutex / main-thread queue>`

## 7. Open `[UNVERIFIED]` Assumptions & Probe Plan
- [ ] `<Assumption 1>` -> Verify via minimal probe log in one test run.
- [ ] `<Assumption 2>` -> Verify via minimal probe log in one test run.
