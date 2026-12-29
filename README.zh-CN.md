# game-re

[English](./README.md) | 简体中文

面向 PC 游戏 Mod 开发的跨游戏逆向工程 Skill 与本地静态索引工具链（支持 CryEngine、Unreal Engine 4/5、Unity Mono/IL2CPP、Creation Engine 及原生 MSVC x64 C++ 游戏）。

遵循开放的 **Agent Skills** 规范（`SKILL.md` + `scripts/` + `references/`），可直接用于**任意** AI 编程 Agent（Claude Code、Codex、Cursor、Antigravity、Gemini CLI 等），也可作为独立命令行工具使用，不含任何机器硬编码路径。

## 核心能力

- **三段式逆向工作流（`SKILL.md`）**：将“一次性工作区初始化”（引擎/二进制探测、保护扫描、工具引导与适配器搭建）、“日常按风险分级的逆向流程”（多源检索、四点闭合审计、逆向契约模板、Probe-First 探针验证与 `re-kb/` 知识沉淀）与“按需工具链/技术栈升级复盘”清晰拆分，同时适配原生 C++ 与反射/脚本底座 Mod。
- **反作弊与加壳/保护护栏**：`init` / `status` / `index` 自动检测反作弊运行时（EAC、BattlEye、Vanguard、ACE 等）与 PE 保护特征（加壳段名、RWX 段、高熵代码段等）。
- **可选 x64 PE 静态索引器（`scripts/pe_engine.py`）**：数秒内将 `.pdata`、MSVC RTTI 继承树与子对象偏移、虚表、字符串、Xrefs 与调用图写入 SQLite；也支持 `--mode adapter-only`（`--no-pe`）跳过磁盘 PE/Ghidra，直接索引 Unity Mono、带保护游戏的运行期导出产物（Dumper-7 / REFramework TDB / NativeDB）或纯资产包。
- **反汇编与审计工具（`scripts/disasm_tools.py`）**：带符号/字符串/虚表注释的 x64 反汇编、`[this + offset]` 状态机字段读写审计，以及按指令边界对齐的唯一 AOB 特征码生成。
- **可插拔工作区适配器（Adapters）**：核心仓库保持 100% 引擎无关；针对特定游戏/引擎的适配器放在 `<workspace>/.re-adapters/`（或被 `.gitignore` 忽略的 `local_adapters/`），按 [references/adapter-spec.md](./references/adapter-spec.md) 自动挂载索引钩子与 CLI 子命令。
- **可选 Ghidra 反编译桥接（`scripts/ghidra_bridge.py`）**：本机安装 Ghidra 后，可按需无头反编译目标函数为 C 伪代码并缓存结果。

## 安装

根据你使用的 Agent 选择对应的全局 Skills 目录（也可克隆到任意目录用于项目内或独立 CLI）：

| Agent | 全局 Skills 路径（`$skill`） |
|---|---|
| **Claude Code** | `$HOME\.claude\skills\game-re` |
| **Codex / 通用 Agent Skills** | `$HOME\.agents\skills\game-re` |
| **Cursor** | `$HOME\.cursor\skills\game-re` |
| **Antigravity** | `$HOME\.gemini\config\skills\game-re` |
| **Gemini CLI** | `$HOME\.gemini\skills\game-re` |
| **其他 Agent / 独立 CLI** | 任意目录（引导 Agent 读取其中的 `SKILL.md` 即可） |

克隆仓库并运行一次初始化脚本（会自动创建隔离的 Python 3.11 `.venv` 并安装 `capstone`）：

```powershell
$skill = "$HOME\.agents\skills\game-re"   # 按上表替换为你所用 Agent 的路径
git clone https://github.com/STAR-GRAVE/game-re.git $skill
powershell -ExecutionPolicy Bypass -File "$skill\scripts\bootstrap.ps1"
```

## 快速上手

在任意游戏 Mod 工作区中运行（或直接交给 Agent 自动完成 `init` 与索引）：

```powershell
$skill = "<game-re-安装路径>"
$re = { & "$skill\.venv\Scripts\python.exe" "$skill\scripts\game_re.py" @args }

& $re init --game-dir "D:\Games\MyGame" --engine native-cpp --index
& $re status
& $re class MyClass --detail
& $re fields MyClass
& $re func 0x123456
& $re disasm 0x123456
& $re aob 0x123456
```

如需启用可选的 Ghidra C 伪代码反编译（`decompile`），请参阅 [references/tools-setup.md](./references/tools-setup.md)。
