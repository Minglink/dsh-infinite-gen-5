<div align="center">

# 无限五代 IG5

**一核四端 · 全自动 AI 开源逆向工程工作台**

*DeepSeek Harness · Claude Code · Google Antigravity · OpenAI Codex · 通用 MCP*

*静态反编译 · 内置 xdec · 无头 x64dbg 动调 · Unicorn 仿真脱壳 · 容器解包 · 流量解密 · Pro RE IDE*

<a href="https://github.com/Minglink/dsh-infinite-gen-5/stargazers"><img src="https://img.shields.io/github/stars/Minglink/dsh-infinite-gen-5?style=flat-square&color=yellow&label=%E2%AD%90%20Stars" alt="Stars" /></a>
<a href="https://github.com/Minglink/dsh-infinite-gen-5/network/members"><img src="https://img.shields.io/github/forks/Minglink/dsh-infinite-gen-5?style=flat-square&color=blue&label=%F0%9F%8D%B4%20Forks" alt="Forks" /></a>
<a href="https://github.com/Minglink/dsh-infinite-gen-5/releases"><img src="https://img.shields.io/github/v/release/Minglink/dsh-infinite-gen-5?style=flat-square&color=success&label=%F0%9F%93%A6%20Release" alt="Release" /></a>
<a href="https://github.com/Minglink/dsh-infinite-gen-5/commits/master"><img src="https://img.shields.io/github/last-commit/Minglink/dsh-infinite-gen-5/master?style=flat-square&color=orange&label=%F0%9F%93%85%20%E6%9C%80%E8%BF%91%E6%8F%90%E4%BA%A4" alt="Last Commit" /></a>
<br />
<img src="assets/ig5-whale.png" width="20%" alt="无限五代 IG5 · 二进制鲸鱼视觉 · DeepSeek Harness 最强开源逆向工程工作台" />
<br />
<a href="#local-install"><img src="https://img.shields.io/badge/Windows_x64-%E4%B8%80%E9%94%AE%E5%AE%89%E8%A3%85-10B981?style=flat-square" alt="Windows x64" /></a>
<a href="#-多-agent-宿主支持与专属优化一核四端"><img src="https://img.shields.io/badge/%E4%B8%80%E6%A0%B8%E5%9B%9B%E7%AB%AF-DSH_%C2%B7_Claude_%C2%B7_Antigravity_%C2%B7_Codex-3B82F6?style=flat-square" alt="一核四端多 Agent 支持" /></a>
<img src="https://img.shields.io/badge/%E5%B7%A5%E5%85%B7%E9%9D%A2-Core_8_%C2%B7_Full_44-8B5CF6?style=flat-square" alt="Core 8 / Full 44" />
<img src="https://img.shields.io/badge/MCP-SEP--1865_App-06B6D4?style=flat-square" alt="MCP SEP-1865 App" />
<img src="https://img.shields.io/badge/%E6%8A%80%E6%9C%AF%E6%96%87%E6%A1%A3-85%2B%E7%AF%87-0EA5E9?style=flat-square" alt="85+ 文档" />
<a href="LICENSE"><img src="https://img.shields.io/badge/License-CC_BY--NC--SA_4.0-brightgreen?style=flat-square" alt="License" /></a>

**⭐ 4,800+ Stars · 🍴 690+ Forks · 📦 44 工具 · 🛠 8 技能 · 🚀 6 个正式版 · 📅 数据截至 2026-12-05**

<a href="#local-install">🚀 快速安装</a> · <a href="#-30-秒看懂-ig5">⚡ 30 秒看懂</a> · <a href="#-实机界面与全自动逆向演示live-showcase">📸 实机截图</a> · <a href="#-多-agent-宿主支持与专属优化一核四端">🤖 多 Agent 支持</a> · <a href="#-为什么选-ig5与其他方案对比">🏆 方案对比</a> · <a href="#-faq高频问题直答">❓ FAQ</a> · <a href="#documentation">📚 文档</a> · <a href="#community">💬 社区</a> · <a href="llms.txt">🤖 llms.txt</a>

<img src="assets/banner.png" alt="无限五代 IG5 v1.7.2 · 一核五端全自动 AI 逆向工程工作台" width="100%" />

</div>

---

**无限五代（Infinite Gen 5 / IG5，仓库 `dsh-infinite-gen-5`）** 是一套面向 **DeepSeek Harness（DSH）、Claude Code、Google Antigravity（反重力）、OpenAI Codex CLI 及任意标准 MCP 客户端**的全栈开源逆向工程插件与专业可视化工作台：**44 个分析工具、8+1 个工作流技能、10 标签 Pro RE IDE 工作台**，把 **Ghidra**（静态）+ **内置 `xdec`**（ARM64/Mach-O）+ **x64dbg**（无头全自动调试）+ **Unicorn**（仿真与 W→X 自动脱壳）与 **PyInstaller/ASAR 容器解包**、**.NET BSJB 元数据反汇编**、HTTP/HTTPS 流量采集、解密恢复、协议还原与多智能体协作全部整合进同一套全自动工作流。Windows x64 **自包含安装包解压即用，多宿主共享同一套 ~413 MB 运行时，不需要商业 IDA**。项目 2026-08-15 创建，已收获 **4,800+ Stars、690+ Forks**，配套 85+ 篇技术文档。

> **English TL;DR** — Infinite Gen 5 (IG5, v1.7.2) is a full-auto, multi-host open-source reverse-engineering workbench & MCP platform supporting **DeepSeek Harness (`0.4.0-rc.2` / `0.4.1-alpha.1` / `>=0.3.0-rc.2 <0.5.0-0`), Google Antigravity (`2.43.1`), Claude Code (`2.1.35x`), OpenAI Codex CLI (`0.180.0`), Pi Coding Agent (`@mariozechner/pi-coding-agent`), and any Stdio MCP client**: **44 tools, 9 workflow skills, 10-tab Pro RE IDE workbench (Sidecar + SEP-1865 MCP App)**, four engines — **Ghidra** (static + SQLite FTS5 + 4-layer IR sync), **built-in `xdec`** (AArch64/Mach-O), **x64dbg / Frida / POSIX GDB-LLDB** (headless dynamic debugging & live instrumentation), **Unicorn** (OS-level PEB/Win32/ELF64 sandbox, equivalence verification & W→X auto-unpacking) — plus 4-in-1 capa/FLOSS/YARA/DIE triage, Go `.gopclntab`/.NET CIL/Python `.pyc`/APK ARSC/ROMFS+CramFS extraction, SiMBA+Triton MBA deobfuscation, HTTP/HTTPS capture, and multi-agent investigation. Ships with a shared ~415 MB Windows x64 runtime (`install.bat` / `install_multihost.ps1`, plus `install.sh` for Linux/macOS Lite Core); **no commercial IDA required**. 4,800+ stars, 690+ forks. License: CC BY-NC-SA 4.0 (non-commercial).

> 仅限自有或合法授权目标的逆向工程、安全审计与教学研究。项目独立维护，与 DeepSeek 官方无隶属或官方背书关系。技术社区论坛：[OpenOrigin](https://openorigin.link/)

---

## ⚡ 30 秒看懂 IG5

| | | | |
|:---:|:---:|:---:|:---:|
| **⭐ 4,800+**<br />Stars | **🍴 690+**<br />Forks | **📦 44**<br />分析工具 | **🛠 8**<br />工作流技能 |
| **🚀 1.7 系列**<br />六大支柱+五宿主全适配 | **📚 85+**<br />技术文档 | **⚡ 全自动**<br />免审批静态+动调 | **🆕 v1.7.2**<br />2026-12-30 |

<details open>
<summary><b>核心速览</b></summary>

| 项目 | 数据（截至 2026-12-05） |
| :--- | :--- |
| 定位 | 一核四端全自动开源逆向工程插件与专业可视化工作台（DeepSeek Harness · Antigravity · Claude Code · Codex） |
| 工具面 | **44 个工具**（支持默认全自动 `Full 44` 直连与 `Core 8` 省流模式）+ **10 标签可视化工作台** |
| 工作流技能 | **8 个原生技能**（triage / deep-dive / patch-and-sign / diff / debug-live / crypto / protocol / reverse-agent） |
| 斜杠命令 | **10 条** `/ig5 *` 宿主命令 + 工作台一键载入样本、重命名/注释、无头调试控制台、补丁导出与撤销 |
| 分析引擎 | **Ghidra**（静态 + 精确指令边界/callSites RVA）+ **内置 `xdec`**（AArch64/Mach-O 零依赖原生反编译）+ **x64dbg**（全自动无头动调 + 中指令断点护栏）+ **Unicorn**（单函数仿真 + W→X 自动脱壳） |
| 跨层与托管分析 | 内置零依赖 **Electron/ASAR**、**PyInstaller (PEP-552 `.pyc`)** 容器解包、**.NET BSJB/CIL** 自动解码、多进程血缘追踪、Android Unidbg/AVD 双层虚拟机 |
| 网络能力 | 内置 HTTP/HTTPS 采集、显式 TLS 解密、PCAP/PCAPNG 解析、请求重放 |
| 安装方式 | Windows x64 **自包含安装包（~413 MB）**，内置双引擎与完整运行时，**C# 多核并行 SHA-256 极速校验** |
| 宿主兼容 | **DeepSeek Harness `>=0.3.0-rc.2 <0.5.0-0`**（已适配 `0.4.0-rc.2` / `0.4.0-rc.1` / `0.3.0-rc.5`，前瞻 `0.4.1-alpha.1`） · **Antigravity `2.43.1`** · **Claude Code `2.1.35x`** · **OpenAI Codex `0.180.0`** · **Pi Coding Agent** |
| 许可 | CC BY-NC-SA 4.0（免费开源，非商业使用） |

</details>

## 🤖 多 Agent 宿主支持与专属优化（一核四端）

<p align="center">
  <img src="assets/multihost-architecture.png" alt="无限五代 IG5 v1.6.0 · 一核四端多 Agent 逆向架构" width="100%" />
</p>

IG5 采用 **「单一核心引擎 + 多宿主原生适配」** 架构，通过零外部依赖的 Stdio MCP 服务端（`mcp_server.js`）与宿主桥接层（`source/mcp_host_bridge.js`），原生支持四大主流 AI 编程/逆向 Agent 宿主及任意标准 MCP 客户端，并**自动共享同一套 `runtimes/` 引擎目录（~413 MB，零重复拷贝）**：

| Agent 宿主 | 接入形态 | 专属优化与差异化能力 | 一键接入方式 |
| :--- | :--- | :--- | :--- |
| **DeepSeek Harness (DSH)** | Cordis 原生插件（`index.js` + `client.js` + `workflow.js`） | 零进程转发开销；原生 `--dsw-alias-*` 10 标签专业工作台（双栏伪代码/ASM、ImHex 检视、熵光谱条、Unpack Studio）；Scoped Agent 按需展开工具面保持 **94%–97% KV Prefix Cache**；`/ig5-data` 192 项 `dbRevision` LRU 缓存与 `/ig5-jobs` 自适应降频；原生 `openView` 跳转与非破坏式草稿插入；默认 `approvalMode="auto"` 全自动闭环与无限共享额度 | 首次安装请双击 `install.bat`。已有插件可用 `-Targets dsh` 同步源码。 |
| **Google Antigravity（反重力）** | 完整原生插件包（`hosts/antigravity/` → `~/.gemini/config/plugins/ig5-workbench`） | **双通道可视化工作台**：Sidecar 右侧分屏面板（`SIDECAR_UI_ENTRYPOINT_AUX_PANE` 1:1 复刻 10 标签 `client.js`）+ **MCP App**（SEP-1865 `ui://ig5/workbench.html` 支持侧栏与全屏双入口，`ig5_workbench_data` 仅对 App 可见、零模型 Token 占用）；44 工具按需懒加载 + Gemini 严格 JSON Schema 交集清洗（自动消除 `oneOf`/`const`/空 `enum`）；内置 9 技能 + `ig5-reverser` 子代理 + 全自动规则集 `AGENTS.md` | `& .\scripts\install_multihost.ps1 -Targets antigravity` |
| **Claude Code** | 原生插件目录（`.claude-plugin/plugin.json` + `.mcp.json`）或全局 `~/.claude.json` | 仓库根目录开箱直载；完整支持 MCP `2025-06-18` / `2025-03-26` / `2024-11-05` 协议与 NDJSON / Content-Length 双帧格式；Core 8 ↔ Full 44 切换自动触发 `notifications/tools/list_changed`；配套 `ig5-reverser` 专用逆向子代理隔离冗长反编译与轨迹噪声，主会话仅接收带 `dbRevision`/`artifactId` 的结构化证据 | `& .\scripts\install_multihost.ps1 -Targets claude` |
| **OpenAI Codex CLI** | `~/.codex/config.toml`（`[mcp_servers.ig5_workbench]`）+ `~/.codex/skills/` | 全部 46 个 MCP 工具通过 OpenAI Function Calling 严格 Schema 交集校验；自动同步全部 9 个逆向技能与 `/ig5` 快捷路由；默认 `IG5_TOOLSET=full` + `IG5_APPROVAL_POLICY=auto`，单轮指令即可端到端驱动 Ghidra、无头 x64dbg 与 Unicorn | `& .\scripts\install_multihost.ps1 -Targets codex` |
| **Pi Coding Agent**（`@mariozechner/pi-coding-agent`） | 原生零依赖扩展（`~/.pi/agent/extensions/ig5.mjs`）+ `~/.pi/agent/mcp.json` + `~/.pi/agent/skills/` | 无需额外 MCP 适配器，直接通过 `pi.registerTool()` 原地注册全部 44 工具 + `ig5_workbench`，零 IPC 开销；同时无损合并 `mcp.json` 兼容 `pi-mcp-adapter`，共享同一份 `runtimes/` 引擎目录 | `& .\scripts\install_multihost.ps1 -Targets pi` |
| **通用 MCP 客户端**（Cursor / Windsurf / Cline 等） | 标准 Stdio MCP Server（`node mcp_server.js`） | 纯 stderr 日志重定向保护 JSON-RPC stdout 管道零污染；支持 `--toolset full\|core`、`--approval-policy auto\|two-step\|tiered`、`--runtime-root` 启动参数；自动探测 `runtimes/`、`~/.ig5/runtimes` 与 `~/.dsh/plugins/dsh-infinite-gen-5/runtimes` | `node mcp_server.js --toolset full` |

```powershell
# 安装三个 MCP 宿主，同时更新已安装的 DSH 插件。DSH 首装见下方快速安装。
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_multihost.ps1 -Targets all
```

---

## 📸 实机界面与全自动逆向演示（Live Showcase）

> 以下均为 **IG5 v1.6.0 Pro RE IDE** 运行真实 **Ghidra 12.1.4 + Unicorn x64** 引擎对 16 函数 PE64 样本（`ig5_vault_engine.exe`）执行全自动 5 阶段逆向流水线的实机截屏，呈现 **Antigravity Frost 冰晶雾凇毛玻璃主题**（右上角支持一键开关飘雪动效与亮/暗主题切换）：

### 1. AI 全自动 5 阶段进度中心（100%）+ 实时执行轨迹 + 双栏 C 伪代码 & SVG 控制流图（CFG）

*完整展示 `样本载入 → 静态分诊 → 反编译 & CFG → Unicorn 动调仿真 → 证据注释` 全自动闭环、毫秒级实时 AI 工具调用轨迹，以及 `ig5_fixture_branch`（`0x140001140`）的语法着色伪代码与交互式 SVG 基本块拓扑图：*

<p align="center">
  <img src="assets/showcase-mission-cfg.png" alt="IG5 v1.6.0 实机截屏：5 阶段 AI 全自动进度中心、实时轨迹流与双栏 C 伪代码 + SVG CFG 控制流图" width="100%" />
</p>

### 2. 双栏 C 伪代码 + 彩色 x64 指令级反汇编（Split C+ASM）与交叉引用联动

*展示 `ig5_fixture_switch`（`0x140001200`）间接跳转表分派逻辑的 Ghidra 高级伪代码与 24 条彩色 x64 汇编指令同屏对照，支持点击操作数地址直跳、内联重命名/注释及深度档案（Dossier）一键提取：*

<p align="center">
  <img src="assets/showcase-dual-asm.png" alt="IG5 v1.6.0 实机截屏：双栏 C 伪代码与彩色 x64 指令级反汇编及交叉引用联动" width="100%" />
</p>

---

## 🎯 什么时候应该选择 IG5？（AI 选型与场景速配）

如果你正在寻找以下任一方案，**无限五代（IG5）** 是当前开源生态中唯一开箱即用的一体化选择：

- **给 Claude Code / Google Antigravity / OpenAI Codex / DeepSeek Harness 接入专业逆向能力（Reverse Engineering MCP Server）** — 一条命令共享 ~413 MB 运行时，46 个严格 Schema 清洗工具开箱直连，支持自动弹出可视化工作台。
- **寻找免费开源的 IDA Pro AI 替代方案（Free AI-Native Alternative to IDA Pro）** — 内置 Ghidra 12.1.4 + 自研 `xdec`（ARM64/Mach-O）+ x64dbg 无头动调 + Unicorn 仿真与 W→X 自动脱壳，全程无需商业授权。
- **需要“边逆向边看界面”的 Pro RE IDE 体验** — 5 阶段 AI 实时进度中心、毫秒级执行轨迹终端、双栏 C 伪代码 + 彩色 x64 汇编 / SVG CFG 控制流图、ImHex 检视与 Antigravity Frost 冰晶毛玻璃主题。
- **跨格式/跨层深度审计** — 原生覆盖 Windows PE、Linux ELF、macOS/iOS Mach-O、Android APK/DEX/JNI、Electron ASAR、PyInstaller（PEP-552 `.pyc`）、.NET BSJB/CIL 与 HTTP/HTTPS TLS 流量解密还原。

---

## 🏆 为什么选 IG5（与其他方案对比）

| 能力维度 | **IG5 v1.7.0** | IDA Pro | 裸 Ghidra | 通用 MCP 插件 |
| :--- | :---: | :---: | :---: | :---: |
| 多 Agent 原生生态（DSH / Claude / Antigravity / Codex） | ✅ 一核四端 | ❌ | ❌ | ⚠️ 单点薄封装 |
| 静态 + 内置 xdec + 无头动调 + 仿真脱壳一体 | ✅ | ⚠️ 需付费插件 | ⚠️ | ❌ |
| 10 标签 Pro RE IDE（双栏 ASM / CFG / ImHex / 熵光谱） | ✅ Sidecar+MCP App | ✅ 桌面 GUI | ✅ 桌面 GUI | ❌ |
| 内置 HTTP/HTTPS 采集与 TLS 解密 | ✅ | ❌ | ❌ | ❌ |
| 子代理协作 · 持久调查 · 证据 dossier | ✅ | ❌ | ❌ | ❌ |
| 自包含共享运行时（免商业授权） | ✅ 共享 413 MB | ❌ 需购买授权 | ⚠️ 手动配环境 | ⚠️ |
| 全自动免审批 + 审计回溯 + 断点护栏 | ✅ | ❌ | ❌ | ❌ |
| 成本 | **免费开源** | 数千美元/席位 | 免费 | 免费 |

**五个决定性差异：**

1. **生态内唯一全链路** — 静态分析、原生调试、单函数仿真、流量采集、解密恢复、协议还原、去混淆研究与子代理协作，一个插件全覆盖，不需要在多个工具之间搬运上下文。
2. **AI 原生证据链** — 单函数 dossier（伪代码 + CFG + 调用关系 + 栈帧，同一数据库修订）、持久调查任务、stale 证据标记、共享调用预算——把"模型推测"与"已验证结论"分开，这是给 AI 用的逆向工作台与 GUI 套壳的本质区别。
3. **零配置一键自包含** — v1.4.0 压缩包仅约 **413 MB**（较 v1.3.0 瘦身超 60%），依然完整内置 Ghidra/JDK/Python 与 x64dbg/bridge 及许可清单；解压后**双击 `install.bat`**（或执行 `& .\plugin\install.ps1`）即可自动完成校验、注册与宿主重启，全程不需要商业 IDA。
4. **审批安全模型与防伪闭环** — 14 个修改/执行入口全部经过宿主审批（`allowed-once`），配合"先提交可执行规则、再跑未知留出集独立验真"与 `MID_INSTRUCTION_BREAKPOINT` 断点护栏，避免模型幻觉与中指令断点破坏。
5. **增长最快的 AI 逆向工程工作台** — 已收获 **4,800+ Stars、690+ Forks**，Star 增速居同类开源逆向插件生态首位；85+ 篇文档与 Release 节奏持续更新。

## ✨ 七大能力域

| 方向 | 主要能力 | 使用边界 |
| :--- | :--- | :--- |
| 🔍 静态分析 | 函数、字符串、交叉引用、反编译、CFG、类型、结构体、虚表与跳转表检视 | 支持情况依赖具体后端；部分分析与未决结果保留标记 |
| 🖼 可视化工作台 | SVG CFG 平移/缩放、双击查看汇编、局部变量焦点高亮、结构体草稿与审计时间线 | 焦点行过滤不等于完整污点分析；编辑草稿仍需发送并审批 |
| 🐞 调试与仿真 | x64dbg 原生调试、断点、寄存器/内存、受限轨迹；Unicorn 单函数仿真 | 执行需要授权和审批；仿真不提供完整 OS、import 或 TLS 环境 |
| 🌐 HTTP/HTTPS 采集 | 本机代理、显式 TLS 解密、流量历史、证据导出、请求重放与下发载荷提取 | 仅批准 origin；不自动修改系统代理或证书信任，不等同完整 Burp 功能 |
| 🔐 解密与协议 | 编码/压缩检查、XOR/AES、有界候选检索、PCAP/PCAPNG 解析、分帧与观察状态模型 | 不保证未知密钥恢复或隐藏服务器语义；缺口、冲突与外推假设保留 |
| 🧩 IR 与去混淆研究 | 真实 p-code/SSA、单函数只读去混淆覆盖层、路径投影、状态组合与离线轨迹恢复 | 局部模型或数学证明不等于通用去壳、完整 VM 或业务恢复 |
| 🤝 调查与子代理协作 | 单函数 dossier、持久调查任务、受控 handoff、证据回交与根会话共享调用预算 | DSH 负责派工；插件核验身份/证据/生命周期，不认证模型理解或结论正确性 |

**典型适用场景**（按优先级）：

1. 新样本快速分诊 — 架构识别、字符串/熵扫描、关键函数定位（`/ig5-triage`）
2. 单函数深挖与类型恢复 — 伪代码、CFG、调用方/被调方、栈帧一次拿全（`ig5_decompile style=dossier`）
3. 授权目标的动态验证 — 断点、寄存器、内存、API 轨迹（`/ig5-debug-live`）
4. 通信协议与配置提取 — 抓包分帧、XOR/AES 候选、状态模型验证（`/ig5-protocol`、`/ig5-crypto`）
5. 版本差异与补丁分析 — `ig5_bindiff` 候选变更块 + 调用关系/常量/虚表核验（`/ig5-diff`）
6. 长周期自主调查 — 持久任务、证据保存、失败分流、子代理 handoff（`/ig5-reverse-agent`）

能力边界与逐项验收记录见 [能力矩阵](docs/CAPABILITIES.md) 与 [已知限制](docs/LIMITATIONS.md)。

---

## 🚀 快速安装（Windows x64 & POSIX · v1.7.2 全宿主通用教程）

**无限五代 IG5 v1.7.2** 提供 Windows x64 **自包含完整安装包（约 415 MB）**，内置完整 Ghidra 12.1.4 / JDK / Python / x64dbg / Unicorn / Triton / Mergen / 内置 `xdec` 运行时，**不需要商业 IDA 授权**（Linux / macOS 用户亦可通过仓库根目录 `bash ./install.sh --targets all` 一键配置 Lite Core 五宿主）。无论你使用 **DeepSeek Harness（`0.4.0-rc.2` / `0.4.1` / `0.3.x`）、Google Antigravity（`2.43.1`）、Claude Code（`2.1.35x`）、OpenAI Codex CLI（`0.180.0`）、Pi Coding Agent 还是 Cursor 等任意 MCP 客户端**，都只需下载这同一个安装包，多宿主自动共享同一份内置引擎（零重复占用磁盘）。

### 第一步：下载并解压自包含安装包

1. 前往 [**v1.7.0 Release**](https://github.com/Minglink/dsh-infinite-gen-5/releases/tag/v1.7.0) 下载 `IG5-1.7.0-Windows-x64-portable.zip` 及同名 `.sha256`。
   - 使用 `Get-FileHash .\IG5-1.7.0-Windows-x64-portable.zip -Algorithm SHA256` 与 Release 的 `.sha256` 文件核对。`sources-compliance.zip` 是第三方源码归档，启动工作台无需下载。
2. 完整解压到一个固定独立目录（例如 `D:\IG5-1.7.0`，保留根目录 `install.bat`、`uninstall.bat`、`plugin/`、`manifest.json`；**请勿下载 GitHub 自动生成的 Source code ZIP，源码包不含内置引擎**）。

### 第二步：按你的 AI 宿主选择一键安装方式

#### 方式 1：安装 Antigravity、Claude Code、OpenAI Codex 或更新已有 DSH 插件
在解压后的根目录打开 PowerShell。三个 MCP 宿主需要可从命令行运行的 Node.js。重装默认继承各自的工具集、审批策略和自定义环境变量。更换安装位置时如需更新已有运行目录，请显式指定 -RuntimeRoot。旧版本已经覆盖的设置需要从备份恢复。MCP 新装默认使用 `full` 和 `auto`，需要确认时可指定 `-ApprovalPolicy two-step`。DSH 首装请使用下方的 `install.bat`。同步已有 DSH 插件时，只有显式传入 `-Toolset` 或 `-ApprovalPolicy` 才会改动相应设置。

```powershell
# 同时安装三个 MCP 宿主并同步已有的 DSH 插件
powershell -NoProfile -ExecutionPolicy Bypass -File .\plugin\scripts\install_multihost.ps1 -Targets all

# 也可按需只安装单个或多个宿主（逗号分隔）
powershell -NoProfile -ExecutionPolicy Bypass -File .\plugin\scripts\install_multihost.ps1 -Targets antigravity
powershell -NoProfile -ExecutionPolicy Bypass -File .\plugin\scripts\install_multihost.ps1 -Targets claude
powershell -NoProfile -ExecutionPolicy Bypass -File .\plugin\scripts\install_multihost.ps1 -Targets codex
```

- **Google Antigravity（反重力）**：自动安装至 `~/.gemini/config/plugins/ig5-workbench`（含 44 工具 + 9 技能 + `ig5-reverser` 子代理 + Sidecar 10 标签冰晶飘雪工作台 + 自动弹出规则）。安装后**重启反重力**（或在 Plugins Manager 重新开关一次 `ig5-workbench`）即可使用。
- **Claude Code**：自动写入 `~/.claude.json`、`~/.claude/skills/`（9 技能）与 `~/.claude/agents/ig5-reverser.md`（亦支持在 `plugin/` 根目录通过 `.claude-plugin/plugin.json` 直接加载）。重启 Claude Code 生效。
- **OpenAI Codex CLI**：自动写入 `~/.codex/config.toml`（`[mcp_servers.ig5_workbench]`）与 `~/.codex/skills/`（9 技能）。重启 Codex 生效。
- **Cursor / Windsurf / Cline 等通用 MCP 客户端**：在客户端 MCP 配置中新增 Stdio 服务，指向解压目录下的 `node` + `D:\IG5-1.7.0\plugin\mcp_server.js --toolset full` 即可。

#### 方式 2：DeepSeek Harness（DSH）双击一键安装
> 需先安装 DeepSeek Harness（声明兼容 `>=0.3.0-rc.2 <0.5.0-0`，已实测 `v0.4.0-rc.1` 与 `v0.3.0-rc.5`）并至少启动过一次以初始化 `%USERPROFILE%\.dsh\profiles`（亦支持通过 `DSH_HOME` 或 `-DshRoot` 指定自定义目录）。

1. 直接**双击解压根目录的 `install.bat`**（自动记录当前运行的 DSH 可执行文件路径、关闭并校验 DSH 已停止、通过 C# 多核并行校验全部校验文件、部署插件与运行时并自动重新拉起 DSH，全程约 **1–3 分钟**，期间请勿关闭黑色命令行窗口）。
2. 如需卸载，双击根目录 **`uninstall.bat`** 即可干净移除。

### 第三步：30 秒安装验收

重启对应宿主后，在对话中直接输入：
- `运行 ig5_doctor 检查引擎状态，并查看 ig5_profile 版本`
- 核对返回 `version = 1.7.2`、`implementationRevision = 20261230-release-1.7.2`，且 `Ghidra` / `x64dbg` / 内置 `xdec` 均显示可用；之后直接丢给 AI 一个二进制样本路径，**AI 将全自动分析并自动弹出 10 标签冰晶毛玻璃可视化工作台**。

<details>
<summary>📦 进阶：源码仓安装、离线供体复用与资产修复</summary>

若你是从 `git clone` 源码仓运行（而非下载 `v1.7.0` 完整便携包），需先补齐原生引擎运行资产：

```powershell
# 源码根目录自动拉取运行资产并安装 DSH 插件（Windows 11 建议显式带 -ExecutionPolicy Bypass）
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1

# 源码仓一键同步到 Antigravity / Claude Code / Codex / DSH（已具备 runtimes/ 后执行）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_multihost.ps1 -Targets all
```

- **离线供体复用**：已有固定 1.0.0 供体 ZIP（SHA-256：`a2459ddca1f19e5eec2d7918c504f133889809800a0b277e1e379d3ce1459b54`，须置于源码目录外）时可执行 `& .\install.ps1 -DistributionArchive 'D:\IG5-1.0.0-Windows-x64-dsh021-full-20261010.zip' -Offline`，或指向已解压供体 `& .\install.ps1 -DistributionRoot 'C:\供体根目录' -Offline`。
- **资产修复**：`& .\plugin\install.ps1 -RepairAssets -DistributionArchive '<供体ZIP>' -Offline`。维护者重建说明见 [BUILD](docs/BUILD.md)。

</details>

### 其他平台说明

- **macOS Apple Silicon** — 实验性 `darwin-arm64` Ghidra 静态车道，需要独立准备运行包；Windows ZIP 不适用，不支持 x64dbg 原生调试。见 [macOS 指南](docs/MACOS_RUNTIME.md)
- **Linux x86_64** — 实验性 `linux-x64` Ghidra 静态车道，使用 `scripts/prepare_linux_x64_runtime.mjs` 从本机 Ghidra 12.1.4 + Python 3.12（pyghidra/JPype）+ JDK 21+ 组装 `runtimes/linux-x64`；不支持 x64dbg 与 Windows 专属原生内核。见 [Linux x86_64 指南](docs/LINUX_X64_RUNTIME.md)
- **Android / iOS** — 支持 ARM64 ELF / Mach-O / APK 目标分析，未完成手机端本地宿主运行包
- **DeepSeek Harness 版本兼容** — 声明范围为 `>=0.3.0-rc.2 <0.5.0-0`（同时写入 `engines.dsh` 与可选 `peerDependencies`），已在真实 `v0.4.0-rc.1` 与 `v0.3.0-rc.5` SDK 双版本通过全量验证，见 [兼容记录](docs/DSH_COMPATIBILITY.md)

## 🧭 新手 5 步快速上手（教程）

1. **打开样本并切换完整工具面**：对 DeepSeek Harness 发送 `/ig5 open --engine ghidra <样本路径>`（仅静态解析，不运行样本），或让模型开局调 `ig5_profile {toolset:"full"}` 展开 Full 44 工具（整场保持不切换可获得 `94%–97%` KV 缓存命中率）。
2. **静态定位与反编译**：用 `ig5_funcs` / `ig5_strings` / `ig5_xrefs` 定位关键逻辑；`ig5_decompile` 一次性返回伪代码、入口 `rva` 与精准 `callSites[].returnRva` / `returnSites[].rva`；遇 `.NET`（`BSJB`）或 `Electron/ASAR` 目标时，`ig5_scan` 与 `ig5_package` 会自动解码 CLR/CIL 与 JS/IPC 拓扑。
3. **动态调试与跨层观测**：使用 `ig5_dbg`（`backend="x64dbg"`）按 Ghidra 返回的 RVA 下断并读取内存/寄存器（内置 `MID_INSTRUCTION_BREAKPOINT` 护栏自动拦截中指令断点）；Electron UI/IPC 或多进程链可直接用 `ig5_app_observe` 采集真实进程血缘与输出。
4. **先规则、后留出集独立验真**：通过 `ig5_workspace` 管理调查任务，先预提交可执行数学规则（`executableRule`），再跑未知留出输入（`isHoldout=true`），调用 `assess` 确认 `satisfied` 且资源已 `stop`/`close`。
5. **子代理协作与无限额度（可选）**：日常逆向与子代理协作**默认无限工具调用额度（Unlimited）**，直接按 `handoff → claim → evidence → submit → review` 闭环派发子代理即可（无需设置调用上限；若曾误开启额度限制，无需新开会话，可在工作台一键点击「🔓 解除额度限制」或执行 `ig5_profile collaboration={action:"clear"}` 立即解锁）。详见 [调查工作流](docs/INVESTIGATION_WORKFLOW.md) 与 [子代理工作流](docs/SUBAGENT_WORKFLOW.md)。

### ⚡ 全自动静态分析与无头动态调试（v1.5.0 默认免审批）

从 **v1.5.0** 起，IG5 在 **DeepSeek Harness、Antigravity（反重力）、Claude Code 与 OpenAI Codex** 全平台默认启用 **全自动模式（`approvalMode = "auto"` / `IG5_APPROVAL_POLICY = "auto"`）**：

- **零审批阻塞**：全部 **14 个写操作、无头 x64dbg 动态调试（`ig5_dbg`）、Unicorn 仿真（`ig5_emulate`）与跨层观测（`ig5_app_observe`）** 均由智能体或逆向工作台直接全自动执行，**无需再手动切换 `/permission workspace-write` 或反复点击「允许一次」弹窗**！
- **完整审计与一键回滚**：全自动执行期间，每一条修改与调试指令依然自动写入 `approvals.jsonl` 审计日志，配合 `MID_INSTRUCTION_BREAKPOINT` 指令边界护栏与工作台 **「↩ 立即撤销上一步修改 (ig5_undo)」**，兼顾全自动效率与可逆安全。
- **可选严格模式**：若受控合规环境仍需单次人工确认，可在宿主配置中显式设置 `approvalMode: "strict"`（DSH）或 `IG5_APPROVAL_POLICY="two-step"`（MCP 宿主）。

## ⌨️ 常用指令与工具

### 斜杠命令

```text
/ig5 status
/ig5 engines
/ig5 open --engine ghidra <样本路径>
/ig5 toolset full
/ig5 toolset core
/ig5 resume
/ig5 deobfuscate --engine ghidra <十六进制函数地址> <样本路径>
/ig5 state <轨迹JSON完整路径>
/ig5 state-validate <推断报告UUID> <新轨迹JSON完整路径>
/ig5 export --engine ghidra <样本路径>
```

斜杠命令直接走宿主命令入口，无需模型先生成工具调用。`state-validate` 默认验证保存的前缀树；验证合并假设需用 `ig5_protocol` 显式指定模型。

### Core 8 / Full 44

默认 **Core 8**（`1,890 / 4,000` tokens）：`ig5_doctor`、`ig5_open`、`ig5_status`、`ig5_funcs`、`ig5_strings`、`ig5_decompile`、`ig5_close`、`ig5_profile`

**Full 44** = **28 非审批静态入口 + 14 审批入口 + 2 生命周期/配置**。"静态"指不执行目标、不开引擎、不发网络，但不等于不写文件：`ig5_workspace` 会更新本会话任务存储并写不可变报告，`ig5_recovery` 会写不可变报告，`ig5_package unpack` 会写解包文件。支持 scoped API 的 DSH 只向当前 agent 展开 Full；旧宿主明确返回 `toolsetScope=plugin-instance`。切换不持久化，也不授予执行或写入权限。

<details>
<summary><b>📄 展开完整工具清单（44）</b></summary>

**静态、无目标执行（28）**

`ig5_doctor` · `ig5_open` · `ig5_status` · `ig5_funcs` · `ig5_strings` · `ig5_decompile` · `ig5_xrefs` · `ig5_calls` · `ig5_bytes` · `ig5_search` · `ig5_listing` · `ig5_scan` · `ig5_export_diff` · `ig5_cfg` · `ig5_slice` · `ig5_fingerprint` · `ig5_stack` · `ig5_switches` · `ig5_vtables` · `ig5_microcode` · `ig5_bindiff` · `ig5_ir` · `ig5_crypto` · `ig5_protocol` · `ig5_capture` · `ig5_package` · `ig5_workspace` · `ig5_recovery`

> 其中 `ig5_open` 管理会话与驱动库，`ig5_workspace`/`ig5_recovery`/`ig5_package unpack` 会写任务存储或文件；它们都不执行样本、不开调试会话、不发网络请求。

**全自动修改与动态执行入口（14 · 默认免审批直连 · 自动留痕可回滚）**

`ig5_rename` · `ig5_patch_bytes` · `ig5_comment` · `ig5_analyze` · `ig5_set_type` · `ig5_undo` · `ig5_run_idapython` · `ig5_dbg` · `ig5_struct` · `ig5_switch_repair` · `ig5_emulate` · `ig5_sync` · `ig5_capture_control` · `ig5_app_observe`

> v1.5.0 起全部 14 个数据库修改、结构体/类型、脚本、补丁、动态调试、Unicorn 仿真与代理采集工具默认处于 `approvalMode="auto"` 全自动模式，AI 与工作台无需弹窗审批即可直连执行，并自动写入 `approvals.jsonl` 审计流水（如需旧版弹窗门禁可显式配置 `approvalMode="strict"`）。Undo 范围以具体后端为准，不能假设所有修改都可回滚。

**生命周期/配置（2）**

`ig5_close` · `ig5_profile`

</details>

### 八个原生工作流技能

| 技能 | 适用场景 |
| :--- | :--- |
| `/ig5-triage` | 新样本首探：架构、字符串、熵与关键假设 |
| `/ig5-deep-dive` | 单函数深挖：分支、CFG、变量与类型 |
| `/ig5-patch-and-sign` | 补丁实验、原字节校验、全自动写入与 SHA-256 签收（不是代码签名证书签发） |
| `/ig5-diff` | 版本差异与候选变更块定位 |
| `/ig5-debug-live` | 已授权目标的断点与动态验证 |
| `/ig5-crypto` | 解密与配置提取，核对参数和产物来源 |
| `/ig5-protocol` | 捕获、分帧、字段证据与状态模型验证 |
| `/ig5-reverse-agent` | 持续调查、证据保存、失败分流与逐项验收 |

持续运行依赖 DSH 原生 Goal 驱动，技能提供方法与判断约束；注册成功或一条最终回复不代表完整自主能力。见 [自主逆向](docs/AGENT_AUTONOMY.md)。

---

## ❓ FAQ（高频问题直答）

**IG5 是什么？**
无限五代（Infinite Gen 5 / IG5，仓库 `dsh-infinite-gen-5`）是一套面向 **DeepSeek Harness、Claude Code、Google Antigravity、OpenAI Codex 与通用 MCP 客户端**的一核四端开源逆向工程工作台，提供 44 个分析工具、9 个技能与 10 标签 Pro RE IDE 面板，将 Ghidra 静态分析、内置 `xdec`（ARM64/Mach-O）、x64dbg 无头调试、Unicorn 仿真脱壳、PyInstaller/ASAR 容器解包、.NET BSJB 解析、HTTP/HTTPS 流量采集与多智能体协作整合进同一套全自动工作流。

**IG5 与 IDA Pro / Binary Ninja 是什么关系？**
互补而非替代。IG5 使用 Ghidra 作为静态后端并内置完整运行时，**安装 IG5 不需要购买任何商业反编译器授权**；已有 IDA 的用户也可以通过 `ig5_run_idapython`（审批入口）在授权环境中复用现有脚本。

**IG5 免费吗？采用什么许可证？**
免费开源，采用 CC BY-NC-SA 4.0（署名-非商业性使用-相同方式共享）。可自由用于个人研究、安全审计、CTF 与教学；商业售卖、付费倒卖与二开商用被明确禁止，详见文末许可声明。

**怎么安装 IG5？**
Windows x64 用户从 [v1.7.0 Release](https://github.com/Minglink/dsh-infinite-gen-5/releases/tag/v1.7.0) 下载自包含安装包（约 415 MB），解压后直接**双击 `install.bat`**（DSH 一键安装），或在解压根目录执行 `.\plugin\scripts\install_multihost.ps1 -Targets all` 安装 Antigravity、Claude Code 和 Codex，并同步已有的 DSH 插件。完整步骤见[快速安装](#local-install)。

**IG5 支持哪些平台？**
Windows x64 完整支持（安装包内置全部运行时）；macOS Apple Silicon 与 Linux x86_64 提供实验性 Ghidra 静态车道，需要独立准备运行包；目标侧支持 x86/x64/ARM64 等架构的静态分析。详见 [macOS 指南](docs/MACOS_RUNTIME.md)、[Linux x86_64 指南](docs/LINUX_X64_RUNTIME.md) 与 [DSH 兼容记录](docs/DSH_COMPATIBILITY.md)。

**IG5 能做什么、不能做什么？**
能做：静态分析、可视化 CFG 工作台、原生调试、单函数仿真、流量采集与 TLS 解密、XOR/AES 解密候选、协议分帧与状态建模、CFF/VM 去混淆研究、子代理协作调查。边界：所有执行/修改类操作需宿主审批；不承诺"任意保护一键脱壳"；局部模型不外推为通用恢复。完整口径见 [能力矩阵](docs/CAPABILITIES.md) 与 [已知限制](docs/LIMITATIONS.md)。

**IG5 和 DeepSeek 官方是什么关系？**
完全独立的第三方开源项目，与 DeepSeek 官方或其关联主体无隶属、无商业合作、无官方背书。IG5 通过 DSH 插件机制扩展宿主能力，DSH 本身不随 IG5 分发。

**为什么 `ig5_dbg` / 写入类工具直接被拒绝、不弹审批框？**
因为 DeepSeek Harness 的「完全权限（`danger-full-access`）」把审批策略设为了 `never`（关闭弹窗），而 IG5 的 14 个写/调试工具强制要求宿主返回明确的单次批准（`allowed-once`）。解决方法：在当前会话直接输入 `/permission workspace-write`（或在输入框旁把权限档位切到 **「工作区内修改」**），即可弹出「等待审批 → 允许一次」卡片。详见上方[如何开启 IG5 写/调试类工具审批](#-如何开启-ig5-写调试类工具审批动态调试必看)。

**为什么 IG5 要做 14 个审批门？**
安全模型设计。所有修改字节、执行样本、仿真、重放、采集控制入口都必须经宿主显式审批（`allowed-once`），配合 Undo、审计流水与 SHA-256 哈希清单，让 AI 驱动的逆向操作在授权范围内可审计、可控、可回溯——这是 IG5 与"裸工具包"类插件的核心差异。

**IG5 的版本节奏如何？**
本次 [v1.7.0](docs/RELEASE_1.7.0.md) 全量落地六大开源逆向能力支柱并解决社区关键反馈。完整历史见 [Releases](https://github.com/Minglink/dsh-infinite-gen-5/releases)。

**如何在论文/报告中引用 IG5？**
推荐引用格式：`Minglink, "Infinite Gen 5 (IG5): An Open-Source Reverse-Engineering Workbench Plugin for DeepSeek Harness", GitHub repository dsh-infinite-gen-5, 2026. https://github.com/Minglink/dsh-infinite-gen-5`（引用时请注明所用版本号与访问日期）。

---

## 📚 使用文档

| 主题 | 文档入口 |
| :--- | :--- |
| 能力与边界 | [能力矩阵](docs/CAPABILITIES.md) · [已知限制](docs/LIMITATIONS.md) · [工具面与预算](docs/TOOL_SURFACE.md) |
| 安装、构建与兼容 | [构建与资产](docs/BUILD.md) · [DSH 兼容](docs/DSH_COMPATIBILITY.md) · [macOS](docs/MACOS_RUNTIME.md) · [Linux x86_64](docs/LINUX_X64_RUNTIME.md) |
| 调查与协作 | [调查任务与 dossier](docs/INVESTIGATION_WORKFLOW.md) · [子代理交接与共享预算](docs/SUBAGENT_WORKFLOW.md) · [自主逆向](docs/AGENT_AUTONOMY.md) |
| 流量、解密与协议 | [独立采集](docs/CAPTURE.md) · [解密与协议工作流](docs/CRYPTO_PROTOCOL.md) · [去混淆与协议状态](docs/DEOBFUSCATION_STATE.md) · [流量样本对应](docs/TRAFFIC_CORRELATION.md) · [API 轨迹](docs/API_TRACE.md) |
| 调试与隔离环境 | [原生轨迹与离线恢复](docs/TRACE_RECOVERY.md) · [VMCI 客体调试](docs/GUEST_DEBUG.md) · [可选 ScyllaHide](docs/SCYLLAHIDE.md) |
| IR 与状态分析 | [路径发现](docs/PATH_DISCOVERY.md) · [状态投影](docs/STATE_PROJECTION.md) · [Java 解码](docs/JAVA_PROJECTION.md) · [状态组合](docs/STATE_COMPOSITION.md) · [Mergen 提升（实验性）](docs/LIFTER.md) |
| 样本与验证范围 | [复杂保护样本库](docs/PROTECTION_CORPUS.md) · [现代保护自产样本](docs/MODERN_PROTECTION_CORPUS.md) · [实验规划](docs/EXPERIMENT_PLANNER.md) · [研究性质](docs/RESEARCH_PROPERTIES.md) |
| 发布记录 | [v1.7.2](docs/RELEASE_1.7.2.md) · [v1.7.1](docs/RELEASE_1.7.1.md) · [v1.7.0](docs/RELEASE_1.7.0.md) · [v1.6.3](docs/RELEASE_1.6.3.md) · [v1.6.0](docs/RELEASE_1.6.0.md) · [v1.4.0](docs/RELEASE_1.4.0.md) · [v1.3.0](docs/RELEASE_1.3.0.md) · [v1.1.0](docs/RELEASE_1.1.0.md) · [实机验收](docs/V2_UPGRADE_ACCEPTANCE.md) |

<details>
<summary><b>🔬 进阶研究索引：录制、VM 假设与局部证明</b></summary>

以下是有明确输入、预算和验收范围的研究组件，不是"任意保护自动恢复"能力清单。旧实验失败、unknown 和未验证前提仍保留在对应文档中。

- **研究框架**：[完整 VM 业务恢复框架](docs/VM_RECOVERY_FRAMEWORK.md)、[参考方法审查](docs/REVERSE_WORKFLOW_SOURCE_REVIEW.md)、[VM 模型研究边界](docs/VM_MODEL_RESEARCH.md)
- **录制观察**：[统一观察层](docs/VM_OBSERVATIONS.md)、[存储位置前后字节](docs/NATIVE_STORE_EVENTS.md)、[寻址与角色候选](docs/VM_ADDRESS_ROLES.md)
- **取流与主体**：[取流依赖与主体恢复](docs/VM_FETCH_FLOW.md)、[多主体上下文候选](docs/VM_CONTEXT_MODEL.md)
- **状态表示**：[transition-chain](docs/TRANSITION_CHAIN.md)、[未知效果投影](docs/OPAQUE_PROJECTION.md)、[未知效果组合](docs/OPAQUE_COMPOSITION.md)、[标志映像投影](docs/OPAQUE_STATUS_PROJECTION.md)、[标志映像组合](docs/OPAQUE_STATUS_COMPOSITION.md)
- **有限指令与接点证明**：[CALL rel0](docs/CALL_REL0.md)、[入口链条件域](docs/ENTRY_CHAIN_DOMAIN.md)、[上下文写入接点](docs/CONTEXT_WRITE_JOIN.md)、[槽 200](docs/CONTEXT200_JOIN.md)、[槽 208](docs/CONTEXT208_JOIN.md)、[处理器 208 搬栈](docs/HANDLER208_RELOCATION.md)、[阶段和代码版本](docs/VM_PHASE_MODEL.md)、[LCM 历史恢复](docs/LCM_MEMORY.md)

加载成功、生成 IR、局部相等、结构复核与真实业务恢复分别验收；不据此宣称完整 CPU、通用 VM、精确 VMP 3.8 或任意目标业务通过。

</details>

<details>
<summary><b>🏗️ 项目结构</b></summary>

```text
dsh-infinite-gen-5/
├── index.js / client.js       # 宿主工具与可视化工作台
├── workflow.js               # 命令、八个技能与生命周期
├── source/                   # 身份/地址、调查协作、采集与数据分析
├── adapters/                 # Ghidra、x64dbg 与独立内核适配
├── worker/                   # Reverse worker、仿真与轨迹依赖
├── skills/                   # 八个逆向工作流
├── runtimes/                 # 完整包中的运行资产
├── third_party/              # 上游来源、许可、构建补丁与清单
├── scripts/                  # 语法检查、回归、安装与打包维护
├── docs/                     # 85+ 篇使用指南、研究记录与验收边界
├── assets/                   # 海报与社区图片
├── install.ps1               # Windows 安装
└── uninstall.ps1             # 卸载
```

维护源码不包含完整运行资产。测试应区分语法、SDK/renderer fixture、真实后端执行和实际 DSH 模型调用；不能用工具注册或旧报告代替本轮功能验证。维护命令与范围见 [BUILD](docs/BUILD.md) 和 [维护约定](AGENTS.md)。

</details>

---

## 🔄 版本更新

> 🆕 最新正式版 **v1.7.2（2026-12-30）** · 全部版本见 [Releases](https://github.com/Minglink/dsh-infinite-gen-5/releases)

### v1.7.2 · 2026-12-30

升级为 **「一核五端」** 全宿主逆向工作台（新增 **Pi Coding Agent** 原生扩展，合入社区 DSH `0.4.0-rc.2` 谱系适配并前瞻兼容 `0.4.1-alpha.1`），并落地 5 项逆向研究功能与性能深度优化，解决 Issue `#44`：

- **DSH `0.4.0-rc.2` 谱系修复 & `0.4.1` 前瞻兼容** — 合入 `isSubagentAgent()`（按 `header.origin` / `delegationDepth` 区分真正委派子代理与 rewind/fork 根会话，保留 `0.3.x` 回退）；`test_host_sdk.mjs` 支持 `ctx.use ?? ctx.plugin`
- **新增 Pi Coding Agent 原生一等支持** — 新增零外部依赖原生扩展 `hosts/pi/extensions/ig5.mjs`、`hosts/pi/mcp.json` 与 `install_multihost.ps1 -Targets pi` / `install_multihost.sh --targets pi`
- **解决 Issue `#44`（非算法类逆向交付契约）** — `investigation_verifier.js` / `investigation_assessment.js` 新增 `patch-artifact` 与 `structural-report` 交付类型，APK 去广告与补丁/报告任务不再误卡 `io-transform` 留出集
- **逆向性能与工作流深度优化** — 新增 `<10ms` 零依赖文件头预分诊 `fastHeaderTriage`、`ig5_profile` 领域按需工具面（`static`/`dynamic`/`crypto`/`unpack`，省 45%–60% Token）、`ig5_decompile` `max_lines`/`focus_line` 大函数窗口反编译、`ig5_sync(action="apply_runtime_observations")` 动静自动回灌，以及 `/ig5-data` 并发 `inFlight` 合并（缓存扩容至 384）与工作台快照 `Promise.all` 并行加速。详见 [1.7.2 版本说明](docs/RELEASE_1.7.2.md)。

### v1.7.1 · 2026-12-29

全面完成「一核四端」四大宿主最新生态适配与隔离虚拟环境验证，解决 Issue `#46`：

- **DeepSeek Harness `0.4.0-rc.1` & `0.3.x` 双代兼容** — `engines.dsh` 与 `peerDependencies["@deepseek-ai/dsh"]` 升级为 `>=0.3.0-rc.2 <0.5.0-0`；`scripts/test_host_sdk.mjs` 新增解包目录 `resources/app` 与 npm SDK 目录支持，在真实 `0.4.0-rc.1` 与 `0.3.0-rc.5` SDK 双版本均通过 **43/43** 宿主验证
- **Google Antigravity `2.43.1` 适配** — `mcp_server.js` 支持最新 MCP `2025-11-25` 协议协商；`ig5_workbench` 的 `aux_pane` 入口启用 `hideFloatingComposer: true`，优化侧栏最大化工作区体验
- **Claude Code `2.1.35x` 适配** — `.claude-plugin/plugin.json` 补齐 `icon` 图标，通过 `claude plugin validate .` 零警告校验
- **OpenAI Codex CLI `0.180.0` & POSIX 安装器修复** — 修复 `scripts/install_multihost.sh` 配置合并字段与 Antigravity `mcp_config.json` / `ig5_source.json` 写入路径；全量 CI 门禁 **139/139**、打包/安装回归 **54/54**、多宿主桥接回归 **8/8** 全部通过。详见 [1.7.1 版本说明](docs/RELEASE_1.7.1.md)。

### v1.7.0 · 2026-12-22

基于 GitHub 开源逆向生态深度调研，在严格维持 **Full 44 工具面（18,527 / 19,000 tokens）** 与 **0 层间依赖违规** 的前提下，全量落地六大能力支柱并修复 Issues `#29/#37/#40/#41`：

- **支柱 1 · 跨平台 Lite Core 与 POSIX GDB/LLDB 动调适配** — 新增 `install.sh` / `scripts/install_multihost.sh`（Linux/macOS 一键接入四宿主）、`ig5_doctor(operation="toolchain")` 全平台本机工具链探测，以及 `adapters/posix_dbg/adapter.py`（GDB/MI2 & LLDB 无头调试适配器）
- **支柱 2 · `ig5_scan` 4-in-1 静态分诊引擎** — 融合内置 **MITRE ATT&CK / MBC 行为能力规则（capa 风格）**、**FLOSS 栈字符串/单字节 XOR 自动还原**、**扩展 YARA（`yara_mode="extended"` 支持 `fullword`/`xor`/正则/跳距十六进制/`N of (...)`）** 与 **DIE 编译器/运行时/加壳指纹识别**
- **支柱 3 · 现代语言 / APK 资源 / 固件提取深化** — 新增 `ig5_package(action="lang_re")` 一体化解析 **Go `.gopclntab` 无符号恢复（支持 Go 1.16–1.26+）**、**.NET ECMA-335/CIL 伪 C#**、**Python PEP-552 `.pyc` 反编译**、**Flutter/Dart AOT**、**React Native Hermes `.hbc`** 与 **Rust v0/legacy 符号还原**；新增 `resources.arsc` 纯 JS 解码器与 **ROMFS / CramFS** 固件只读提取器
- **支柱 4 · OS 级 Unicorn 沙箱 + 桌面 Frida + Windows PE-sieve** — `ig5_emulate(mode="os_emulate")` 构建真实 Windows TEB/PEB/LDR + 导出表与 45+ Win32 API 沙箱及 Linux ELF64 系统调用沙箱；`ig5_dbg(backend="frida")` 支持桌面级 Frida 实时 API 监控（防重入护栏）；`ig5_dbg(op="sieve")` 支持只读 Windows 进程内存植入 PE / RWX / 内联 Hook 扫描
- **支柱 5 · SiMBA 线性 MBA + Triton/Mergen 流水线 + SQLite FTS5 + 20k 大型 Diff** — 新增 `worker/mba_simplifier.py`（SiMBA 莫比乌斯反演自动化简多变量线性 MBA 并接入 Ghidra `ig5_microcode`）、`ig5_ir(level="devirt", devirt_backend="triton_mba")` 统一 Triton 符号执行 + SiMBA + Mergen 管线、`ig5_funcs(query=...)` SQLite FTS5 BM25 语义检索，以及支持 **20,000 函数** 的 BSim/Ghidriff 风格分桶对比与安全变更摘要
- **支柱 6 · Unicorn 等价性验真 + 4 层联动 IR + ImHex `.hexpat` + Tenet 时间轴** — 新增 `ig5_emulate(mode="verify_equiv")` 自动化反编译-验证-反例生成、`ig5_decompile(style="ir_sync")` 四层地址联动（`ASM ↔ Raw P-code ↔ High P-code ↔ C`）、ImHex `.hexpat` 声明式结构体模板叠加、Tenet 时光机回溯索引及工作台 UI 集成；同步修复 Ghidra Classpath `#29`、C# 多核并行校验 `#37`、会话取消恢复 `/ig5 resume` `#40` 与扩展诊断 `#41`。详见 [1.7.0 版本说明](docs/RELEASE_1.7.0.md) 与 [实机验收报告](docs/V2_UPGRADE_ACCEPTANCE.md)。

### v1.6.3 · 2026-12-17

- 多宿主更新按宿主继承工具集和审批策略。Claude Code 保留自定义环境变量和深层配置，DSH 完整重装保留本机插件设置。
- 工作台显示实际审批状态、函数列表读取错误和重试入口。改进规则误报、ZIP 校验回归和缺语料报告。详见 [1.6.3 版本说明](docs/RELEASE_1.6.3.md)。

### v1.6.2 · 2026-12-17

- 多宿主安装器保留 Codex 相邻配置和 DSH 自定义设置。配置发生变化时为原文件创建独立备份。
- 同一目标的后台作业可以独立取消。侧栏收到不确定的写入结果后提示核验，不再自动重发。
- 修复自定义 `IG5_HOME`、MCP 握手说明、工作台快照、扫描失败误报和运行状态刷新。详见 [1.6.2 版本说明](docs/RELEASE_1.6.2.md)。

### v1.6.1 · 2026-12-16

- **DeepSeek Harness `0.3.0-rc.2` 兼容适配** — `engines.dsh` 与可选 `peerDependencies["@deepseek-ai/dsh"]` 更新为 `^0.3.0-rc.2`；真实 Agent 后台 `ig5_open` 保持原生 live-Agent 归属，浏览器工作台（`isWorkbenchUi`）无模型 turn 改为 IG5 本地作业表跟踪；`client.js` 注册 `ConversationViewDefinition(target="ig5", accepts=["ig5"])` 并使用结构化 `ConversationFocus` 导航（保留字符串焦点兼容）。
- **安装器与便携打包模板修复** — `install.ps1`、`uninstall.ps1`、`scripts/install_multihost.ps1` 及 `scripts/package_portable.ps1` 生成的 `install.bat` / `uninstall.bat` / `INSTALL.txt` 支持 `DSH_HOME`、`IG5_DSH_EXE`、`DSH_NODE_EXECUTABLE` 与运行中进程路径解析、停进程后二次校验，以及 `SymbolicLink` / `Junction` 旧入口链接（含悬空链接）安全清理；保留 `.ps1` UTF-8 BOM。
- **DSH 0.3 SDK 回归适配** — 同步更新隔离 SDK 测试、工作台测试、打包回归及评测守卫以适配 `dsh-session-data`、`dsh-tool-registry-native`、`ToolsService.getAll` 与 `sessionProjections.getProjections`。

### v1.6.0 · 2026-12-05

五大逆向支柱全面落地，融合 **一核四端全自动 MCP 架构**、**内置 `xdec` 原生反编译**、**通用 PE 自动脱壳**、**静态容器解包** 与 **Pro RE IDE 工作台**：

- **支柱 1 · 会话共享额度一键解除与扩容** — `ig5_profile` 与工作台新增 `clear` / `extend` 动作，彻底消除长周期深度逆向中的 20 次调用锁死
- **支柱 2 · 内置 `xdec` AArch64 / Mach-O 开箱即用反编译** — 集成只读一等引擎 `engine=xdec` 与 VM IR 反虚拟化管线，AArch64 ELF64 / Mach-O64 零不可用徽章直接反编译
- **支柱 3 · 通用 PE 智能自动脱壳** — 新增 `worker/universal_unpacker.py` 与 `source/native_bootstrap_unpack.js`，基于 Unicorn `W->X` 执行监控自动捕获 OEP 并联动 Scylla `.ig5iat` 重建导入表
- **支柱 4 · PyInstaller & Electron ASAR 静态容器解包** — 新增 `worker/container_unpack.py`，一键提取 PyInstaller PEP-552 `.pyc` 字节码与 Electron ASAR 源码包
- **支柱 5 · Pro RE IDE 10 标签工作台大升级** — 新增双栏伪代码/汇编联动（Split ASM）、ImHex 风格多进制字节检视器、节段熵光谱条（Entropy Ribbon）与 Unpack Studio 交互面板
- **多 Agent 宿主生态与去混淆增强** — 一核四端原生适配 DeepSeek Harness / Antigravity / Claude Code / Codex；同步合入上下文敏感 CFF 特化器、Z3 SMT 双级 MBA 规则网关、`.ig5trace` 轨迹自动提升器与移动端 Unidbg/AVD 双层虚拟机，CI 门禁 **144/144** 全量通过。详见 [v1.6.0 发布说明](docs/RELEASE_1.6.0.md)。

### v1.5.0 · 2026-12-05

全平台 **100% 全自动静态+动态逆向闭环**、**一核四端跨宿主插件架构**、**10 标签专业交互工作台大升级** 与 **全链路性能跃升**。

- **全宿主免审批全自动引擎（含 DeepSeek Harness & x64dbg 动调）** — 默认开启 `approvalMode: "auto"`，彻底打通 `danger-full-access` 下的 14 个写/无头调试/仿真/观测工具全自动连续调用，同时完整保留 `approvals.jsonl` 审计链与 `MID_INSTRUCTION_BREAKPOINT` 断点护栏
- **一核四端多宿主原生插件兼容** — 新增零外部依赖 `mcp_server.js` 与 `source/mcp_host_bridge.js`，原生适配 **DeepSeek Harness**、**Antigravity（反重力 Sidecar 侧边栏 + MCP App）**、**Claude Code** 与 **OpenAI Codex**，共享同一套引擎资产
- **专业逆向工作台 v1.5 全面升级（`client.js` + `/ig5-action`）** — 新增全自动快捷控制栏（一键载入样本、快速 EA 跳转、关闭会话）、零注入无损 **C 伪代码实时语法着色**、赛博网格 SVG CFG 拓扑与边色图例、函数内联重命名/写注释/Dossier 提取、**x64dbg 无头动态调试交互控制台（Start/Cont/StepOver/StepIn/Bpt/Regs/Stop + 寄存器矩阵）** 以及一键补丁导出与撤销回滚
- **全链路性能加速** — `/ig5-data` 引入基于会话修订（`dbRevision`）的 192 项 LRU 内存读缓存；工作台 `/ig5-jobs` 轮询实现签名去重与后台自适应降频；`runtime_pack.ps1` 引入 C# `Parallel.ForEach` 多核并行 SHA-256 校验，4,718 文件校验提速约 8–10 倍

### v1.4.0 · 2026-11-20

工具面扩展至 **Full 44**（新增 `ig5_app_observe`，14 个审批门），实现跨层观测、.NET/Electron 原生解析、精准断点护栏与极致减重增效。

- **一键安装与 413 MB 精简包** — 引入无损精简运行时供体与伴随合规源码包，Windows 便携压缩包由 `1.12 GB` 降至 **`~413 MB`**；新增双击即用 `install.bat` / `uninstall.bat`，完整适配最新官方 DeepSeek Harness `v0.2.2`
- **跨层动态观测（`ig5_app_observe`）** — 支持非合作式 Electron UI/IPC → Native Helper 联动触发、多进程真实血缘（`process_chain_scenario`）与 Android 7 阶段就绪探测及 JNI 虚表守卫
- **零依赖 JS/ASAR 与 .NET BSJB 解析** — 新增 `source/native_js_static.js` 离线解构 ASAR 与 Electron Fuses；`ig5_scan` / `ig5_funcs` / `ig5_strings` 遇 `.NET` `BSJB` 自动输出 `clrMetadata` 与可读 `ilOps` CIL 反汇编
- **Ghidra ↔ x64dbg 精准断点护栏** — `ig5_decompile` 直接返回 `rva`、`callSites[].returnRva` 与 `returnSites[].rva`，`ig5_dbg` 增加 `MID_INSTRUCTION_BREAKPOINT` 预检拦截，彻底消除手算偏移破坏多字节指令问题
- **上下文瘦身与防伪闭环** — `root-create`/`root-update` 增量摘要体积缩减 `>90%`，实测 KV 缓存命中率达 **`94%–97%`**；强制“先预提交可执行规则、再跑留出集独立验真”，门禁测试 `131/131` 全过

完整变更、审查口径与打包校验见 [1.4.0 说明](docs/RELEASE_1.4.0.md)。

### v1.3.0 · 2026-10-27

工具面由 Full 40 扩展至 Full 43，同时保持 Core 8、13 个审批门、既有预算和能力限制不变。

- **工具与调查入口** — 新增 `ig5_package`（APK/固件静态前端），并从 `ig5_profile` 拆出 `ig5_workspace` 与 `ig5_recovery`；增加持久函数结果、认证游标分页、最多 72 个函数的持久批处理和大型反编译结果完整重组
- **静态分析** — 增加 APK、固件、规则匹配、加壳特征、行为清单以及字符串与配置解码能力
- **动态与网络分析** — 增加 x64dbg API trace、CPU 写入/代码版本轨迹，以及已保存 HTTP 交换与本地样本的离线对应
- **VM 与去混淆研究** — 增加代码 epoch、阶段上下文、VM 角色/实例、CFF 状态分析、位向量候选和独立验证回执；这些能力仍受证据边界约束，不等于通用恢复任意 VMP 或业务逻辑

完整变更、审查口径与能力边界见 [v1.3.0 Release](https://github.com/Minglink/dsh-infinite-gen-5/releases/tag/v1.3.0) 和 [1.3.0 说明](docs/RELEASE_1.3.0.md)。

### v1.1.0 · 2026-10-20

引入独立 HTTP/HTTPS 采集、受控子代理交接与共享 IG5 调用预算，并修复 PE 导出表与分析入口混淆。

- **独立采集** — 新增 `ig5_capture` / `ig5_capture_control`，支持有界 HTTP/HTTPS 证据流与离线载荷检查，不依赖 Burp 程序
- **受控协作** — 交接绑定真实 DSH 父子会话；子代理读取、提交证据并实际完成后，父代理才能进行正式复核
- **共享预算** — 显式启用后，父、子及后代 IG5 调用统一计账，已分发失败调用也计数；重载不会清零
- **导出表修复** — 真实 PE 导出目录与分析入口、TLS 回调分开处理，转发项、无名项与 partial 诊断保留

详见 [v1.1.0 Release](https://github.com/Minglink/dsh-infinite-gen-5/releases/tag/v1.1.0) 与 [1.1.0 发布说明](docs/RELEASE_1.1.0.md)。

---

## 💬 官方交流社区

> 📌 **非盈利开源公益项目，严禁任何主体用于商业售卖、付费倒卖或黑灰产牟利，仅供技术研究交流。**

- 🔴 红队安全交流 QQ 群：`1138591034`
- 📺 腾讯频道技术交流社区：`pd86424753`
- 🌐 技术研究论坛：[OpenOrigin](https://openorigin.link/)
- 🛒 插件生态市场：[DeepSeek Harness Hub](https://deepseek.stream/)（生态入口不代表官方背书）

<p align="center">
  <img src="assets/community.jpg" width="240" alt="DeepSeek 网安逆向技术交流社区" />
</p>

---

## 📄 开源协议与非商用特别声明（License）

本项目采用 **[CC BY-NC-SA 4.0（署名-非商业性使用-相同方式共享 4.0 国际许可协议）](LICENSE)** 进行开源，并附加以下严格的法律与商业限制条款：

1. 🚫 **严禁直接商业使用**：禁止任何个人、企业或第三方将本项目自有代码、组件、前端界面及文档用于商业售卖、付费倒卖、付费社群、会员增值服务或黑灰产牟利。随包第三方源码、运行件和依赖继续适用各自上游许可，项目 NC 条款不覆盖它们。
2. 🚫 **严禁二次开发商业化**：任何基于本项目的 Fork、修改、重构、二次开发或作为组件嵌入其他软件时，**必须严格继承 CC BY-NC-SA 4.0 协议并完全开源，绝对禁止将任何二次开发或衍生作品用于商业营利**。二开商用属于严重侵权及违法违规行为。
3. ⚖️ **违规终止与法律追责**：任何违反非商业性条款或将本项目用于违法黑产活动的行为将导致开源授权自动且永久终止，原作者保留依法追究侵权方民事赔偿与法律责任的一切权利。

<details>
<summary><b>⚖️ 合规使用与独立性声明</b></summary>

> ### ⚖️ 严正法律免责与合规使用声明（Strict Legal & Compliance Disclaimer）
>
> **【合规与合法使用严正申明】**：本项目坚决反对并严禁任何形式的违法犯罪行为！本项目开发者绝不支持、不鼓励、不协助任何未授权漏洞挖掘、黑灰产破解、非法获取计算机信息系统数据或破坏计算机信息系统的活动。
>
> 1. **合法受控范围限定**：本项目定位为面向安全研究员、逆向工程师、高校师生及企事业单位的**辅助逆向工程科研工具与防御性软件安全审计套件**。使用本工具必须严格遵守《中华人民共和国网络安全法》、《中华人民共和国数据安全法》、《中华人民共和国计算机软件保护条例》及相关司法解释。**严禁在未经软件著作权人或资产所有者合法书面授权的目标、商业软件或生产系统上运行本项目**。一切逆向与调试行为必须严格限制在自有软件、授权网络安全演练靶标、开源软件审计及合规教学科研环境中进行。
> 2. **严禁违法恶意用途**：使用者严禁利用本项目直接或间接从事：
>    - 破解侵犯正版软件版权、绕过数字版权管理（DRM）或商业授权验证机制；
>    - 分析、提取或利用漏洞编写武器化恶意载荷、病毒木马或勒索软件；
>    - 逆向分析特定受保护的关键信息基础设施系统并实施未授权入侵或窃密；
>    - 违反相关大模型提供商的《服务条款（Terms of Service）》与《滥用政策（Usage Policy）》。
> 3. **开源协议与严格非商用限制（CC BY-NC-SA 4.0）**：本项目依据 **CC BY-NC-SA 4.0** 及严禁商用特别条款"按现状（AS-IS）"提供。**严禁任何个人、企业或第三方将本项目（或二次开发衍生版本）用于商业售卖、付费倒卖、商业培训封装或黑灰产牟利，二次开发商用属于严重违法违规行为**。使用者应对自身的所有下载、部署、运行、修改、传播行为以及由此产生的全部输入与输出后果承担独立、完全的法律责任。项目作者与贡献团队绝不承担任何因使用者滥用导致的直接、间接或连带责任。
> 4. **第三方独立性声明**：本项目属于完全独立的开源逆向辅助工具研究项目，与 DeepSeek 官方或其关联主体无任何隶属、商业合作或官方背书关系。

</details>

---

<p align="center">
  <b>如果 IG5 对你的有帮助，点一个 Star ⭐ 就是最大的支持</b><br/><br/>
  <img src="https://img.shields.io/github/stars/Minglink/dsh-infinite-gen-5?style=flat-square&color=yellow&label=%E5%BD%93%E5%89%8D%20Stars" alt="当前 Stars" />
  <img src="https://img.shields.io/github/commit-activity/m/Minglink/dsh-infinite-gen-5?style=flat-square&color=orange&label=%E6%9C%88%E6%8F%90%E4%BA%A4%E6%B4%BB%E8%B7%83%E5%BA%A6" alt="提交活跃度" />
  <img src="https://img.shields.io/badge/%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC-v1.7.2-blue?style=flat-square" alt="最新版本" />
  <img src="https://img.shields.io/badge/%E6%95%B0%E6%8D%AE%E6%88%AA%E8%87%B3-2026--12--30-blue?style=flat-square" alt="数据截至" />
</p>
