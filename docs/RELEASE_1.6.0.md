# 无限五代 1.6.0 · 一核四端全自动逆向与五大能力支柱

日期：2026-12-05。本版本（实现标识 `20261205-release-1.6.0`）在一核四端跨宿主 MCP 架构与全自动免审批闭环之上，正式落地五大核心逆向能力支柱、M0–M5 去混淆/VM 恢复管线及多 Agent 宿主专属优化。

## 核心更新

- **一核四端跨宿主架构（DeepSeek Harness · Antigravity · Claude Code · OpenAI Codex）**：
  - 新增零外部依赖 Stdio MCP 服务端 `mcp_server.js` 与跨宿主桥接层 `source/mcp_host_bridge.js`，支持 MCP `2025-06-18` / `2025-03-26` / `2024-11-05` 协议、NDJSON / Content-Length 双帧格式及 SEP-1865 MCP App（`ui://ig5/workbench.html`）。
  - 全部 46 个 MCP 工具（Full 44 + `ig5_workbench` + App 独占 `ig5_workbench_data`）通过 Gemini / Claude / OpenAI 严格 JSON Schema 交集清洗；Core 8 ↔ Full 44 动态切换触发 `notifications/tools/list_changed`。
  - 新增多宿主安装器 `scripts/install_multihost.ps1`，支持一条命令同时配置 Antigravity（Sidecar 10 标签侧栏 + MCP App + 9 技能 + `ig5-reverser` 子代理）、Claude Code（`.claude-plugin/plugin.json` + `.mcp.json` + 技能与子代理）、OpenAI Codex CLI（`~/.codex/config.toml` + 9 技能）与 DSH，并共享同一套 `runtimes/` 引擎目录（零重复拷贝）。
- **默认全自动免审批执行闭环（`approvalMode="auto"` / `IG5_APPROVAL_POLICY="auto"`）**：
  - 全部 14 个写操作、无头 `x64dbg` 动调、Unicorn 仿真与跨层观测工具默认免审批弹窗直连执行，持续写入 `approvals.jsonl` 审计流水并保留 `ig5_undo` 回滚与 `MID_INSTRUCTION_BREAKPOINT` 断点护栏（受控环境可切回 `strict` / `two-step`）。
- **v1.6.0 五大支柱能力**：
  1. **共享调用额度一键解除与扩容**：`ig5_profile` 与工作台新增 `clear` / `extend` 动作，消除 20 次调用上限锁死（`source/delegation_control.js`）。
  2. **内置 `xdec` AArch64 / Mach-O 零依赖原生反编译**：集成只读一等引擎 `engine=xdec` 与 `ig5-vm-ir-v1` 反虚拟化管线（`source/native_xdec_bridge.js`、`source/lift_xdec_jobs.js`）。
  3. **通用 PE 智能自动脱壳**：基于 Unicorn `W->X` 执行追踪自动捕获 OEP 并联动 Scylla `.ig5iat` 重建导入表（`source/native_bootstrap_unpack.js`、`worker/universal_unpacker.py`）。
  4. **PyInstaller & Electron ASAR 静态容器解包**：新增 `worker/container_unpack.py`，支持 PyInstaller PEP-552 `.pyc` 修复提取与 Electron ASAR 静态解包。
  5. **Pro RE IDE 10 标签工作台大升级**：`client.js` 与 `assets/mcp-workbench.html` 新增双栏伪代码/汇编联动（Split ASM）、ImHex 字节检视器、节段熵光谱条（Entropy Ribbon）、Unpack Studio 与 `/ig5-action` 直连动作回路；`/ig5-data` 引入 192 项 `dbRevision` LRU 读缓存，安装包引入 C# 多核并行 SHA-256 极速校验。
- **去混淆、VM 恢复与移动端增强**：
  - 合入上下文敏感 CFF 特化器（`source/cff_specializer.js`）、32 向量快筛 + Z3 SMT 双级 MBA 规则网关（`source/verifiers/mba_rule_gate.js`）、VM 副作用摘要（`source/vm_effect_summary.js`）、`.ig5trace` 轨迹自动提升器（`source/vm_trace_lifter.js`）以及移动端 Unidbg/AVD 双层虚拟机管理（`source/native_android_vm.js`）。

## 2026-12-05 实测门禁与审查口径

- **语法检查**：JS/MJS **563/563** 通过，Python **260/260**（随包 `runtimes/ghidra/python/python.exe`）通过。
- **模块分层与单样本登记**：6 层 **200** 个模块层间依赖 **0 违规**；单样本脚本登记 **15/15** 完整。
- **工具面预算**：Core 8 `1,914 / 4,000` tokens，Full 44 `18,461 / 19,000` tokens（最大单工具 `ig5_workspace` 2,609 tokens）。
- **核心门禁套件（`node tools/ci/run-gate.mjs`）**：**144/144 全部通过**（失败 0、超时 0、缺失 0），包含 `mcp-multihost` 与 `v16-features` 全量回归。
- **审查台账说明（`docs/review/ledger.json`）**：敏感闭包共 41 个关键文件（28 有效、11 因本轮演进已过期、2 新增 `mcp_server.js` / `source/mcp_host_bridge.js` 待审查）；本版本不冒称真人签核，严格遵循「未经用户明确授权不得代签」纪律，待后续真人复审或显式授权代理复审更新台账。
- **Windows x64 自包含便携发行包**：`IG5-1.6.0-Windows-x64-portable.zip`（`434,770,742` 字节 / ~414.6 MB，含 4,767 个校验文件，SHA-256：`878b79fdbd6eaefca2c6fad1d7157e9a779fecae0f8ff574502678e011d1fd54`，已发布至 [v1.6.0 Release](https://github.com/Minglink/dsh-infinite-gen-5/releases/tag/v1.6.0)）。
