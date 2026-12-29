# 无限五代 IG5 v1.7.1

2026-12-29 · Windows x64 & POSIX Lite Core · 实现版本 `20261229-release-1.7.1`

**v1.7.1** 是「一核四端」全宿主最新生态适配版本，面向四大主流 AI 宿主最新发行版完成全面对齐与隔离虚拟环境全量验证，同时修复了 GitHub `#46`（DSH `0.4.0-rc.1` 兼容拦截）与 POSIX 多宿主安装器缺陷。

---

## 核心变更

### 1. DeepSeek Harness `0.4.0-rc.1` & `0.3.x` 双代兼容（解决 `#46`）
- `package.json` 的 `engines.dsh` 与可选 `peerDependencies["@deepseek-ai/dsh"]` 更新为 **`>=0.3.0-rc.2 <0.5.0-0`**，同时兼容 `0.3.0-rc.2 ~ rc.5` 与最新 `0.4.0-rc.1+`。
- `scripts/test_host_sdk.mjs` 新增对**解包目录 `resources/app`** 与 **npm 安装目录 `@deepseek-ai/dsh`** 的原生支持，不再强依赖单一 `app.asar` 文件。
- 在真实 `@deepseek-ai/dsh@0.4.0-rc.1`（npm 666 包）与本机 `0.3.0-rc.5`（`app.asar.bak`）双版本 SDK 上均通过全部 **43 / 43** 宿主 SDK 断言（含 `app-boot` 兼容检查器、`SlotCore`、`uiConversation`、`Core 8 / Full 44` 作用域隔离、`sessionProjections`、8 技能、`/ig5` 命令、Full-Auto 与 14 项严格审批门、LCM 记忆与 Cordis 卸载清理）。

### 2. Google Antigravity `2.43.1` 适配
- `mcp_server.js` 新增最新 MCP 协议版本 **`2025-11-25`** 协商支持（向后兼容 `2025-06-18` / `2025-03-26` / `2024-11-05`）。
- `source/mcp_host_bridge.js` 为 `ig5_workbench` 的 `aux_pane` 入口新增 Antigravity `2.43.1` 扩展参数 `hideFloatingComposer: true`，避免侧栏最大化时悬浮输入框遮挡工作台底部操作区。
- 同步更新 `hosts/antigravity/plugin.json`、`hosts/antigravity/sidecars/ig5_panel/package.json` 及 SEP-1865 工作台元数据至 `v1.7.1`。

### 3. Claude Code `2.1.35x` 适配
- `.claude-plugin/plugin.json` 升级 `1.7.1` 并补齐 `"icon": "./assets/ig5-whale.png"`（`1100×1100` 方形 PNG），通过 `claude plugin validate .` **零警告、零错误**校验。

### 4. OpenAI Codex CLI `0.180.0` 与跨平台安装器修复
- `scripts/install_multihost.sh` 修复两处 Linux/macOS POSIX 安装器缺陷：
  - 修复调用 `scripts/merge_mcp_config.mjs` 时字段名不匹配（`text` → `config`）；
  - 修复 Antigravity 写入路径（`.mcp.json` → `mcp_config.json` 与 `sidecars/ig5_panel/ig5_source.json`），并补齐 `/ig5` 技能目录复制。
- `scripts/runtime_pack.ps1` 与 `scripts/package_portable.ps1` 同步支持 `1.7.1` 运行时供体复用与最新 DSH 兼容范围文案。

---

## 隔离虚拟环境验证结果

所有测试均在独立临时沙箱目录执行，未修改本机真实宿主配置：

- **真实 DSH `0.4.0-rc.1` SDK (`test_host_sdk.mjs`)**：**43 / 43** 通过
- **真实 DSH `0.3.0-rc.5` SDK (`test_host_sdk.mjs`)**：**43 / 43** 通过
- **Claude Code 清单验证 (`claude plugin validate .`)**：通过（0 警告、0 错误）
- **Stdio MCP `2025-11-25` 端到端实测**：46 工具严格 Schema 清洗（零 `oneOf`/`const`/空 `enum`）、SEP-1865 `ui://ig5/workbench.html`、`hideFloatingComposer` 全部通过
- **四宿主虚拟沙箱安装 & 幂等升级 (`install_multihost.ps1 -Targets all`)**：Antigravity / Claude Code / Codex / DSH 无损合并与 9 技能同步全部通过
- **多宿主桥接回归 (`npm run test:multihost`)**：**8 / 8** 通过
- **便携打包与供体回归 (`scripts/test_capture_pack.ps1`)**：**14 / 14** 通过
- **安装/卸载全场景回归 (`scripts/test_install_package.ps1`)**：**40 / 40** 通过
- **全量 CI 门禁 (`npm run ci`)**：**139 / 139** 通过（577 JS 文件语法 0 错误，209 模块层间依赖 0 违规）
