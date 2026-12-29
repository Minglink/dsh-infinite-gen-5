# 无限五代 IG5 v1.7.2

2026-12-30 · Windows x64 & POSIX Lite Core · 实现版本 `20261230-release-1.7.2`

**v1.7.2** 将 IG5 升级为 **「一核五端」** 全宿主开源逆向工作台（新增 **Pi Coding Agent** 原生零依赖扩展，合入社区 DSH `0.4.0-rc.2` 谱系修复并前瞻兼容 `0.4.1-alpha.1`），同时一次性落地 **5 项逆向研究功能与性能深度优化**，彻底解决 Issue `#44`。

---

## 一核五端 · 最新宿主版本适配矩阵（2026-12-30）

| AI 宿主 | 适配版本 | 接入方式与本次升级 |
|---|---|---|
| **DeepSeek Harness (DSH)** | `>=0.3.0-rc.2 <0.5.0-0`（实测 `0.4.0-rc.2` / `0.4.0-rc.1` / `0.3.0-rc.5`，前瞻 `0.4.1-alpha.1`） | 合入社区 `0.4.0-rc.2` `SessionHeader` 谱系识别（`isSubagentAgent` 优先按 `origin: "subagent"` / `delegationDepth > 0` 分类，rewind/fork 根会话保持独立控制账本，保留 `0.3.x` 回退）；`test_host_sdk.mjs` 支持 `ctx.use ?? ctx.plugin` 与解包/npm 目录 |
| **Google Antigravity（反重力）** | **`2.43.1`** | Sidecar 10 标签冰晶面板 + SEP-1865 MCP App `aux_pane`（`hideFloatingComposer: true`）+ MCP `2025-11-25` 协议协商 + `buildWorkbenchSnapshot` 并行加速 |
| **Claude Code（克劳德）** | **`2.1.35x`** | `.claude-plugin/plugin.json` 零警告通过 `claude plugin validate .` + 全量 46 MCP 工具严格 Schema 交集校验 |
| **OpenAI Codex CLI（GPT）** | **`0.180.0`** | `~/.codex/config.toml` 无损 TOML 合并 + 9 技能同步 + OpenAI Function Calling 严格 Schema 校验 |
| **Pi Coding Agent（新增）** | **`@mariozechner/pi-coding-agent`** | 新增零外部适配器依赖原生扩展 `hosts/pi/extensions/ig5.mjs`（原地注册 45 工具）+ `~/.pi/agent/mcp.json` 无损合并 + 9 技能同步，支持 `install_multihost.ps1 -Targets pi` 与 `install_multihost.sh --targets pi` |

---

## 逆向研究功能与性能深度优化

1. **解决 Issue `#44` — 新增非算法类逆向交付契约（`patch-artifact` / `structural-report`）**
   - `source/investigation_verifier.js` 与 `source/investigation_assessment.js` 新增 `patch-artifact`、`structural-report` 交付类型及 `patch-verified` 观测项。
   - APK 去广告、二进制补丁与结构分析报告只需提交 `candidateExplanation.summary` 及对应的静态/补丁收据即可完成验证闭环，不再误触发 `io-transform` 数学规则与留出集死锁。
2. **<10ms 零依赖极速文件头预分诊（`source/fast_header_triage.js`）**
   - `ig5_open` 后台打开样本时立刻解析 PE / ELF / Mach-O / ZIP-APK 头部（格式、架构、位数、入口 RVA、节数、RWX 节、头部熵与加壳提示），在 Ghidra JVM 热身期间 10ms 内即返回 `fastTriage`。
3. **领域按需工具面（省 45%–60% Token）+ 大函数窗口化反编译**
   - `ig5_profile(toolset=...)` 与 `/ig5 toolset` 新增 4 个领域档位：`static`（23 工具）、`dynamic`（17 工具）、`crypto`（17 工具）、`unpack`（17 工具），保留 `core`（8）与 `full`（44）。
   - `ig5_decompile` 新增 `max_lines` 与 `focus_line` 参数，超大混淆/VMP 函数支持按行窗局部聚焦阅读而不撑爆上下文。
4. **动静联动自动回灌（`ig5_sync(action="apply_runtime_observations")`）**
   - 支持将 `ig5_dbg` / `ig5_emulate` / `ig5_app_observe` 捕获的运行时解密字符串、间接跳转真实目标批量回写到 Ghidra/Reverse 静态数据库注释与符号名，附带 `dbRevision` 证据回执。
5. **并发 RPC 防重入合并 + 缓存扩容 + 工作台快照并行化**
   - `/ig5-data` 读缓存从 `192` 扩容至 `384` 并加入 `inFlight` Promise 合并，消除并发重复反编译；`buildWorkbenchSnapshot` 改为两阶段 `Promise.all` 并行拉取。
