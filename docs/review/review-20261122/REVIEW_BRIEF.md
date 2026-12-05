# 敏感闭包人工复审简报（2026-11-22）

> **声明**：本简报仅作为人工复审指引，**不构成人工签核**。按 `AGENTS.md` 与 `docs/review/ledger.json` 规定，本轮未自动执行 `node tools/ci/module-audit.mjs --sign`。
> 对应台账：`docs/review/ledger.json`（39 个关键文件，25 有效 / 12 已过期 / 2 未审查）。

## 1. 本轮新增纳入敏感闭包的执行器（2 个，状态：`unreviewed`）

已将新增的外部原生/Python 执行器补入 `tools/ci/module-map.json` 的 `sensitiveFiles` 并更新台账：

| 文件 | 行数 | 当前 SHA-256 (前12位) | 关键安全不变量核对 |
| :--- | ---: | :--- | :--- |
| `adapters/xdec/adapter.py` | 554 | `0db962f975e3` | `WRITE_METHODS`（L39–L42, L468–L469）拒绝全部写 RPC；拒绝 Windows PE（L167–L168）；`subprocess.run` 仅参数数组调用无 shell 拼接，超时上限 `MAX_TIMEOUT_SEC=50`，输出截断 `4 MiB`；Mach-O 显式披露 `entryRegAssumptions`。 |
| `worker/xdec_devirt_worker.py` | 493 | `9c4b3f539aa7` | 净室解释器对未映射读 fail-closed（`VM_IR_UNMAPPED_READ`，不静默补零）、对不可变段写 fail-closed（`VM_IR_IMMUTABLE_WRITE`）、步数上限 `100000` / 调用深度 `32`；`pyxdec` 路径构造双份 `Cfg` 避免 `std::move` 消费，使用 `Interpreter` 校验返回值与完整内存切片；声明 `nativeTargetExecuted/universalProof/wholeBinaryVerified/businessAccepted` 均为 `False`。 |

## 2. 已过期关键文件（12 个，状态：`stale`）

### 2.1 本轮及近期核心变更（重点审阅，6 个）

| 文件 | 行数 | 当前 SHA-256 (前12位) | 核对要点 |
| :--- | ---: | :--- | :--- |
| `engine_runtime.js` | 580 | `2ff911ec9561` | 新增 `validateXdecManifest()`（L122–L257）：拒绝 symlink/路径穿越/绝对条目路径；校验全部文件大小与 SHA-256；校验 `XDEC_TYPES_DIR` 可重定位性；对 `executable`、所有 `plugins` 与可选 `pyxdec` 检查 Windows 4551 阻断记录；`detectRuntimes()`（L508–L547）以只读 BYO 暴露 `xdec`（`portable: false`）。 |
| `source/worker_transport.js` | 315 | `dff3098a2df0` | `workerEnvironment()`（L17–L33）维持最小白名单过滤宿主密钥；`workerLaunch()` 新增 `provider === 'xdec'`（L46–L64），以 `-I -B` 启动 `adapters/xdec/adapter.py --serve`，仅注入 `XDEC_SPEC`（及可重定位时的 `XDEC_TYPES_DIR`）。 |
| `source/worker_manager.js` | 830 | `b2b9d096eab2` | `rpc()` 前置拦截 `session?.engine === 'xdec' && this.isMutation(method, params)`（L356–L357），fail-closed 拒绝写操作；`engines()` 暴露只读 BYO `xdec`（L605–L609）。 |
| `index.js` | 1428 | `1eb284376060` | 汇总 `xdecRoot` 配置（L95）；审批门接线保持 14 个 `IG5_WRITE_TOOLS`；对 `engine=xdec` 的写工具调用前置拒绝（L1340–L1343）。 |
| `integration_tools.js` | 274 | `7c23cc8fbad1` | `ig5_ir` 新增 `level=xdec` / `level=devirt` / `level=trace_xdec`（L104–L129），仅走只读/离线通道，参数隔离校验无越权写入口；`LiftXdecJobs` 现已自动从已校验 `cfg.xdecRoot`/`IG5_XDEC_ROOT` 解析 `pyxdecDir`。 |
| `capture_tools.js` | 295 | `5fd6ce117f43` | `ig5_capture` 保持只读（含 `correlate` 静态对照）；`ig5_app_observe`（L95–L290）位于 `IG5_WRITE_TOOLS` 审批门内。 |

### 2.2 其他已过期文件（上次签署 2026-10-24/26 之后有修订，6 个）

| 文件 | 行数 | 当前 SHA-256 (前12位) | 核对要点 |
| :--- | ---: | :--- | :--- |
| `source/approval_gate.js` | 132 | `e01881c34920` | `IG5_WRITE_TOOLS` 包含 14 个审批门（含 `ig5_app_observe`）；`describeOperation()` 不截断任何载荷，超 `131072` 字符直接 `deny`；`ig5_capture_control` 请求体脱敏；owner cleanup 信号处理与 `post-execute` 审计留痕逻辑完整。 |
| `source/attachment_lease.js` | 65 | `548071e59966` | 按 `PID + OS 创建身份 + nonce` 判定租约，支持 Win32/Linux/macOS（`ps -o lstart=` SHA-256 哈希化），异主机/未知/legacy 一律 `releasable: false` fail-closed。 |
| `source/host_platform.js` | 44 | `bb3242a40453` | 仅声明支持 `win32-x64`、`linux-arm64`（需确认 glibc）、`darwin-arm64`，其余平台明确报错。 |
| `source/implementation_info.js` | 4 | `0e40fd7eb229` | 仅版本号常量更新为 `20261120-release-1.4.0`。 |
| `adapters/x64dbg/adapter.py` | 1343 | `e2b99b260794` | 需结合上次 2026-10-26 基线核对调试器桥接与 `apitrace` 变更。 |
| `worker/ig5_worker.py` | 1544 | `2ab3a7f1cfae` | 需结合上次 2026-10-24 基线核对核心 worker RPC 变更。 |

## 3. 人工审阅后的签署命令

在 `dsh-infinite-gen-5-master` 目录下，逐个审完后签署（或全部审完后一次性签署）：

```powershell
# 逐文件签署示例
node tools/ci/module-audit.mjs --sign engine_runtime.js --by <你的名字>
node tools/ci/module-audit.mjs --sign adapters/xdec/adapter.py --by <你的名字>
node tools/ci/module-audit.mjs --sign worker/xdec_devirt_worker.py --by <你的名字>

# 全部 14 项审阅完成后一次性签署并做严格校验
node tools/ci/module-audit.mjs --sign all --by <你的名字>
node tools/ci/module-audit.mjs --strict
```
