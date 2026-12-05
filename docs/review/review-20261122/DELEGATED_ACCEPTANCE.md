# 用户授权代理复审记录（2026-11-22）

- **审查性质**：`user-authorized-agent-review`（用户明确授权的代理复审，不冒称真人亲审）
- **实际执行者**：Antigravity
- **授权人**：`bai`
- **授权来源**：会话 `a9912a87-b660-46ae-b353-044885533404`，指令 `"授权    可以实机测试"`
- **覆盖范围**：`docs/review/ledger.json` 中全部 14 个待签文件（12 个已过期 + 2 个本轮新纳入 `sensitiveFiles` 的 xdec 执行器）；其余 25 个文件字节与历史签署基线一致，继续有效。

## 本轮发现并已修复的问题

1. **`index.js` 关闭清理遗漏（已修复）**：插件卸载清理函数（L1409–L1420）原先调用了 `mgr.kernel?.dispose()`、`mgr.trace?.dispose()`、`mgr.lifter?.dispose()`，但遗漏了 `mgr.xdec?.dispose()` 与 `mgr.xdecDevirt?.dispose()`。已补齐两处 `dispose()` 调用，确保插件退出时不会残留 BYO xdec / devirt 子进程。
2. **`tools/ci/module-map.json` 敏感清单遗漏（已修复）**：原先漏登 `adapters/xdec/adapter.py` 与 `worker/xdec_devirt_worker.py`，已补入 `sensitiveFiles` 并更新台账至 39 项。
3. **轨道 A `pyxdec` 接线与 4551 校验缺口（已修复）**：在 `engine_runtime.js` 的 `validateXdecManifest()` 补齐可选 `pyxdec` 条目校验与 Windows 4551 阻断检查，并在 `source/lift_xdec_jobs.js` 接入自动解析。
4. **L3 实机编译与端到端联调发现并修复的 3 处真实后端缺陷（已修复并实测通过）**：
   - `XDEC_SPEC` 环境变量在真实 `xdec.exe` 中要求指向 `.xspec` 文件（`specs/arm64.xspec`）而非目录；已在 `engine_runtime.js` 解析 `specFile` 并在 `native_xdec_bridge.js` / `worker_transport.js` / `lift_xdec_jobs.js` 优先传入 `specFile`。
   - 真实编译产出的 Python 扩展文件名为 `xdec.cp312-win_amd64.pyd`；已更新 `scripts/generate_xdec_manifest.mjs` 的自动识别模式。
   - 真实 `xdec.cp312-win_amd64.pyd` API 与原 `worker/xdec_devirt_worker.py` 存在 5 处不匹配（`rf.add`、`fb.const`、`out.c_text`、`interp.memory.read` 及 `Maturity.Cfg` 下 `ret` 需 0 操作数并先 `write_reg`）；已全部对齐并在真实 `xdec.cp312-win_amd64.pyd` 实测反编译 + `Interpreter` 差分校验通过。

## L3 实机测试记录（外部 BYO 目录 `C:\Users\Administrator\xdec-byo`，零代码拷入 IG5 仓）

- 编译工具链：MSVC 19.44（VS 2022 BuildTools）+ CMake + Ninja + 隔离 `pybind11 3.1.0`（`C:\Users\Administrator\xdec-byo-deps`，未修改全局 Python）+ Python 3.12.10。
- `node scripts/generate_xdec_manifest.mjs --root C:\Users\Administrator\xdec-byo --compiled-types-dir C:\Users\Administrator\xdec-byo-src\types`：生成 25 文件清单并自检通过。
- `XdecJobs`（`ig5_ir level=xdec`）：真实 `xdec.exe` 对自造 AArch64 ELF64 成功执行 `info` 与 `decompile`（准确还原 `return ((arg1 + arg2) + 0x2a);`）。
- `WorkerManager`（一等只读 `engine=xdec`）：`doctor` / `open` / `decompile` / 写操作拒绝（`XDEC_READ_ONLY_ENGINE`）/ `close` 全流程通过。
- `LiftXdecJobs`（`ig5_ir level=devirt, backend=pyxdec`）：真实 `xdec.cp312-win_amd64.pyd` 成功反编译 custom64 VM IR 并通过 2 组向量的 `Interpreter` 差分校验（还原 `return (arg1 + arg2) ^ 0x55;`）。

## 逐文件复审口径

- **完整阅读并核验（11 个）**：
  - `engine_runtime.js`
  - `source/approval_gate.js`
  - `source/attachment_lease.js`
  - `source/host_platform.js`
  - `source/implementation_info.js`
  - `source/worker_transport.js`
  - `source/worker_manager.js`
  - `integration_tools.js`
  - `capture_tools.js`
  - `adapters/xdec/adapter.py`
  - `worker/xdec_devirt_worker.py`
- **承接历史完整基线 + 本轮安全关键段核验（3 个）**：
  - `index.js`（核验入口配置、审批门挂载、只读 `engine=xdec` 写拒绝、并发队列与 `expected_revision` 前置核验、关闭 `dispose()` 清理）
  - `adapters/x64dbg/adapter.py`（核验 `Mode=local`、无窗启动、Windows 4551 阻断落盘与不重试、`KillJob` 与 `taskkill` 清理）
  - `worker/ig5_worker.py`（核验 `m_idapython` 审批门后置执行边界与输出截断）

## 门禁核验

- `node tools/ci/module-audit.mjs --strict`：通过（39/39 有效，0 过期，0 未审查）
- 轨道 A 门禁测试（`test_xdec_manifest.mjs`、`test_xdec_bridge_m2.mjs`、`test_vm_ir_devirt_m3.mjs`、`test_xdec_first_class_m5.mjs`）：通过
