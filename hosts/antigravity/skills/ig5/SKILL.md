---
name: ig5
description: "无限五代 `/ig5` 快捷控制入口：支持 status、engines、open、toolset、deobfuscate、state、state-validate、export、resume 与打开逆向工作台面板。"
---

当用户输入 `/ig5` 或要求执行 IG5 快捷控制命令时，按子命令直接映射为对应的 `ig5_*` MCP 工具调用（无需冗长铺垫，直接执行并返回结构化结果）：

- `/ig5` 或 `/ig5 status`：调用 `ig5_status` 与 `ig5_profile`（无参查询），汇总当前已打开样本会话、数据库修订（`dbRevision`）、工具面档位与捕获状态。
- `/ig5 engines`：对 `ghidra` 与 `x64dbg` 分别调用 `ig5_doctor`（若配置了 `xdec` 则一并检查），输出各引擎版本、能力与就绪状态。
- `/ig5 open [--engine ghidra|reverse|xdec] <样本路径>`：调用 `ig5_open`（静态加载，绝不执行目标样本），并在打开后调用 `ig5_workbench` 同步刷新右侧可视化工作台。
- `/ig5 toolset full` 或 `/ig5 toolset core`：调用 `ig5_profile` 传入 `{"toolset": "full"}` 或 `{"toolset": "core"}`。
- `/ig5 deobfuscate [--engine ghidra|reverse] <十六进制函数地址> <样本路径>`：确保样本已静态打开，调用 `ig5_microcode` / `ig5_ir`（只读去混淆覆盖层与 p-code 分析）输出单函数去平坦化/微码简化分析报告。
- `/ig5 state <轨迹JSON路径>`：调用 `ig5_protocol` 对指定轨迹文件执行状态前缀树/观察状态模型推断。
- `/ig5 state-validate <报告UUID> <留出集轨迹JSON路径>`：调用 `ig5_protocol` 验证已保存状态报告在留出轨迹上的接受/拒绝情况。
- `/ig5 export [--engine ghidra|reverse] <样本路径>`：调用 `ig5_export_diff` 导出当前数据库补丁与变更摘要。
- `/ig5 resume`：在用户直接发起的回合内调用 `ig5_profile` 传入 `{"collaboration": {"action": "resume"}}`，解除当前会话的取消锁存。
- `/ig5 quota unlimited`（或 `/ig5 unlock`）：在用户直接发起的回合内调用 `ig5_profile` 传入 `{"collaboration": {"action": "clear"}}`，一键解除当前会话的工具调用共享额度限制，恢复无限调用（无需新开会话）。
- `/ig5 workbench`：调用 `ig5_workbench` 打开或聚焦右侧栏「IG5 逆向工作台」。
