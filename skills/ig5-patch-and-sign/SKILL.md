---
name: ig5-patch-and-sign
description: "使用 IG5 对已确定的补丁实施 expected 字节核验、全自动免审批写入、当前数据库导出及回滚验证，按需用版本差异定位和函数仿真复核。"
---

默认静态后端为 `engine=reverse`、`reverseProvider=bundled`，随包服务的实际 `provider=ghidra`，无需本机商业安装；显式 `engine=ghidra` 使用独立车道，商业扩展仅在显式配置 `reverseProvider=commercial` 时使用。先从 `ig5_status` 核对路径、engine、provider、capabilities、projectId/artifactId 与 dbRevision；结果保留来源，不能把两引擎数据库当成一致内存。路径相同不保证内容相同，地址用十六进制字符串并区分静态 VA、RVA、文件偏移和运行时 VA。Ghidra 分析预算到期的 partial 结果只能作为部分证据，不称完整分析。

确认用户期望、目标函数、EA 与实际文件偏移。先用 `ig5_bytes` 读取原始字节，并通过反编译、控制流或反汇编证据说明拟改字节为何实现预期行为。记录原始字节和预期替换，工作流优先显式传入可选 `expected` 以触发前置比较；发现目标字节与依据不一致时先重新定位，不盲写旧偏移或未加载区域。需要高级工具时先调用 `ig5_profile toolset=full`，用户也可用 `/ig5 toolset full`。按返回的 `toolsetScope` 判断作用域：支持作用域的宿主仅切换当前 agent，旧宿主明确返回 `plugin-instance` 时才影响插件实例。两种切换均不持久化。

在已打开静态目标上，用 `ig5_workspace target=... workspace={action:create,goal:...}` 建立补丁调查任务，或用 `workspace={action:get,id:...}` 恢复。更新以本次返回的 `taskRevision` 作为 `expected_task_revision`，冲突后重新读取。优先用 `ig5_decompile style=dossier task_id=...` 保存修改前的单函数系统证据，检查章节 ok/truncated/unsupported/error、provenance 和 partial；正文响应预算不等于全部后端计算预算。任务仅持久分析元数据，不写 IDB；status/conclusion 是调用者陈述，不代替验证。修改或重开后旧快照可能 stale，重新取 dossier 和字节后再作判断。

通过标准工具调用全自动提交 `ig5_patch_bytes`（默认 `approvalMode="auto"` 免审批直通执行并自动落盘 `approvals.jsonl` 审计流水）；不要使用直接 Worker RPC、任意 Python 或旁路文件写入绕过标准工具管线。工具失败后停止该写入，保留诊断及已完成的只读证据。写后重新读取字节并核验相关代码行为。

跨版本补丁先用 `ig5_bindiff left=<旧目标> right=<新目标>` 取得启发式候选，再核查新版本字节、控制流和调用证据；评分不证明语义等价或漏洞，不能直接复用旧地址。需要函数仿真复核时可直接全自动调用 `ig5_emulate`；架构与 ABI 按当前 provider、capabilities 和目标核验，不仅凭 engine 名称推断。仿真不提供 OS/import/TLS。若涉及 switch 修复，先 preview 并明确其 apply 不在 Undo 范围内。

使用 `ig5_export_diff` 按当前数据库状态导出副本与报告。检查报告包含实际 EA、文件偏移、修改前后字节及导出路径；不要把有数据库地址的补丁默认当成可映射文件补丁。需要回滚验证时全自动调用 `ig5_undo`，随后再次读字节并核验重新导出的副本，确认导出尊重 Undo；依赖项目操作日志，不假设引擎自动记录全部 Undo。

交付原件与导出件的实际 SHA-256 及验证结果；未执行哈希不得编造。校验清单属于工件签收，只有使用有效证书签名且验证通过后才声称数字签名。商业引擎称 Reverse，开源结果保留 Ghidra/x64dbg 来源。

补丁调用显式 target/engine，优先传 `expected_revision` 绑定当前数据库。跨引擎复制同一文件修改只通过 `ig5_sync` 的显式 RVA preview→核对前后值及 digest→apply（两步均默认全自动执行并记录审计流水）；hash/revision/原值不一致时重新取证，已尝试计划不可重放。报告目的引擎的 applied/remaining 与 atomic=false，不宣称全局 Undo。`ig5_sync` 不能迁移不同 hash 版本，也不自动复制类型；跨版本仍逐项重新定位。
