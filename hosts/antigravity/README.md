# 无限五代 IG5 · 逆向工程工作台（Antigravity 完整版插件）

**无限五代（Infinite Gen 5 / IG5）** 现已以 100% 完整形态原生接入 **Antigravity（反重力）**：完整挂载 **Full 44 逆向工具面**、**9 个原生工作流/快捷命令技能**、**`ig5-reverser` 专用逆向子代理**，以及与原版完全一致的 **10 大能力域可视化逆向工作台（Sidecar 右侧分屏面板 + MCP App）**。

---

## 一、完整挂载清单（与原版 1:1 对齐）

### 1. 右侧栏原生可视化工作台（10 大完整标签页）
在聊天框右上角打开 **「IG5 逆向工作台」** 分屏面板（或在对话中调用 `ig5_workbench`），即可使用完整的 `client.js` 专业工作台：
1. **函数与控制流 (`funcs`)**：函数浏览器、C 伪代码、交互式 **SVG CFG 控制流图**（滚轮缩放/拖拽/双击基本块查看反汇编）、变量焦点切片高亮、栈帧/跳转表/虚表
2. **字符串常量 (`strings`)**：全量字符串检索过滤 + 一键交叉引用跳转
3. **节段 / 导入 / 导出与结构体 (`listing`)**：PE/ELF/Mach-O 节段权限、敏感导入 API 标记、C 结构体编辑器与偏移推导草稿
4. **安全侦测与指纹 (`scan`)**：节段香农熵风险警报（`> 7.2` 加壳提示）、加密常量表指纹、CLR/.NET `BSJB` 元数据、编译器与标准库识别
5. **解密与协议证据 (`analysis`)**：XOR/AES 候选恢复、报文分帧推断、协议状态观察验证、VM IR 去虚拟化与位向量等价核验报告
6. **持久调查与研究方法库 (`investigation`)**：多轮调查账本、子代理 handoff，以及内置 MBA 化简 / OLLVM 去平坦化 / VM 角色分析本地方法原文库
7. **HTTP/HTTPS 独立流量采集 (`capture`)**：本机代理状态、TLS 解密历史、载荷预览与重放草稿
8. **补丁审计与逐级回滚 (`patches`)**：14 个审批门的执行流水、修改前后字节 Diff 对比、`ig5_undo` 回滚指引
9. **运行态调试快照 (`runtime`)**：x64dbg 无头调试会话的寄存器、断点、模块与线程只读缓存视图
10. **44 工具能力矩阵 (`tools`)**：实时统计当前会话累计工具调用次数、异常计数、最近执行工具与完整 44 工具分类表

### 2. 全量 44 个逆向工程 MCP 工具（默认全开，按需懒加载零额外 Token 负担）
- **静态分析与工程管理（28 个）**：`ig5_doctor`、`ig5_open`、`ig5_status`、`ig5_funcs`、`ig5_strings`、`ig5_decompile`、`ig5_xrefs`、`ig5_calls`、`ig5_bytes`、`ig5_search`、`ig5_listing`、`ig5_scan`、`ig5_export_diff`、`ig5_cfg`、`ig5_slice`、`ig5_fingerprint`、`ig5_stack`、`ig5_switches`、`ig5_vtables`、`ig5_microcode`、`ig5_bindiff`、`ig5_ir`、`ig5_crypto`、`ig5_protocol`、`ig5_package`、`ig5_capture`、`ig5_workspace`、`ig5_recovery`
- **安全审批门写操作 / 动态调试 / 仿真 / 跨层观测（14 个）**：`ig5_rename`、`ig5_patch_bytes`、`ig5_comment`、`ig5_analyze`、`ig5_set_type`、`ig5_undo`、`ig5_run_idapython`、`ig5_dbg`、`ig5_struct`、`ig5_switch_repair`、`ig5_emulate`、`ig5_sync`、`ig5_capture_control`、`ig5_app_observe`
- **生命周期、配置与工作台（3 个）**：`ig5_close`、`ig5_profile`、`ig5_workbench`

### 3. 9 个原生技能与快捷指令
- `/ig5`：统一快捷命令入口（支持 `/ig5 status`、`/ig5 engines`、`/ig5 open <路径>`、`/ig5 deobfuscate`、`/ig5 export`、`/ig5 resume`、`/ig5 workbench`）
- `/ig5-triage` · `/ig5-deep-dive` · `/ig5-debug-live` · `/ig5-crypto` · `/ig5-protocol` · `/ig5-diff` · `/ig5-patch-and-sign` · `/ig5-reverse-agent`

### 4. 专用子代理
- `ig5-reverser`：支持主 Agent 将单函数深挖、Dossier 采集、加解密/协议离线分析并行委派给独立子代理执行。
