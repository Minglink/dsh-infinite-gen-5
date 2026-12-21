# 无限五代 IG5 v1.7.0

2026-12-22 · Windows x64（含 POSIX Lite Core 安装支持） · 实现版本 `20261222-release-1.7.0`

本次正式版在严格保持 **Core 8（1,937 / 4,000 tokens）**、**Full 44（18,527 / 19,000 tokens）** 与 **0 层间依赖违规** 的前提下，全量合入 **六大开源逆向能力支柱** 并解决 GitHub 社区反馈的关键稳定性与安装性能问题（`#29`、`#37`、`#40`、`#41`）。

## 六大核心能力升级

1. **跨平台 Lite Core 与 POSIX GDB/LLDB 无头调试适配**
   - 新增 `install.sh` 与 `scripts/install_multihost.sh`，支持 Linux / macOS 一键接入 Claude Code、OpenAI Codex、Google Antigravity 与 DeepSeek Harness。
   - `ig5_doctor(operation="toolchain")` 自动发现本机内置引擎与外部逆向工具链（Ghidra、GDB、LLDB、Frida、Rizin、ILSpy、JADX、Go、.NET、Unblob、Binwalk、UPX 等）。
   - 新增 `adapters/posix_dbg/adapter.py`（GDB/MI2 结构化解析器 + LLDB 适配，接入 `ig5_dbg(backend="gdb"|"lldb")`）。
2. **`ig5_scan` 4-in-1 静态分诊引擎**
   - 内置 **MITRE ATT&CK / MBC 行为能力引擎**（`capa` 风格多特征规则匹配）。
   - 内置 **FLOSS 风格混淆字符串还原**（x86/x64 栈字符串自动重组、单字节 XOR 字符串还原与紧凑解码循环识别）。
   - 内置 **扩展 YARA 引擎**（`yara_mode="extended"` 支持 `fullword`、`xor(lo-hi)`、`/regex/i`、跳距与分支十六进制 `[n-m]` / `(a|b)`、`#id`、`filesize` 与 `N of (...)`）。
   - 内置 **DIE 风格编译器 / 语言运行时 / 保护壳指纹识别**（Go、Rust、.NET、Delphi、PyInstaller、Nuitka、Flutter、Hermes、UPX、VMP、Themida 等）。
3. **现代语言运行时逆向、APK `resources.arsc` 与固件提取深化**
   - `ig5_package(action="lang_re")` 一体化支持：**Go `.gopclntab` 无符号函数名与地址恢复（Go 1.16–1.26+）**、**.NET ECMA-335 元数据与 CIL 伪 C# 反编译**、**Python PEP-552 `.pyc` 字节码反汇编与伪源码重建**、**Flutter/Dart AOT (`libapp.so`) 解析与 Frida 模板生成**、**React Native Hermes `.hbc` 解析** 以及 **Rust v0/legacy 符号还原**。
   - `ig5_package(action="apk")` 新增纯 JS `resources.arsc` 全局字符串池与包表解码及云端点/API Key 提取。
   - `ig5_package(action="firmware"|"unpack")` 新增 **ROMFS (`-rom1fs-`)** 与 **CramFS (`0x28cd3d45`)** 只读列举与解压提取。
4. **OS 级 Unicorn 沙箱 + 桌面级 Frida 实时插桩 + Windows PE-sieve 内存扫描**
   - `ig5_emulate(mode="os_emulate")`：基于随包 Unicorn 2.1.4 构建真实 Windows TEB/PEB/PEB_LDR_DATA + 合成 DLL 导出表（原生支持 PEB 遍历 Shellcode 与常规 PE 导入表）及 45+ Win32 API 沙箱，同时支持 Linux ELF64（x86-64 / ARM64）系统调用仿真与标准输出捕获。
   - `ig5_dbg(backend="frida")`：桌面级跨平台 Frida 动态 API 监控（内置代理线程过滤、线程级防重入锁与子进程 stdio 隔离）。
   - `ig5_dbg(op="sieve")`：只读 Windows 进程内存扫描（Win32 `VirtualQueryEx` + `ReadProcessMemory`），检测私有可执行/RWX 页面、悬浮植入 PE 头与模块 `.text` 内联 Hook。
5. **SiMBA 线性 MBA 代数化简 + Triton/Mergen 流水线 + SQLite FTS5 + 20k 大型 Diff**
   - 新增 `worker/mba_simplifier.py`（SiMBA 布尔格莫比乌斯反演 + 多点随机位向量独立验真），自动接入 Ghidra `ig5_microcode(action="deobfuscate")`。
   - `ig5_ir(level="devirt", devirt_backend="triton_mba")`：打通随包 Triton 1.0 符号执行 + SiMBA 代数化简 + 随包 Mergen LLVM Lifter。
   - `ig5_funcs(query=...)`：基于内置 SQLite FTS5 BM25 索引函数名、原型、字符串引用与 1-hop 调用邻域。
   - `ig5_bindiff`：引入 BSim/Ghidriff 风格特征签名分桶索引，对比上限由 2,000 提升至 **20,000 函数**，并输出 `patchSummary` 安全变更摘要。
6. **Unicorn 等价性验真 + 4 层联动 IR + ImHex `.hexpat` + Tenet 时间轴与工作台 UI**
   - `ig5_emulate(mode="verify_equiv")`：对比真实机器码 Unicorn 执行结果与候选表达式/Python 实现，自动输出通过率或精确反例输入。
   - `ig5_decompile(style="ir_sync")`：输出同地址对齐的 `ASM ↔ Raw P-code ↔ High P-code ↔ C` 四层联动 IR。
   - 新增纯 JS ImHex `.hexpat` 声明式二进制结构模板求值器（内置 PE/ELF64/Mach-O64/ZIP/PNG 模板）与 Tenet 风格时间旅行轨迹回溯索引（`lastWriteToRegister` / `lastWriteToMemory`），并集成至 Pro RE IDE 工作台。

## 稳定性与安装修复（Issues `#29`、`#37`、`#40`、`#41`）

- **Ghidra Java 编译器相对 Classpath 修复（`#29`）**：PyGhidra 启动后自动将 `java.class.path` 相对条目规范化为绝对路径，解决用户目录编译扩展脚本时报 `error reading Utility.jar / org.jpype.jar`。
- **Ghidra 扩展目录诊断与自定义 Loader（`#41`）**：`ig5_doctor` 输出真实生效的 `extensions` 目录（含 `ghidra_12.1.4_DEV/Extensions`）与已加载扩展列表；`ig5_open` 支持可选 `loader` 参数；新增 [Ghidra 扩展指南](GHIDRA_EXTENSIONS.md)。
- **会话取消隔离与恢复（`#40`）**：子代理中止不再锁死根会话；新增 `/ig5 resume` 快捷恢复命令与陈旧项目锁墓碑自动修剪。
- **C# 多核并行 SHA-256 极速校验（`#37`）**：`scripts/runtime_pack.ps1` 与 `scripts/package_portable.ps1` 全量接入 `Get-IG5HashesParallel`，大幅缩短数千运行文件的完整性核验耗时。

## 安装与升级

- 从 [GitHub Release v1.7.0](https://github.com/Minglink/dsh-infinite-gen-5/releases/tag/v1.7.0) 下载 `IG5-1.7.0-Windows-x64-portable.zip` 并核对同名 `.sha256`（第三方合规源码归档为 `IG5-1.7.0-sources-compliance.zip`）。
- **DeepSeek Harness 首装**：解压后双击根目录 `install.bat`。
- **Antigravity / Claude Code / OpenAI Codex / 已有 DSH 同步**：
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\plugin\scripts\install_multihost.ps1 -Targets all
  ```
- **Linux / macOS Lite Core 接入**：在仓库根目录执行 `bash ./install.sh --targets all`。

## 发布核验

- `npm run ci`：**139/139** 核心门禁全量通过（JS 577/577，Python 272/272，模块审计 209 模块 0 违规）。
- `node scripts/accept_v2_live.mjs`：**8/8** 真机编译与在线引擎实测通过（Go 1.26.7、.NET v4.0、Python 3.12 `.pyc`、Ghidra 12.1.4、Unicorn 2.1.4、Frida 16.7.19、Windows PE-sieve、Triton 1.0 + Mergen）。
- `node scripts/test_ghidra_runtime.mjs`、Stdio MCP 7/7 协议联调、`scripts/test_capture_pack.ps1` 与 `scripts/test_install_package.ps1`（40/40 场景）全部通过。详见 [实机验收报告](V2_UPGRADE_ACCEPTANCE.md)。
