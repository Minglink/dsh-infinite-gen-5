# IG5 v1.7.0 六大升级支柱与实机验收报告

本文档记录无限五代（IG5）在 **v1.7.0**（实现版本 `20261222-release-1.7.0`）一次性全量落地的 **6 大能力支柱** 架构实现、工具面扩展以及在 Windows x64 真机环境下的实机验收证据。

> **工具面预算与分层守卫**：全部扩展复用既有 44 个公共 MCP 工具面（未新增顶级工具），Full 44 工具面总计 **18,527 / 19,000 tokens**，Core 8 工具面 **1,937 / 4,000 tokens**；`module-audit.mjs` 检查 209 个模块 **0 层间违规**。

---

## 一、六大升级支柱总览

| 支柱 | 对标开源标杆 | 核心实现模块 | 接入入口 |
| :--- | :--- | :--- | :--- |
| **Pillar 1：跨平台 Lite Core 与 POSIX GDB/LLDB** | `gef` / `pwndbg` / `gdb-mi` | `source/host_toolchain_discovery.js`, `install.sh`, `scripts/install_multihost.sh`, `adapters/posix_dbg/adapter.py` | `ig5_doctor(operation="toolchain")`, `ig5_dbg(backend="gdb"\|"lldb")` |
| **Pillar 2：4-in-1 静态分诊引擎** | `capa` / `FLOSS` / `YARA-X` / `Detect-It-Easy` | `worker/capa_engine.py`, `worker/floss_strings.py`, `worker/yara_extended.py`, `worker/die_signatures.py`, `worker/scan_analysis.py` | `ig5_scan(yara_mode="extended")` |
| **Pillar 3：现代语言 / APK 资源 / 固件深化** | `GoReSym` / `ILSpy` / `pycdc` / `Blutter` / `Hermes` / `unblob` | `worker/modern_lang_re.py`, `source/analysis_lang_re.js`, `source/apk_arsc.js`, `worker/firmware_fs.py` (ROMFS/CramFS) | `ig5_package(action="lang_re"\|"apk"\|"firmware"\|"unpack")` |
| **Pillar 4：OS 级仿真沙箱 + 桌面 Frida + PE-sieve** | `Speakeasy` / `Qiling` / `Frida` / `PE-sieve` | `worker/os_emulator.py`, `worker/desktop_frida_worker.py`, `worker/pe_sieve_scanner.py`, `source/native_os_emulate.js`, `source/native_frida_desktop.js` | `ig5_emulate(mode="os_emulate")`, `ig5_dbg(backend="frida" \| op="sieve")` |
| **Pillar 5：SiMBA MBA + Triton/Mergen + FTS5 + 大型 Diff** | `SiMBA` / `Triton` / `Mergen` / `ReVa` / `Ghidriff` | `worker/mba_simplifier.py`, `worker/deobf_pipeline.py`, `adapters/ghidra/deobfuscation_symbolic.py`, `adapters/ghidra/worker.py` (FTS5), `semantic_diff.js` (20k BSim 分桶) | `ig5_microcode(action="deobfuscate")`, `ig5_ir(level="devirt", devirt_backend="triton_mba")`, `ig5_funcs(query=...)`, `ig5_bindiff` |
| **Pillar 6：等价性校验 + 4 层联动 IR + ImHex `.hexpat` + Tenet 时间轴** | `Decompile-Verify` / `Binary Ninja` / `ImHex` / `Tenet` | `worker/equiv_verifier.py`, `source/native_equiv_verify.js`, `source/analysis_hexpat.js`, `source/analysis_trace_timeline.js`, `source/read_only_data_route.js`, `client.js` | `ig5_emulate(mode="verify_equiv")`, `ig5_decompile(style="ir_sync")`, 工作台 IR/Hex/Scan 面板 |

---

## 二、真机实机验收结果（`node scripts/accept_v2_live.mjs`）

所有验收项均在当前 Windows x64 真机上**实时编译真实二进制样本并调用真实引擎**执行，无 Mock，测试后自动清理所有临时文件与进程：

1. **`L0` 工具链自动探测**：识别 `win32-x64` 宿主机内置引擎（Ghidra / x64dbg / Unicorn / Triton / Mergen / xdec）及本机外部工具 `ghidra`, `frida`, `dotnet`, `go`。
2. **`L1` 真实 Stripped Go PE64（`go build -ldflags="-s -w"`）**：编译真实 `Go 1.26.7` 无符号 PE64，`.gopclntab`（`go1.20+`）成功还原 **1,952** 个函数并精确定位用户函数 `main.ig5SecretXor`（`0xa3b60`）。
3. **`L2` 真实 C# `.NET` 程序集（`csc.exe`）**：编译真实 `Ig5Vault.dll`（CLR `v4.0.30319`），ECMA-335 + CIL 引擎成功提取 `Ig5Demo.Ig5Vault` 类型、2 个伪 C# 方法与 `#US` UTF-16 用户字符串 `"IG5_DOTNET_SECRET_TOKEN"` / `"DENIED"`。
4. **`L3` 真实 Python 3.12 `.pyc`（`py_compile`）**：反汇编并重建 `verify_license` 伪源码与常量。
5. **`L4` 真实 Ghidra 12.1.4 在线引擎**：对实时编译的 Go PE64 完成自动分析（`1,754` 函数），依次验证：
   - 4-in-1 `ig5_scan`：`capabilities` 命中 2 项、`compilerFingerprints` 命中 `["Go", "Go (buildid)", "Go (pclntab)"]`、`yaraExtended`（正则+跳距十六进制+`filesize`）命中 `live_go_accept`；
   - `ig5_funcs(query="entry main")`：`sqlite-fts5` 索引 `1,753` 函数并完成 BM25 检索；
   - `ig5_decompile(style="ir_sync")`：输出 4 层联动 IR（`64` 条 ASM、`544` 条 Raw P-code、`114` 条 High P-code + C 伪代码）；
   - `ig5_microcode(action="deobfuscate")` + `evaluateHexpat(preset="pe_dos_nt")` 解析 `19` 个 PE DOS 字段。
6. **`L5` 真实 Unicorn OS 沙箱仿真**：执行真实 x64 PEB 遍历 Shellcode（`gs:[0x60] -> Ldr -> InMemoryOrderModuleList -> DllBase`），成功解析合成 `kernel32.dll` 基址 `0x71000000` 并触发/记录 Win32 API Stub 调用；单元测试同步验证 Linux ELF64 `sys_write`/`sys_exit` 系统调用捕获。
7. **`L6` 真实桌面 Frida 16.7.19 + Windows PE-sieve 实时扫描**：
   - Frida 启动实时编译的 Go PE64，挂钩 `LoadLibraryW` / `LoadLibraryExW` / `GetProcAddress` / `WriteFile`，实时捕获 **18** 条 API 命中事件（含 `LoadLibraryExW("bcryptprimitives.dll")`）并干净回收进程；
   - `pe_sieve_scanner.py` 对当前进程执行只读 Win32 `VirtualQueryEx` + `EnumProcessModulesEx` 扫描（`35` 模块、`566` 内存区域）。
8. **`L7` 真实随包 Triton 1.0 + SiMBA MBA + Mergen + Unicorn 等价性校验**：
   - 将 11-op OLLVM 风格线性 MBA 机器码（`3*(x^y)+6*(x&y)-2*(x|y)-2*(x&y)`）经真实 Triton 符号执行 + SiMBA 莫比乌斯反演自动折叠为 **`x + y`**；
   - 验证随包 `runtimes/mergen/lifter.exe` 可用；
   - Unicorn 等价性校验器验证正确候选 `x + y` 达 **41/41 通过**，错误候选 `x ^ y` 精确给出反例 `args=["0x1","0x1"]`（二进制 `0x2` vs 候选 `0x0`）。

---

## 三、复现命令

```powershell
$env:IG5_PYTHON = (Resolve-Path ".\runtimes\ghidra\python\python.exe").Path
npm run ci
npm run test:v2
npm run accept:v2
node scripts/test_ghidra_runtime.mjs
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test_install_package.ps1
```
