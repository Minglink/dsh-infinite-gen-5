# `zhuzhu-Top/xdec` 审查边界与 BYO 集成契约（M0）

> 日期：2026-11-21。本文件记录 `zhuzhu-Top/xdec`（`master` 2026-11-20 快照 `fa8d208` / `42a1a81`）在无限五代（IG5）中的审查边界、合规红线与轨道 A（BYO 外部校验后端）准入契约。本文件不宣称 `xdec` 已编译验收或纳入发行包。

## 1. 许可与分发边界（硬红线）

- `zhuzhu-Top/xdec` 仓库截至 2026-11-20 **未包含 `LICENSE` 文件**（其 README 注明使用条款需联系维护者）。
- IG5 自有代码采用 **CC BY-NC-SA 4.0**，第三方运行时按上游原许可独立隔离，GPL 源码/二进制严禁进入默认便携包（见 `AGENTS.md` §3、`THIRD_PARTY_NOTICES.txt`）。
- **在获得 `zhuzhu-Top` 明确书面许可或公开宽松兼容协议之前**：
  1. 严禁复制 `xdec` 源码、头文件、`.xspec`、`.hdecl` 或编译产物进入 IG5 源码仓或 `portable.zip` / `third_party/sources/`；
  2. 轨道 A 仅允许以 **BYO（Bring Your Own）外部校验后端**形式存在，由用户显式配置 `IG5_XDEC_ROOT` / `cfg.xdecRoot` 并经全文件 SHA-256 `manifest.json` 校验后启动；
  3. 轨道 B（`source/cff_specializer.js`、`source/verifiers/mba_rule_gate.js`、`source/vm_effect_summary.js` 等）100% 由 IG5 净室独立编写，零外部代码复制。

## 2. 经源码核对的 8 项技术硬边界

1. **架构与格式**：原生仅支持 AArch64（`specs/arm64/*.xspec`）与 ELF64 / 64 位小端 Mach-O / dyld shared cache；PE 格式直接返回 `NotImplemented`，无 x86/x86-64 提升能力。自定义虚拟架构支持 `Arch::Custom32/64`。
2. **`XDEC_TYPES_DIR` 硬编码重定位限制**：上游 `src/types/CMakeLists.txt` 将 `XDEC_TYPES_DIR` 编译期写死为 `${CMAKE_SOURCE_DIR}/types`，且打开 Android/iOS 镜像必调 `loadTypes()`。未获补丁授权的 BYO 必须本机原地编译并在 `manifest.json` 声明 `compiledTypesDir`；若不可达，IG5 桥接层直接 fail-closed 报 `XDEC_TYPES_DIR_UNRELOCATABLE`。
3. **防 `dyld` 静默旁读与入口寄存器披露**：打开 iOS Mach-O 时 `xdec` 会自动旁读同目录 `dyld`/`dyld.bin` 并通过 `TargetProfile` 注入特定设备入口寄存器偏移假设（`x21`/`x22`/`x28`）。IG5 桥接层强制通过 `stageIsolatedTarget()` 将目标复制到全新空目录运行，仅显式传入 hash-bound `companionDyld` 时才放行，且结果必须显式披露 `entryRegAssumptions`。
4. **`pyxdec` 真实绑定边界**：上游 `bindings/python/pyxdec.cpp` 未绑定 `ExecSession`、`RuntimeOracle::runBootstrap` 与 `find_dispatch_regions`，不加载插件 DLL 与 `.hdecl`；`PyImage::decompile()` 固定返回 `Maturity::Vars`（不可直接喂给要求 `maturity <= Cfg` 的 `Specializer::run`）；`decompile_from_il()` 通过 `std::move` 消费输入对象，差分校验前必须构造双份 `Cfg` 副本。
5. **禁止使用 `RuntimeOracle::runBootstrap` 的 RWX+补零内存模型**：上游 `oracle.cpp` 对缺页映射 RWX 且将稀疏未映射空洞静默补零，违背 `docs/VM_RECOVERY_FRAMEWORK.md` 边界。IG5 的 `bootstrap_unpack` 优先基于现有 `worker/cpu_emulator.py`（Unicorn ARM64/x64、严格页权限、`zeroFilledBytes` 计量）实现。
6. **`DiffVerifier` 局限**：上游 `DiffVerifier::verify()` 仅比较单个 `uint64_t` 返回值，忽略 `outputs.memory` 与 `subfunctions`。后续 M3 须直接驱动 `xdec.il.Interpreter` 校验完整返回寄存器、子函数与全部声明内存输出切片。
7. **`xdec serve --mcp` 协议缺口**：`xdec_info` 不返回段表/入口，`xdec_functions` 对去符号 `.so` 漏检非导出函数，默认 `allow_unresolved=true`，无异步取消 RPC。后续 M2 适配器须补全段表/入口、默认传 `allow_unresolved: false`，并以 Win32 Job Object 强杀实现取消与超时清理。
8. **验证口径隔离**：32 向量代数快筛不等于 SMT 等价证明；有限向量差分执行不等于 `universalProof` / `wholeBinaryVerified` / `businessAccepted`；`tracedb` 局部反编译（仅 AArch64，标志为 `--engine`）恒标 `partial`。

## 3. BYO `manifest.json` 校验规范（`engine_runtime.js` / `source/native_xdec_bridge.js`）

`IG5_XDEC_ROOT` 根目录下必须存在 `manifest.json`（上限 4 MiB），结构如下：

```json
{
  "schema": "ig5-xdec-byo-manifest-v1",
  "version": "1",
  "executable": "bin/xdec.exe",
  "specDir": "specs",
  "typesDir": "types",
  "typesDirRelocatable": false,
  "compiledTypesDir": "C:\\path\\to\\local\\xdec\\types",
  "plugins": {
    "ollvm_deobf": "bin/ollvm_deobf.dll",
    "objc_libcxx": "bin/objc_libcxx.dll"
  },
  "pyxdec": "python/pyxdec.cp312-win_amd64.pyd",
  "files": [
    { "path": "bin/xdec.exe", "bytes": 123456, "sha256": "<64-hex>" }
  ]
}
```

校验不变量：
- 拒绝相对目录穿越（`..`）、绝对条目路径、NUL 字节以及任何 symlink 根目录或文件；
- 对 `executable`、所有声明插件 DLL 及可选 `pyxdec` 扩展模块检查 IG5 `ig5-runtime-policy-block-v1`（Windows 策略 4551）阻断记录，命中即停止；
- 校验 `manifest.json` 列出文件的完整大小与 SHA-256，且 `executable`、所有插件与可选 `pyxdec` 必须登记在 `files` 白名单中；
- `LiftXdecJobs`（`ig5_ir level=devirt`）在未显式传入 `pyxdecDir` 且配置了 `cfg.xdecRoot` / `IG5_XDEC_ROOT` 时，自动通过 `validateXdecManifest()` 解析并传入已校验的 `pyxdecDir`；
- 本机生成辅助命令：`node scripts/generate_xdec_manifest.mjs --root <BYO目录> [--compiled-types-dir <绝对路径>] [--relocatable]`，生成后会自动调用 `validateXdecManifest()` 自检；
- `buildXdecEnvironment()` 在 `workerEnvironment()` 白名单后仅显式注入 `XDEC_SPEC`（及已确认可重定位时的 `XDEC_TYPES_DIR`），绝不透传宿主 API 密钥或令牌；
- `stageIsolatedTarget()` 隔离目标至独立空目录防 `dyld` 旁读，执行后显式清理。
