# Linux x86_64 Ghidra 运行包（实验性）

此支持仅针对 **运行 DSH Node worker 的 Linux x86_64 宿主**（包括 Pi 原生宿主），不是浏览器或移动设备。它启用 Ghidra 12.1.4 的静态数据库车道及默认内置 Reverse 后端（`reverseProvider="bundled"` 走 Ghidra）。`x64dbg`、原生 `ig5_ir level=kernel` 内核、Mergen 以及 Ghidra Unicorn 函数仿真（`ig5_emulate`）仍仅支持 Windows x64，插件在 Linux 上继续优雅拒绝。目标二进制可为任意架构。

源码仓库不含原生运行时；运行包由操作者在本机基于三棵显式准备、已校验来源的目录离线组装，`runtimes/` 保持被 Git 忽略。

## 离线输入与许可

运行 `scripts/prepare_linux_x64_runtime.mjs` 前，由操作者自行准备以下三棵目录（脚本不联网、不安装依赖、不改动全局 Python / JDK / `PATH`，也不修改任何输入目录）：

| 输入 | 要求 |
| --- | --- |
| `--ghidra` | Ghidra **12.1.4** 发行根目录，含 `Ghidra/application.properties`、`Ghidra/Features/PyGhidra/lib/PyGhidra.jar`、`Ghidra/Features/Decompiler/os/linux_x86_64/{decompile,sleigh}`、`LICENSE`、`bom.json` 与 `licenses/`。官方 `ghidra_12.1.4_PUBLIC_20260921.zip` 发行包已自带 `linux_x86_64` 原生程序（若本地源码构建仅生成 `Ghidra/Features/Decompiler/build/os/linux_x86_64/`，脚本会在复制后的包内补齐两个 native 程序）。 |
| `--python` | **CPython 3.12 x86_64 可搬移前缀**，含 `bin/python3.12`、`lib/libpython3.12.so.1.0`、标准库及 `lib/python3.12/site-packages`；需预装与 Ghidra 对应的 `pyghidra==3.1.0`、`JPype1==1.5.2`（含 `org.jpype.jar` 与 `_jpype.cpython-312-x86_64-linux-gnu.so`）及 `packaging`。Ghidra 自带的 `Ghidra/Features/PyGhidra/pypkg/dist/` 目录包含版本匹配的 wheels，可离线执行 `python3.12 -m pip install --no-index --find-links <dist> pyghidra==3.1.0 jpype1==1.5.2 packaging` 安装。`python-build-standalone` 前缀将 `LICENSE.txt` 放在 `lib/python3.12/` 下；脚本会在输出包中额外复制到 Python 前缀根 `LICENSE.txt`，不会改动源目录。 |
| `--jdk` | **Linux x86_64 JDK** 根目录，含 `bin/java`、`lib/server/libjvm.so`、`lib/modules`（或 `jmods/java.base.jmod`）、`release` 和 `legal/`。JDK 主版本须不低于所提供 Ghidra 发行版声明的 `application.java.min`（12.1.4 为 `21`）；已知 JDK 21 与 JDK 25 均可正常工作。JDK 25 不再附带 `lib/jli/libjli.so`，运行包加载器在 Linux 上将其视为可选依赖。 |

第三方组件按各自许可分发；勿在 PR 中提交二进制或运行包输出（`runtimes/` 被 Git 排除）。请按部署环境查验完整许可证、组件清单及各 wheel 的 `*.dist-info` 许可。

## 生成新目录（不覆盖原包）

先在源码目录创建被忽略的包父目录，再执行离线组装：

```sh
mkdir -p runtimes
node scripts/prepare_linux_x64_runtime.mjs \
  --ghidra '/path/to/ghidra_12.1.4_PUBLIC' \
  --python '/path/to/isolated-python-3.12' \
  --jdk '/path/to/jdk-21-or-newer' \
  --output "$PWD/runtimes/linux-x64"
```

输入目录之间及与输出目录不得互相重叠，输出目录必须尚不存在，且父目录必须是无符号链接别名的物理目录。脚本会校验树内相对符号链接不逃逸、ELF64 x86_64 文件头、CPython 3.12 ABI、JPype / Ghidra / JDK 元数据及许可文件；在暂存目录完成 `readRuntime` 结构准入、逐文件 SHA-256 / size 与符号链接清单（`manifest.json`）以及隔离的包内 Python / JDK / JPype JVM 启动 probe 后，才会原子发布新包。实际启动路径只做有界结构与原生文件头检查，不会重新哈希全部文件，因此 `integrityVerified=false` 是预期值。

独立源码副本可用 `IG5_RUNTIME_ROOT="$PWD/runtimes/linux-x64"` 指定外部运行包根目录，也可用 `IG5_GHIDRA_RUNTIME=/absolute/path/ghidra/runtime.json` 直接指定清单。环境变量必须由实际运行宿主插件的进程继承（从桌面启动的 GUI 不会继承无关 shell 的临时变量）。

## Ghidra 项目路径说明

官方原版 Ghidra 12.1.4 会拒绝包含以 `.` 开头目录段的项目路径（典型报错：`java.lang.IllegalArgumentException: Path element starting with '.' is not permitted`）。POSIX 上 IG5 的默认状态目录 `~/.dsh/ig5` 含隐藏目录段，因此当计算出的默认路径包含以 `.` 开头的目录段时，Linux 加载器默认将 `projectRoot` 回退到 `~/IG5Projects`。显式指定的 `projectRoot` 或非隐藏路径的 `IG5_HOME` 仍保持优先。

## 验证

可先在源码目录运行结构测试（不执行二进制样本）：

```sh
node scripts/test_host_platform.mjs
node scripts/test_prepare_linux_x64_runtime.mjs
# 或：npm run test:linux-x64-pack
```

安装运行包并重启宿主后，在代理会话中依次验证：

- `ig5_doctor(operation="engine", engine="ghidra")` — 应报告 Ghidra `12.1.4`、Python `3.12.x`、`pyghidra 3.1.0`、`jpype 1.5.2`。
- 对已授权本地样本执行 `ig5_open`（仅静态导入，不执行样本），随后执行 `ig5_funcs`、`ig5_decompile` 与 `ig5_close`。

维护者参考实测（Linux x86_64，glibc 2.35）：Ghidra 12.1.4 PUBLIC、Python 3.12.12、pyghidra 3.1.0、JPype1 1.5.2、JDK 25.0.5.1；对系统 ELF 二进制执行 `ig5_open` 完成完整交互分析（493 个函数，`partial=false`），`ig5_funcs` / `ig5_strings` 正常返回数据，`ig5_decompile` 返回伪代码。该单一样本结果不代表所有格式、部署方式或宿主安装态均已验证。

## 已知限制

- `x64dbg`、`ig5_ir level=kernel`、Mergen 与基于 Unicorn 的 `ig5_emulate` 仍仅支持 Windows x64。
- `ig5_doctor(operation="toolchain")` 会展示探测到的本机外部工具（GDB、LLDB、Frida、Rizin、JADX 等），但静态分析引擎本身仍需要此运行包。
- 采集、解密、协议与包分析等纯数据工具不依赖任何静态引擎即可工作。
