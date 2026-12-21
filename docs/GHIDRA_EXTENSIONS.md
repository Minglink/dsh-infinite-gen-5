# 在 IG5 中安装和使用第三方 Ghidra 扩展

> 对应问题：#41（如 `vitaLoaderRedux` 等第三方 Loader / Analyzer / Processor 扩展）

## 为什么解压到 `Extensions\Ghidra` 没有生效？

Ghidra 发行目录中有两个名字相近的文件夹：

1. `runtimes/ghidra/ghidra_12.1.4_PUBLIC/Extensions/Ghidra/`  
   这是 **扩展压缩包暂存目录（Archive Staging）**，仅用于 Ghidra GUI 的 `File -> Install Extensions` 弹窗选择 `.zip` 安装，**Ghidra 启动时不会从这里加载任何类或 Loader**。
2. `runtimes/ghidra/ghidra_12.1.4_PUBLIC/Ghidra/Extensions/`  
   这是随安装包内置的扩展目录。**不建议直接往这里复制第三方扩展**，因为 IG5 安装器会校验 `runtimes/manifest.json` 的完整 SHA-256，修改运行时目录会在下次重装/校验时触发未登记文件报错，且升级 IG5 时会被覆盖。

## 推荐安装位置（用户级扩展目录）

请将第三方 Ghidra 扩展解压到 **Ghidra 用户设置目录下的 `Extensions/`**。IG5 内置的 Ghidra 12.1.4 源码构建标识为 `12.1.4_DEV`，实际路径可通过 `ig5_doctor`（`engine: "ghidra"`）返回的 `extensions.installDirs[0]` 精确确认：

- **Windows**：`%APPDATA%\ghidra\ghidra_12.1.4_DEV\Extensions\<扩展名>\`
- **macOS**：`~/Library/ghidra/ghidra_12.1.4_DEV/Extensions/<扩展名>/`
- **Linux**：`~/.config/ghidra/ghidra_12.1.4_DEV/Extensions/<扩展名>/`

以 `vitaLoaderRedux` 为例，解压后的目录结构必须满足（注意不要多套一层同名目录）：

```text
%APPDATA%\ghidra\ghidra_12.1.4_DEV\Extensions\vitaLoaderRedux\
├── extension.properties
├── Module.manifest
└── lib\
    └── vitaLoaderRedux.jar
```

## 必须核对的三项条件

1. **`extension.properties` 版本号匹配**：  
   Ghidra 启动时会严格核对扩展目录内 `extension.properties` 的 `version=` 字段。如果扩展原包是面向 Ghidra 10.x/11.x 编译的，请确保：
   - 使用针对 **Ghidra 12.1.4（JDK 21）** 编译的扩展包（或拉取扩展源码后设置 `GHIDRA_INSTALL_DIR` 指向 IG5 的 `runtimes/ghidra/ghidra_12.1.4_PUBLIC` 执行 `gradle buildExtension`）；
   - `extension.properties` 中 `version=12.1.4`。若 Java API 兼容但仅版本号字段不同，修改 `version=12.1.4` 即可测试加载（若报 `NoSuchMethodError` / `NoClassDefFoundError` 则必须按 Ghidra 12.1.4 重编译）。
2. **重启 Ghidra Worker**：  
   放入扩展后，请先 `ig5_close`（或重启宿主），再重新调用 `ig5_doctor` / `ig5_open`，以便新建的 JVM 扫描并挂载扩展。
3. **验证扩展已加载**：  
   调用 `ig5_doctor`（`engine: "ghidra"`），检查返回 JSON 中的：
   - `extensions.installDirs`：确认当前扫描目录；
   - `extensions.loaded`：确认你的扩展名（如 `vitaLoaderRedux`）已出现在已加载列表中。

## 可选：导入时显式指定自定义 Loader

大多数扩展注册的 `Loader` 会在 `ig5_open` 自动参与文件格式嗅探（`OpinionService`）。若需要强制指定某个自定义 Loader 类，底层 Ghidra Worker 的 `open` RPC 也支持传入 `loader` 参数（完整 Java 类名，例如 `vitarx.VitaLoader`）。
