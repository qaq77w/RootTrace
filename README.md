# 根迹扫描 (RootTrace) v1.5.0 正式版

本地安卓环境与安装包检测工具，KernelSU 风格首页 + HyperOS / MIUI 配色。

- 仓库：[github.com/qaq77w/RootTrace](https://github.com/qaq77w/RootTrace)
- 最新 APK：[apk/RootTrace-latest.apk](apk/RootTrace-latest.apk)
- 当前版本 APK：[apk/RootTrace-v1.5.0.apk](apk/RootTrace-v1.5.0.apk)
- 更新配置：[update.json](update.json)
- 更新记录：[CHANGELOG.md](CHANGELOG.md)

## 应用用来做什么

根迹扫描用于在一台安卓手机上查看环境风险。扫描和证据收集在设备本地完成，扫描结果不会上传；联网只用于检查 GitHub 仓库中的更新并下载 APK。

首页按检测域分为五块，点击任意一块会直接进入对应分类内容页：

1. **ACE 检测**
2. **Root 环境**
3. **漏洞检测**
4. **LSP 模块**
5. **安装包**

底部只保留“检测”和“设置”，不再有独立的“结果”页。

## 检测内容

### ACE 检测
ACE 规则来自样本 `手游助手_15.25.apk` 内可读取到的实际检测逻辑和标记，不调用腾讯 ACE 官方组件。

- `libfairymob-lib.so`
  - `checkHookByMap`：读取 `/proc/self/maps`，匹配 `frida`、`XposedBridge.jar`、`com.saurik.substrate`
  - `checkHookByPackage`：检查 `/data/data/de.robv.android.xposed.installer`、`/data/data/io.va.exposed`、`/data/data/com.saurik.substrate`
  - `checkSubstrateBySo`：检查 `libsubstrate-dvm.so`、`MSJavaHookMethod` 和 Substrate 库路径
- `libijm-emulator.so` 与 `assets/kernel-files-all.txt`、`kernel-config_8c`
  - QEMU 文件和库：`/dev/qemu_pipe`、`/dev/socket/qemu`、`/sys/qemu_trace`、`libc_malloc_debug_qemu.so`
  - 模拟器 Build 属性
  - `/proc/version`、`/proc/cmdline`、`/proc/cpuinfo` 中的模拟器字符串
  - `/sys/class/input/input*/name` 中的模拟器设备名
- ADB/调试环境、Frida 进程与反作弊组件破坏命令

对应规则编号：`ACE-HOOKMAP-019`、`ACE-HOOKPKG-020`、`ACE-SUBSTRATE-021`、`ACE-EMU-007`、`ACE-FRIDA-003`、`ACE-DEBUG-008`、`ACE-PROC-013`。

ACE 不再显示 LSP 模块、Root 管理器或 Root 脚本，也不再使用自拟的“云手机 + 多 Hook 框架 + BusyBox”组合规则。

### Root 环境
只显示真正的 Root 管理器、Root 模块、Root 脚本与 Root 系统痕迹：

- Root 管理器：FinaSU (`me.yuki.fina`)、KernelSU、KernelSU Next、Magisk、Magisk Alpha/Delta、SukiSU、APatch、SuperSU 等
- Root 模块与 Root 脚本
- su、systemless/overlay 挂载、SELinux、Bootloader 解锁等 Root 环境信息

FinaSU 等安装包会命中 `ROOT-APP-014`，`libkernelsu.so` / `libksud.so` 会命中 `ROOT-MGR-002`。

### 漏洞检测
原“提权软件”模块更名为“漏洞检测”，分类图标改为 Linux 企鹅 + 高危警告三角。检测目标里是否出现公开 CVE 编号，并且联网读取 CVE 官方记录，在命中下面显示完整漏洞名称。

- **CVE 编号检测** (`VULN-CVE-001`)：扫描 App、APK、文件、脚本里的 `CVE-YYYY-NNNNN` 编号。例如 GhostLock / LSPrivilege、RootMyVivo、YcIQRoot、KSuRoot、KuiRoot 中包含 `CVE-2026-43499` 等漏洞编号时，会列出 CVE 并在命中卡片和详情里显示官方完整名称。
- **CVE 官方记录**：通过 CVE Program 公开 API `https://cveawg.mitre.org/api/cve/<CVE>` 读取标题与描述，链接到 `cve.org` 对应记录；查询结果按 CVE 编号缓存在本机。对应漏洞记录没有标题时使用官方描述。
- **扫描范围**：脚本和文本资产会扫描 CVE 编号；已经识别为漏洞利用工具的应用以及文件管理器/外部选择的 APK，还会额外扫描 DEX、`resources.arsc` 和原生库。普通应用不会对全部 DEX 做 CVE 深度扫描，以保持扫描速度。
- **漏洞利用工具** (`VULN-ROOTEXP-002`)：RootMyVivo、YcIQRootv2 Test、月虹提权助手 (`roro.stellar.yuehong`)、DirtyFrag (`df.root`)、GhostLock / LSPrivilege (`org.lsposed.lsprivilege`)、KSuRoot、KuiRoot、Nrfr Root、KingRoot、TowelRoot，以及带有 CVE 编号 + Root 动作的脚本。

漏洞检测结果不会再同时出现在 Root 环境中。GameGuardian、自动点击、透视、权限组合等通用外挂规则已经移除。

### LSP 模块
`META-INF/xposed/module.prop`、`java_init.list`、`scope.list`、`assets/xposed_init`、Manifest 的 Xposed 元数据、LSPosed 原生库和管理器。

### 安装包
- 只显示文件管理器中**尚未安装到手机**的 APK 文件
- 已安装应用不会出现在安装包分类；存储中与已安装包同名的 APK 副本也会跳过
- 同包名同版本的重复 APK 只显示一个
- 存储扫描目录：Download、Documents、Desktop、DCIM、Movies、Music、Pictures 等
- 共享存储里的 `.sh` / `.rc` 脚本也参与 Root/提权判断

## 关于页面与在线更新

设置里的“关于根迹扫描”会打开关于页面，统一放置：

- 新应用图标
- 应用用途和检测内容说明
- 版本号与版本代码
- GitHub 仓库地址
- 规则库入口
- 在线更新

仓库已经更新到 v1.5.0 正式版（versionCode 7）。v1.5.0 的内容见 [CHANGELOG.md](CHANGELOG.md)，Release 页也写明了本次更新。此前安装的调试签名版本应用会看到 1.5.0 更新提示，但正式版使用了独立发布签名，安装前需要先卸载旧的调试签名版本；之后使用同一正式密钥签名的版本可以直接覆盖更新。

更新流程：

1. 应用读取仓库根目录的 `update.json`：
   `https://raw.githubusercontent.com/qaq77w/RootTrace/refs/heads/main/update.json`
2. 比较文件中的 `versionCode` 与已安装应用的版本代码。
3. 发现更大版本时显示新版本号、更新说明、“下载更新”和“暂不更新”按钮；更新不是强制的。
4. 点击“下载更新”后由系统 DownloadManager 下载 APK；点击“暂不更新”会记住该版本，后续自动检查不再提示，仍可手动检查。
5. 启动时自动检查更新默认开启，可以在关于页面手动关闭；关闭后仍可点击“检查更新”。安装前由用户自行决定是否安装。

### 发布新版本

1. 修改 `app/build.gradle.kts` 中的 `versionCode` / `versionName`
2. 构建 APK
3. 复制为 `apk/RootTrace-v<版本>.apk` 和 `apk/RootTrace-latest.apk`
4. 修改根目录 `update.json` 的 `versionCode`、`versionName`、`apkUrl`、`notes`
5. 提交并推送到 `main`

## 权限

- `INTERNET`：只用于读取更新和下载仓库中的 APK
- `QUERY_ALL_PACKAGES`：本地枚举已安装应用
- `MANAGE_EXTERNAL_STORAGE` / `READ_EXTERNAL_STORAGE`：扫描存储 APK 与脚本
- Root（su）：可选，授权后扫描 Root 环境和根目录
- Shizuku / Stellar 本地 ADB：可选，用于 ADB Shell 检测
- 扫描结果和证据只保存在本机

## 构建

```bash
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleRelease
```

APK 输出：`app/build/outputs/apk/release/app-release.apk`。

当前版本 v1.5.0 为正式 release 构建，使用独立生成的发布密钥签名（不是 Android Debug 证书）。公开仓库不包含签名密钥，密钥保存在本地 `signing/` 与 `keystore.properties` 中。没有密钥的环境构建 release 会回退到调试签名，仅适合本地测试。单元测试全部通过。

### 正式签名安装说明

v1.3.0 / v1.4.0 使用调试证书签名，v1.5.0 起使用正式发布证书。首次从调试版升级到正式版时，请先卸载旧版本，再安装 v1.5.0；之后同一正式证书签名的更新可以直接安装。
