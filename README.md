# 根迹扫描 (RootTrace) v1.5.4 正式版

本地安卓环境与安装包检测工具，KernelSU 风格首页 + HyperOS / MIUI 配色。

- 仓库：[github.com/qaq77w/RootTrace](https://github.com/qaq77w/RootTrace)
- 最新 APK：[apk/RootTrace-latest.apk](apk/RootTrace-latest.apk)
- 当前版本 APK：[apk/RootTrace-v1.5.4.apk](apk/RootTrace-v1.5.4.apk)
- 更新配置：[update.json](update.json)
- 更新记录：[CHANGELOG.md](CHANGELOG.md)

## 修复汇总（从测试版本到 v1.5.4）

以下是 v1.5.0 到 v1.5.4 期间已经修复并包含在 v1.5.4 中的主要内容：

### 卸载、删除与安装包误报
- **卸载无反应（v1.5.1 → v1.5.2）**：补上 Android 11+ 系统卸载所需的 `REQUEST_DELETE_PACKAGES` 普通权限；点击卸载直接打开系统卸载确认界面，不再依赖 Root 或本地 ADB。
- **卸载后自动重新检测（v1.5.4）**：系统卸载界面返回后不再调用整机扫描；只检查目标应用是否真的消失，是则从当前列表移除。
- **共享存储文件删除（v1.5.1 → v1.5.2）**：不再错误提示“需要 Root”。有“所有文件访问”时直接删除；没有时用系统文件夹选择器通过 SAF 删除 APK、脚本以及 `.so`、`.ko`、`.bin`、`.img`、`.dex`、`.elf` 文件。
- **下载临时文件误报（v1.5.1）**：跳过 `.pending-*`、`.trashed-*`、`.tmp`、`.partial`，不把下载中的临时副本当安装包。
- **风险 APK 不显示（v1.5.3）**：移除“包名已安装就跳过存储 APK”的逻辑。`FinaSU_v2.0.5.apk` 等有风险 APK 文件会重新出现在安装包分类；同包名同版本只保留一个。
- **文件副本重复分类（v1.5.3）**：已安装应用对应的 APK 文件副本只在安装包分类显示，不在 Root / LSP 分类重复出现；文件中的 CVE 仍进入漏洞检测。

### 漏洞检测与 CVE 漏报
- **模块与图标（v1.4.0）**：“提权软件”改为“漏洞检测”，图标换成 Linux 企鹅 + 高危警告三角。
- **普通应用误报（v1.5.1）**：不再仅凭应用名、包名或“支持 Root 启动”判定漏洞工具；Nrfr Root 等普通 Root 启动器不再被误报。
- **CVE 覆盖不足（v1.5.2）**：
  - 所有已安装应用的 DEX 与 `resources.arsc` 都扫描 CVE
  - 扫描分包 APK
  - 漏洞利用工具和外部 APK 额外扫描原生库、assets 与其他条目
  - 共享存储 `.so`、`.ko`、`.bin`、`.img`、`.dex`、`.elf` 文件中的 CVE 直接扫描
  - Root 模块与 `/data/local/tmp` 中的内核模块/原生库也扫描
  - 支持 UTF-16 编码的 CVE 字符串
  - 已实测可以检出 `libextract.so` 中的 `CVE-2026-43499`
- **DirtyFrag / DFRoot 漏报（v1.5.4）**：增加经过核对的软件指纹映射。`df.root` / DirtyFrag / DFRoot / `libdfroot.so` 对应 `CVE-2026-43284`；即使 APK 里没有 CVE 字面量也会命中。带 `libt28p.so` / `libt28s.so` 的构建中写出的 `CVE-2026-98260` 仍按字符串扫描命中。
- **CVE 官方名称**：通过 `https://cveawg.mitre.org/api/cve/<CVE>` 获取官方标题和描述，在命中下方显示完整漏洞名称，并按 CVE 编号缓存。联网查询失败时仍保留 CVE 编号和本地证据。

### 更新与正式版
- **在线更新（v1.3.0）**：自动检查可关闭，可手动检查更新；发现更新后可选择下载或暂不更新，不是强制更新。
- **关于页面（v1.3.0）**：应用图标、用途、检测内容、版本号、仓库地址、规则库和更新入口统一放在“关于”页面。
- **正式签名（v1.5.0）**：从 Android Debug 证书切换到独立正式发布签名。v1.5.0 起的正式版可直接覆盖更新；v1.3.0 / v1.4.0 调试签名版本需要先卸载一次。
- **其他早期修复**：修复 Root 扫描卡死；ACE 规则依据样本 APK 中的真实检测逻辑；FinaSU 等 Root 管理器归入 Root 环境。

## 应用用来做什么

根迹扫描用于在一台安卓手机上查看环境风险。扫描和证据收集在设备本地完成，扫描结果不会上传；联网只用于检查 GitHub 仓库中的更新、下载 APK，以及查询 CVE 官方公开记录。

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
- **漏洞利用软件指纹**：有些工具构建不会把 CVE 编号写成字符串，只嵌入漏洞利用模块。已为经过核对的程序加入指纹映射，例如 DirtyFrag / DFRoot（`df.root`、`libdfroot.so`）→ `CVE-2026-43284`；即使 APK 里没有 CVE 字符串也会命中，并联网读取 CVE 官方名称。普通 Root 启动器没有 CVE 指纹，不会仅凭名称误报。
- **CVE 官方记录**：通过 CVE Program 公开 API `https://cveawg.mitre.org/api/cve/<CVE>` 读取标题与描述，链接到 `cve.org` 对应记录；查询结果按 CVE 编号缓存在本机。对应漏洞记录没有标题时使用官方描述。
- **扫描范围**：脚本和文本资产会扫描 CVE 编号；所有已安装应用的 DEX 与 `resources.arsc` 都会扫描，分包 APK 也会检查；识别为漏洞利用工具的应用和文件管理器/外部选择的 APK 还会额外扫描原生库、assets 和其他条目。共享存储中的 `.so`、`.ko`、`.bin`、`.img`、`.dex`、`.elf` 等二进制文件以及 Root 模块中的内核模块/原生库也会扫描。二进制资源支持 UTF-16 CVE 字符串。
- **漏洞利用证据** (`VULN-ROOTEXP-002`)：只有文件或脚本内容出现“CVE 编号 + Root 动作”等明确证据时才命中。包名或应用名只用于提示是否进行更深的 CVE 扫描，不单独产生漏洞命中；仅提供 Root 启动方式的普通应用不会因此被判为漏洞工具。

漏洞检测结果不会再同时出现在 Root 环境中。GameGuardian、自动点击、透视、权限组合等通用外挂规则已经移除。

### LSP 模块
`META-INF/xposed/module.prop`、`java_init.list`、`scope.list`、`assets/xposed_init`、Manifest 的 Xposed 元数据、LSPosed 原生库和管理器。

### 安装包
- 扫描手机存储中的有风险 APK **文件**，包括与已安装应用同包名或同版本的下载文件
- 文件本身作为安装包条目显示，已安装应用条目不会出现在这里；同包名同版本的重复文件只保留一个
- 不会再因为“该应用已经安装”而跳过风险 APK；FinaSU、GhostLock 等应用的升级包或副本仍会被检查并显示
- 已安装应用对应的 APK 文件副本不会在 Root / LSP 分类里重复显示，但 CVE 命中仍归入漏洞检测
- 跳过 Download 等目录中的 `.pending-*` 下载临时文件、`.trashed-*` 回收站临时文件和 `.tmp`/`.partial` 未完成文件，不把它们当作安装包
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

仓库已经更新到 v1.5.4 正式版（versionCode 11）。v1.5.4 的内容见 [CHANGELOG.md](CHANGELOG.md)，Release 页也写明了本次更新。v1.5.0 起的正式版可以直接覆盖更新到 v1.5.4；仍在使用 v1.3.0 / v1.4.0 调试签名版本的用户需要先卸载旧版本一次，之后同一正式密钥签名的版本可以直接覆盖更新。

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

## 卸载与删除

- 卸载应用：点击卸载直接打开系统卸载确认界面，由系统完成卸载，不需要 Root 或本地 ADB。Android 11+ 的 `REQUEST_DELETE_PACKAGES` 普通权限已声明。
- 系统卸载界面返回后不会自动重新检测整机；只在确认应用已消失时从当前列表移除该项目。
- 删除共享存储中的 APK / 脚本：已有“所有文件访问”时直接删除；没有该权限时打开系统文件夹选择器，选中包含该文件的目录（如 Download）后通过 SAF 删除，不需要 Root 或本地 ADB。
- 删除 `/data/adb` 模块、`/data/local/tmp` 等 Root 目录中的文件仍需要 Root。本地 ADB 的 shell 用户没有共享存储写权限，不用于删除文件。

## 权限

- `INTERNET`：只用于读取更新、下载仓库中的 APK 和查询 CVE 官方公开记录
- `REQUEST_DELETE_PACKAGES`：用于请求系统卸载应用（Android 11+ 的普通权限）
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

当前版本 v1.5.4 为正式 release 构建，使用独立生成的发布密钥签名（不是 Android Debug 证书）。公开仓库不包含签名密钥，密钥保存在本地 `signing/` 与 `keystore.properties` 中。没有密钥的环境构建 release 会回退到调试签名，仅适合本地测试。单元测试全部通过。

### 正式签名安装说明

v1.3.0 / v1.4.0 使用调试证书签名，v1.5.0 起使用正式发布证书。首次从调试版升级到正式版时，请先卸载旧版本，再安装 v1.5.0 或更新版本；之后同一正式证书签名的更新（包括 v1.5.4）可以直接安装。
