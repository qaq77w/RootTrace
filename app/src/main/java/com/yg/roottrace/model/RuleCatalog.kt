package com.yg.roottrace.model

import com.yg.roottrace.model.ScanCategory.ACE
import com.yg.roottrace.model.ScanCategory.CHEAT
import com.yg.roottrace.model.ScanCategory.LSP
import com.yg.roottrace.model.ScanCategory.PACKAGE
import com.yg.roottrace.model.ScanCategory.ROOT
import com.yg.roottrace.model.Severity.CRITICAL
import com.yg.roottrace.model.Severity.HIGH
import com.yg.roottrace.model.Severity.INFO
import com.yg.roottrace.model.Severity.LOW
import com.yg.roottrace.model.Severity.MEDIUM

/**
 * Local, explainable rule set. Rule ids are stable so a report line can always
 * be traced back to one concrete check and its evidence.
 */
object RuleCatalog {
    val all: List<RuleDefinition> = listOf(
        // ACE-style checks. Root managers/scripts and LSP modules live in
        // their own categories and never emit an ACE duplicate.
        RuleDefinition("ACE-FRIDA-003", ACE, MEDIUM, "Frida 动态插桩", "依据样本 libfairymob-lib.so 的 checkHookByMap：在 /proc/self/maps 中匹配 frida，或发现 Frida 组件/进程。"),
        RuleDefinition("ACE-EMU-007", ACE, MEDIUM, "模拟器 / 测试环境", "依据样本 libijm-emulator.so 与 assets/kernel-files-all.txt：匹配模拟器属性、QEMU 设备/库、/proc/version、/proc/cmdline、/proc/cpuinfo 和 input 设备名。"),
        RuleDefinition("ACE-DEBUG-008", ACE, LOW, "调试环境暴露", "ADB 调试、ro.debuggable 或可调试应用。"),
        RuleDefinition("ACE-PROC-013", ACE, HIGH, "结束 / 破坏反作弊进程", "发现终止、删除或禁用 ACE / tss / tersafe 组件的命令。"),
        RuleDefinition("ACE-HOOKMAP-019", ACE, HIGH, "Hook 映射表检测", "依据样本 libfairymob-lib.so 的 checkHookByMap：在 /proc/self/maps 中查找 frida、XposedBridge.jar、com.saurik.substrate，并汇总为 frida / xposed / substrate。"),
        RuleDefinition("ACE-HOOKPKG-020", ACE, HIGH, "Hook / 虚拟环境包检测", "依据样本 checkHookByPackage：检查 de.robv.android.xposed.installer、io.va.exposed、com.saurik.substrate 的安装包或数据目录。"),
        RuleDefinition("ACE-SUBSTRATE-021", ACE, HIGH, "Substrate 检测", "依据样本 checkSubstrateBySo：检测 libsubstrate-dvm.so、MSJavaHookMethod 以及 Cydia Substrate 路径。"),

        // Root environment
        RuleDefinition("ROOT-BIN-001", ROOT, HIGH, "su 可执行文件", "在常见路径发现 su 二进制。"),
        RuleDefinition("ROOT-MGR-002", ROOT, HIGH, "Root 管理器 / 内核 Root 组件", "发现 Magisk、KernelSU、APatch 或 Superuser。"),
        RuleDefinition("ROOT-MODULE-003", ROOT, INFO, "Root / 内核模块", "在模块目录发现可加载模块本体。"),
        RuleDefinition("ROOT-SCRIPT-004", ROOT, MEDIUM, "脚本调用 su 提权", "脚本中包含 su -c 或其他提权调用。"),
        RuleDefinition("ROOT-REMOUNT-005", ROOT, HIGH, "重挂载 / 放宽 SELinux 与权限", "发现 remount、setenforce 0 或 chmod 777。"),
        RuleDefinition("ROOT-PROP-006", ROOT, MEDIUM, "修改系统属性 / Root 策略", "发现 resetprop、magiskpolicy、ksud 或 apd 操作。"),
        RuleDefinition("ROOT-REMOTE-007", ROOT, HIGH, "远程下载并直接执行", "发现 curl/wget 管道执行或 base64 解码执行。"),
        RuleDefinition("ROOT-PERSIST-008", ROOT, MEDIUM, "开机持久化入口", "发现 service.d、post-fs-data.d、init.d 或启动脚本。"),
        RuleDefinition("ROOT-HIDE-009", ROOT, MEDIUM, "Root 隐藏 / 反检测", "发现 MagiskHide、Shamiko、denylist 或反检测属性修改。"),
        RuleDefinition("ROOT-DESTROY-010", ROOT, CRITICAL, "危险删除 / 格式化命令", "发现对系统目录、数据目录或块设备的破坏性操作。"),
        RuleDefinition("ROOT-MOUNT-011", ROOT, HIGH, "systemless / overlay 挂载", "发现 magisk、ksu 或 overlay 挂载。"),
        RuleDefinition("ROOT-PROC-012", ROOT, INFO, "Root 守护进程运行", "发现 magiskd、ksud、apd 或 lspd 进程。"),
        RuleDefinition("ROOT-APP-014", ROOT, HIGH, "Root 管理器应用", "安装包命中已知 Root 管理器。"),
        RuleDefinition("ROOT-UNLOCKED-014", ROOT, MEDIUM, "Bootloader 解锁 / AVB 异常", "verified boot 状态不是绿色锁定状态，归入 Root 环境。"),
        RuleDefinition("ROOT-ZYGISK-015", ROOT, MEDIUM, "Zygisk 模块", "Root 模块启用了 Zygisk；没有 Xposed 元数据时只归入 Root 环境。"),

        // LSP modules
        RuleDefinition("LSP-META-001", LSP, HIGH, "Xposed / LSPosed 模块元数据", "安装包或模块内包含 META-INF/xposed/module.prop。"),
        RuleDefinition("LSP-INIT-002", LSP, HIGH, "Xposed Hook 入口", "包含 xposed_init、java_init.list 或 Hook 入口清单。"),
        RuleDefinition("LSP-NATIVE-004", LSP, HIGH, "LSPosed / Xposed 原生组件", "发现 liblspd、liblsposed 或 libxposed 等原生组件。"),
        RuleDefinition("LSP-CONFIG-005", LSP, MEDIUM, "LSPosed 配置 / 日志", "发现 /data/adb/lspd、配置或日志文件。"),
        RuleDefinition("LSP-SCOPE-006", LSP, LOW, "模块声明作用域", "模块声明了作用域包名列表。"),
        RuleDefinition("LSP-MANAGER-007", LSP, MEDIUM, "LSPosed 管理器", "安装包命中 LSPosed 管理器。"),

        // Public CVE references and vulnerability-based temporary-root tools
        RuleDefinition("VULN-CVE-001", CHEAT, HIGH, "CVE 高危漏洞", "应用、文件或脚本内容包含公开 CVE 编号，或命中经过校验的漏洞利用程序指纹（例如 DirtyFrag / DFRoot → CVE-2026-43284）；应用联网读取 CVE 官方公开记录，并在命中下方显示完整漏洞名称。"),
        RuleDefinition("VULN-ROOTEXP-002", CHEAT, HIGH, "漏洞利用 / 临时 Root 工具或脚本", "发现 KingRoot、TowelRoot、Dirty Pipe 等利用系统漏洞获取临时 Root 的应用、脚本或特征。"),

        // Package checks
        RuleDefinition("PKG-LSP-001", PACKAGE, HIGH, "安装包包含 LSP 模块", "APK 内含 META-INF/xposed 模块文件。"),
        RuleDefinition("PKG-FRIDA-002", PACKAGE, LOW, "安装包包含 Frida 组件", "APK 内含 Frida gadget / agent；可能用于调试或插桩，需结合应用身份。"),
        RuleDefinition("PKG-HOOK-003", PACKAGE, LOW, "安装包包含 LSPosed / Xposed 原生组件", "APK 内含 lspd、xposed 原生库或模块 API 线索。"),
        RuleDefinition("PKG-DEBUG-007", PACKAGE, LOW, "可调试 / 测试包", "安装包标记为 debuggable 或 testOnly。"),
        RuleDefinition("PKG-APK-001", PACKAGE, HIGH, "存储中的风险 APK 安装包", "在手机存储目录发现命中风险规则的 APK 文件；与已安装应用分开统计。"),
    )

    val byId: Map<String, RuleDefinition> = all.associateBy { it.id }

    fun require(id: String): RuleDefinition = byId.getValue(id)

    fun search(query: String): List<RuleDefinition> {
        if (query.isBlank()) return all
        val q = query.trim().lowercase()
        return all.filter { rule ->
            rule.id.lowercase().contains(q) ||
                rule.title.lowercase().contains(q) ||
                rule.description.lowercase().contains(q) ||
                rule.category.label.lowercase().contains(q)
        }
    }
}
