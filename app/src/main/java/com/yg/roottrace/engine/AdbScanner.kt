package com.yg.roottrace.engine

import android.content.Context
import com.yg.roottrace.model.Aggregation
import com.yg.roottrace.model.RawFinding
import com.yg.roottrace.model.RuleCatalog
import com.yg.roottrace.model.ScanCategory
import com.yg.roottrace.model.ScanNotice
import com.yg.roottrace.model.TargetGroup
import com.yg.roottrace.model.TargetKind
import java.util.Locale

data class AdbScanResult(
    val groups: List<TargetGroup>,
    val notices: List<ScanNotice>,
    val scannedScripts: Int,
    val ran: Boolean,
)

/**
 * Optional local-ADB scan. Shizuku supplies a shell-UID UserService; no root
 * shell or network ADB connection is involved.
 */
class AdbScanner(private val context: Context) {

    suspend fun scan(): AdbScanResult {
        val script = context.assets.open("adb_scan.sh").bufferedReader().use { it.readText() }
        val shell = ShizukuBridge.run(context, script)
        val notices = mutableListOf<ScanNotice>()
        if (!shell.ok) {
            notices += ScanNotice("ADB 权限检测失败：${shell.error ?: "未知错误"}", isWarning = true)
            return AdbScanResult(emptyList(), notices, 0, false)
        }
        val rootBucket = mutableListOf<RawFinding>()
        val aceBucket = mutableListOf<RawFinding>()
        val lspBucket = mutableListOf<RawFinding>()
        val cheatBucket = mutableListOf<RawFinding>()
        val scriptGroups = LinkedHashMap<String, MutableList<RawFinding>>()
        val facts = LinkedHashMap<String, String>()
        var scannedScripts = 0
        var currentGroup: String? = null
        var currentPath: String? = null
        val currentText = StringBuilder()
        var contentBudget = 4 * 1024 * 1024

        fun route(finding: RawFinding) {
            when (RuleCatalog.byId[finding.ruleId]?.category) {
                ScanCategory.ROOT -> rootBucket += finding
                ScanCategory.ACE -> aceBucket += finding
                ScanCategory.LSP -> lspBucket += finding
                ScanCategory.CHEAT -> cheatBucket += finding
                else -> Unit
            }
        }

        fun handlePath(path: String) {
            ContentRules.scanPath(path).forEach(::route)
        }

        fun finishBlock() {
            val path = currentPath
            val group = currentGroup
            val text = currentText.toString()
            currentGroup = null
            currentPath = null
            currentText.setLength(0)
            if (path == null || group == null) return
            scannedScripts++
            val hits = buildList {
                addAll(ContentRules.scanPath(path))
                addAll(ContentRules.scanText(text, path, inPackage = false, includeAce = false))
                addAll(ContentRules.scanHighSignal(text, path, inPackage = false, includeAce = false))
            }.filter {
                RuleCatalog.byId[it.ruleId]?.category in setOf(ScanCategory.ROOT, ScanCategory.CHEAT, ScanCategory.LSP)
            }
            if (hits.isNotEmpty()) {
                scriptGroups.getOrPut(group.removePrefix("root:")) { mutableListOf() }.addAll(hits)
            }
        }

        shell.output.lineSequence().forEach { line ->
            if (currentGroup != null) {
                when {
                    line == "FEND" -> finishBlock()
                    line.startsWith("D ") && contentBudget > 0 -> {
                        val body = line.substring(2)
                        if (body.length <= contentBudget.coerceAtMost(64 * 1024)) {
                            currentText.append(body).append('\n')
                            contentBudget -= body.length + 1
                        }
                    }
                }
                return@forEach
            }
            val parts = line.split('\t')
            when (parts.firstOrNull()) {
                "FACT" -> if (parts.size >= 3) facts[parts[1]] = parts.drop(2).joinToString("\t")
                "EXIST" -> if (parts.size >= 2) handlePath(parts[1])
                "TMPFILE" -> if (parts.size >= 2) handlePath(parts[1])
                "PROC" -> if (parts.size >= 2) {
                    val proc = parts.drop(1).joinToString("\t")
                    val lower = proc.lowercase(Locale.ROOT)
                    when {
                        lower.contains("frida-server") || lower.contains("frida-agent") ->
                            aceBucket += RawFinding("ACE-FRIDA-003", "ps", proc)
                        lower.contains("lspd") ->
                            lspBucket += RawFinding("LSP-CONFIG-005", "ps", proc)
                        lower.contains("magiskd") || lower.contains("ksud") || lower.contains("apd") || lower.contains("zygiskd") ->
                            rootBucket += RawFinding("ROOT-PROC-012", "ps", proc)
                    }
                }
                "MOUNT" -> if (parts.size >= 2) {
                    val lineValue = parts.drop(1).joinToString("\t")
                    rootBucket += RawFinding("ROOT-MOUNT-011", "/proc/mounts", lineValue)
                }
                "MAPHIT" -> if (parts.size >= 2) {
                    aceBucket += RawFinding("ACE-HOOKMAP-019", "proc/<pid>/maps", parts.drop(1).joinToString("\t"))
                }
                "FSTART" -> if (parts.size >= 3) {
                    currentGroup = parts[1]
                    currentPath = parts[2]
                    currentText.setLength(0)
                }
            }
        }

        facts["selinux"]?.takeIf { it.equals("Permissive", true) }?.let {
            rootBucket += RawFinding("ROOT-REMOUNT-005", "getenforce", "SELinux: $it")
        }
        val qemu = facts["ro.kernel.qemu"].orEmpty()
        val hardware = facts["ro.hardware"].orEmpty().lowercase(Locale.ROOT)
        val tags = facts["ro.build.tags"].orEmpty()
        val model = facts["ro.product.model"].orEmpty()
        val emulator = buildList {
            if (qemu == "1") add("ro.kernel.qemu=1")
            if (hardware.contains("goldfish") || hardware.contains("ranchu") || hardware.contains("qemu")) add("ro.hardware=$hardware")
            if (tags.contains("test-keys")) add("ro.build.tags=$tags")
            if (model.contains("sdk_gphone", true) || model.contains("emulator", true)) add("model=$model")
        }
        if (emulator.isNotEmpty()) {
            aceBucket += RawFinding("ACE-EMU-007", "getprop", emulator.joinToString("; "))
        }
        val bootState = facts["ro.boot.verifiedbootstate"].orEmpty()
        val locked = facts["ro.boot.flash.locked"].orEmpty()
        val vbState = facts["ro.boot.vbmeta.device_state"].orEmpty()
        if ((bootState.isNotEmpty() && !bootState.equals("green", true)) || locked == "0" || vbState.equals("unlocked", true)) {
            rootBucket += RawFinding(
                "ROOT-UNLOCKED-014",
                "getprop",
                "verifiedbootstate=${bootState.ifEmpty { "-" }} flash.locked=${locked.ifEmpty { "-" }} vbmeta=${vbState.ifEmpty { "-" }}",
            )
        }
        val debuggable = facts["ro.debuggable"].orEmpty()
        val adbEnabled = facts["adb_enabled"].orEmpty()
        if (debuggable == "1" || adbEnabled == "1") {
            aceBucket += RawFinding("ACE-DEBUG-008", "getprop", "ro.debuggable=$debuggable adb_enabled=$adbEnabled")
        }

        val groups = mutableListOf<TargetGroup>()
        if (aceBucket.isNotEmpty()) {
            groups += TargetGroup(
                id = "adb:ace",
                title = "ACE 环境检测 · ADB Shell",
                subtitle = "模拟器 · 调试 · Frida · 反作弊组件",
                kind = TargetKind.FILE,
                hits = Aggregation.merge(aceBucket),
            )
        }
        if (rootBucket.isNotEmpty()) {
            groups += TargetGroup(
                id = "adb:root",
                title = "Root 环境 · ADB Shell",
                subtitle = "su · Root 进程 · 挂载 · Bootloader",
                kind = TargetKind.FILE,
                hits = Aggregation.merge(rootBucket),
            )
        }
        if (lspBucket.isNotEmpty()) {
            groups += TargetGroup(
                id = "adb:lsp",
                title = "LSPosed 环境 · ADB Shell",
                subtitle = "lspd 进程与配置",
                kind = TargetKind.FILE,
                hits = Aggregation.merge(lspBucket),
            )
        }
        if (cheatBucket.isNotEmpty()) {
            groups += TargetGroup(
                id = "adb:files",
                title = "ADB 可读风险文件",
                subtitle = "/data/local/tmp 文件与提权工具",
                kind = TargetKind.FILE,
                hits = Aggregation.merge(cheatBucket),
            )
        }
        scriptGroups.forEach { (dir, findings) ->
            if (findings.isNotEmpty()) {
                groups += TargetGroup(
                    id = "adb:scripts:$dir",
                    title = "Root 脚本 · $dir",
                    subtitle = "通过本地 ADB Shell 读取",
                    kind = TargetKind.FILE,
                    hits = Aggregation.merge(findings),
                    path = dir,
                )
            }
        }
        val uid = facts["uid"] ?: "?"
        notices += ScanNotice("本地 ADB 检测已运行：Shizuku Shell UID $uid，检查脚本 $scannedScripts 个。")
        return AdbScanResult(groups, notices, scannedScripts, true)
    }
}
