package com.yg.roottrace.engine

import android.content.Context
import com.yg.roottrace.model.RawFinding
import com.yg.roottrace.model.RuleCatalog
import com.yg.roottrace.model.ScanCategory
import java.util.Locale

data class RootModule(
    val base: String,
    val id: String,
    val path: String,
    val name: String,
    val version: String,
    val author: String,
    val flags: String,
) {
    val isLsp: Boolean get() = flags.split(',').any { it == "lsp" }
    val isZygisk: Boolean get() = flags.split(',').any { it == "zygisk" }
    val isDisabled: Boolean get() = flags.split(',').any { it == "disabled" }
}

data class RootScanResult(
    val modules: List<RootModule>,
    val moduleFindings: Map<String, List<RawFinding>>,
    val environmentFindings: List<RawFinding>,
    val lspConfigFindings: List<RawFinding>,
    val scriptGroups: Map<String, List<RawFinding>>,
    val scannedFiles: Int,
    val fullRootCompleted: Boolean,
    val fullRootRequested: Boolean,
    val notices: List<String>,
    val timedOut: Boolean,
)

class RootScanner(private val context: Context) {

    suspend fun scan(fullRoot: Boolean): RootScanResult {
        val script = context.assets.open("root_scan.sh").bufferedReader().use { it.readText() }
            .replace("__FULL__", if (fullRoot) "1" else "0")
        val shell = RootShell.runScript(script, if (fullRoot) 60_000 else 30_000)
        val notices = mutableListOf<String>()
        if (shell.startError != null) {
            notices += "Root 脚本启动失败：${shell.startError}"
            return emptyResult(notices, fullRoot)
        }
        if (shell.stdout.contains("ERR\tnot_root")) {
            notices += "su 返回的身份不是 root，已跳过 Root 扫描。"
            return emptyResult(notices, fullRoot)
        }
        if (shell.stdout.isBlank()) {
            notices += if (shell.stderr.isBlank()) "Root 扫描没有返回数据。" else "Root 扫描：${shell.stderr.take(180)}"
            return emptyResult(notices, fullRoot)
        }
        if (shell.timedOut) notices += "Root 扫描超时，已保留超时前的结果。"

        val modules = mutableListOf<RootModule>()
        val moduleFindings = LinkedHashMap<String, MutableList<RawFinding>>()
        val environment = mutableListOf<RawFinding>()
        val lspConfig = mutableListOf<RawFinding>()
        val scripts = LinkedHashMap<String, MutableList<RawFinding>>()
        val facts = LinkedHashMap<String, String>()
        val processLines = mutableListOf<String>()
        val mountLines = mutableListOf<String>()
        var scannedFiles = 0
        var fullBegun = false
        var fullEnded = false

        var currentGroup: String? = null
        var currentPath: String? = null
        val currentText = StringBuilder()
        var contentBudget = 8 * 1024 * 1024
        var truncatedBlocks = 0

        fun targetFor(path: String): MutableList<RawFinding> {
            val module = modules
                .filter { path == it.path || path.startsWith(it.path + "/") }
                .maxByOrNull { it.path.length }
            if (module != null) return moduleFindings.getOrPut(module.path) { mutableListOf() }
            if (path.startsWith("/data/adb/lspd") || path.startsWith("/data/misc/lspd")) {
                return lspConfig
            }
            return environment
        }

        fun handlePath(rawPath: String) {
            val path = rawPath.trim()
            if (path.isEmpty()) return
            val hits = ContentRules.scanPath(path)
            if (hits.isEmpty()) return
            val target = targetFor(path)
            // Full-root discovery repeats module files already covered during the
            // module scan; aggregator de-duplicates by rule/path/evidence.
            target.addAll(hits)
        }

        fun finishBlock() {
            val group = currentGroup
            val path = currentPath
            val text = currentText.toString()
            currentGroup = null
            currentPath = null
            currentText.setLength(0)
            if (group == null || path == null) return
            scannedFiles++

            val pathHits = ContentRules.scanPath(path)
            val textHits = ContentRules.scanText(text, path, inPackage = false, includeAce = false)
            val highSignal = ContentRules.scanHighSignal(text, path, inPackage = false, includeAce = false)
            val target: MutableList<RawFinding> = when {
                group.startsWith("module:") -> {
                    val modulePath = group.removePrefix("module:")
                    moduleFindings.getOrPut(modulePath) { mutableListOf() }
                }
                group.startsWith("root:") -> scripts.getOrPut(group.removePrefix("root:")) { mutableListOf() }
                else -> environment
            }
            target.addAll(pathHits)
            target.addAll((textHits + highSignal).filter {
                RuleCatalog.byId[it.ruleId]?.category != ScanCategory.LSP
            })
        }

        shell.stdout.lineSequence().forEach { line ->
            if (currentGroup != null) {
                when {
                    line == "FEND" -> finishBlock()
                    line.startsWith("D ") -> {
                        if (contentBudget > 0) {
                            val body = line.substring(2)
                            val remaining = contentBudget.coerceAtMost(64 * 1024)
                            if (body.length <= remaining) {
                                currentText.append(body).append('\n')
                                contentBudget -= body.length + 1
                            } else {
                                currentText.append(body, 0, remaining).append('\n')
                                contentBudget = 0
                                truncatedBlocks++
                            }
                        }
                    }
                    // A partial last content line without the D prefix cannot be
                    // attributed to a rule; ignore it until FEND.
                }
                return@forEach
            }
            val parts = line.split('\t')
            when (parts.firstOrNull()) {
                "FACT" -> if (parts.size >= 3) facts[parts[1]] = parts.drop(2).joinToString("\t")
                "EXIST" -> if (parts.size >= 2) {
                    handlePath(parts[1])
                }
                "MODULE" -> if (parts.size >= 8) {
                    val module = RootModule(
                        base = parts[1],
                        id = parts[2],
                        path = parts[3],
                        name = parts[4].ifBlank { parts[2] },
                        version = parts[5],
                        author = parts[6],
                        flags = parts[7],
                    )
                    modules += module
                    moduleFindings.getOrPut(module.path) { mutableListOf() }
                }
                "PROC" -> if (parts.size >= 2) processLines += parts.drop(1).joinToString("\t")
                "MOUNT" -> if (parts.size >= 2) mountLines += parts.drop(1).joinToString("\t")
                "MAPHIT" -> if (parts.size >= 2) {
                    environment += RawFinding("ACE-HOOKMAP-019", "proc/<pid>/maps", parts.drop(1).joinToString("\t"))
                }
                "SCAN_BEGIN" -> if (parts.getOrNull(1) == "full_root") fullBegun = true
                "SCAN_END" -> if (parts.getOrNull(1) == "full_root") fullEnded = true
                "CVE" -> if (parts.size >= 4) {
                    val group = parts[1]
                    val path = parts[2]
                    val cveId = parts[3].uppercase(Locale.ROOT)
                    val target: MutableList<RawFinding> = when {
                        group.startsWith("module:") ->
                            moduleFindings.getOrPut(group.removePrefix("module:")) { mutableListOf() }
                        group.startsWith("root:") ->
                            scripts.getOrPut(group.removePrefix("root:")) { mutableListOf() }
                        else -> environment
                    }
                    target += RawFinding("VULN-CVE-001", path, "文件包含 CVE 编号: $cveId", cveId = cveId)
                }
                "FSTART" -> if (parts.size >= 3) {
                    currentGroup = parts[1]
                    currentPath = parts[2]
                    currentText.setLength(0)
                }
                "SCAN_SKIP" -> if (parts.getOrNull(1) == "full_root") {
                    notices += "未开启根目录全盘文件名扫描。"
                }
            }
        }
        if (currentGroup != null) {
            notices += "输出在文件扫描块中间结束，最后一个文件已忽略。"
        }
        if (truncatedBlocks > 0) notices += "文本扫描达到 8 MB 上限，已截断后续内容。"
        if (fullRoot && fullBegun && !fullEnded) notices += "根目录全盘扫描未完整结束。"

        // Block findings are already in their groups, but modules need their own
        // structural marker even when no script inside matched a content rule.
        modules.forEach { module ->
            val list = moduleFindings.getOrPut(module.path) { mutableListOf() }
            val prop = "${module.path}/module.prop"
            list += RawFinding(
                "ROOT-MODULE-003",
                prop,
                "模块: ${module.name}${if (module.version.isBlank()) "" else " v${module.version}"}" +
                    (if (module.author.isBlank()) "" else " · ${module.author}") +
                    " · 标记 ${module.flags}",
            )
            if (module.isZygisk) {
                list += RawFinding(
                    "ROOT-ZYGISK-015",
                    prop,
                    "模块启用 Zygisk（${module.flags}）",
                )
            }
            if (module.isLsp) {
                list += RawFinding("LSP-META-001", module.path, "模块包含 META-INF/xposed 元数据")
            }
        }

        // Confirm the user-visible environment even if no known su path was
        // printed (some managers hide their binary).
        environment += RawFinding("ROOT-BIN-001", "su", "su 已授权，扫描进程以 uid 0 运行")
        facts["selinux"]?.let { value ->
            if (value.equals("Permissive", ignoreCase = true)) {
                environment += RawFinding("ROOT-REMOUNT-005", "getenforce", "SELinux: $value")
            }
        }
        val qemu = facts["ro.kernel.qemu"].orEmpty()
        val hardware = facts["ro.hardware"].orEmpty().lowercase(Locale.ROOT)
        val tags = facts["ro.build.tags"].orEmpty()
        val model = facts["ro.product.model"].orEmpty()
        val emulatorEvidence = listOfNotNull(
            "ro.kernel.qemu=$qemu".takeIf { qemu == "1" },
            "ro.hardware=$hardware".takeIf { hardware.contains("goldfish") || hardware.contains("ranchu") || hardware.contains("qemu") },
            "ro.build.tags=$tags".takeIf { tags.contains("test-keys") },
            "model=$model".takeIf { model.contains("sdk_gphone", true) || model.contains("emulator", true) },
        )
        if (emulatorEvidence.isNotEmpty()) {
            environment += RawFinding("ACE-EMU-007", "getprop", emulatorEvidence.joinToString("; "))
        }
        val bootState = facts["ro.boot.verifiedbootstate"].orEmpty()
        val locked = facts["ro.boot.flash.locked"].orEmpty()
        val vbState = facts["ro.boot.vbmeta.device_state"].orEmpty()
        if (bootState.isNotEmpty() && !bootState.equals("green", true) || locked == "0" || vbState.equals("unlocked", true)) {
            environment += RawFinding(
                "ROOT-UNLOCKED-014",
                "getprop",
                "verifiedbootstate=${bootState.ifEmpty { "-" }} flash.locked=${locked.ifEmpty { "-" }} vbmeta=${vbState.ifEmpty { "-" }}",
            )
        }
        val debuggable = facts["ro.debuggable"].orEmpty()
        val adbEnabled = facts["adb_enabled"].orEmpty()
        if (debuggable == "1" || adbEnabled == "1") {
            environment += RawFinding("ACE-DEBUG-008", "getprop", "ro.debuggable=$debuggable adb_enabled=$adbEnabled")
        }

        processLines.forEach { line ->
            val lower = line.lowercase(Locale.ROOT)
            when {
                lower.contains("frida-server") || lower.contains("frida-agent") -> {
                    environment += RawFinding("ACE-FRIDA-003", "ps", line)
                }
                lower.contains("lspd") -> {
                    environment += RawFinding("ROOT-PROC-012", "ps", line)
                    lspConfig += RawFinding("LSP-CONFIG-005", "ps", line)
                }
                lower.contains("magiskd") || lower.contains("ksud") || lower.contains("apd") || lower.contains("zygiskd") -> {
                    environment += RawFinding("ROOT-PROC-012", "ps", line)
                }
            }
        }
        mountLines.forEach { line ->
            environment += RawFinding("ROOT-MOUNT-011", "/proc/mounts", line)
        }

        if (fullRoot && !fullBegun) notices += "未收到根目录全盘扫描段。"
        if (!fullRoot && facts.isNotEmpty()) {
            notices += "已扫描 Root 环境、模块和脚本；根目录全盘扫描可在设置中开启。"
        }
        return RootScanResult(
            modules = modules,
            moduleFindings = moduleFindings,
            environmentFindings = environment,
            lspConfigFindings = lspConfig,
            scriptGroups = scripts,
            scannedFiles = scannedFiles,
            fullRootCompleted = fullEnded,
            fullRootRequested = fullRoot,
            notices = notices,
            timedOut = shell.timedOut,
        )
    }

    private fun emptyResult(notices: List<String>, fullRoot: Boolean) = RootScanResult(
        modules = emptyList(),
        moduleFindings = emptyMap(),
        environmentFindings = emptyList(),
        lspConfigFindings = emptyList(),
        scriptGroups = emptyMap(),
        scannedFiles = 0,
        fullRootCompleted = false,
        fullRootRequested = fullRoot,
        notices = notices,
        timedOut = false,
    )
}
