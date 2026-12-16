package com.yg.roottrace.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.SystemClock
import android.provider.OpenableColumns
import com.yg.roottrace.model.Aggregation
import com.yg.roottrace.model.RawFinding
import com.yg.roottrace.model.Removal
import com.yg.roottrace.model.RemovalKind
import com.yg.roottrace.model.withoutRootForRootExploit
import com.yg.roottrace.model.RuleCatalog
import com.yg.roottrace.model.ScanCategory
import com.yg.roottrace.model.ScanNotice
import com.yg.roottrace.model.ScanOptions
import com.yg.roottrace.model.ScanReport
import com.yg.roottrace.model.TargetGroup
import com.yg.roottrace.model.TargetKind
import java.io.File
import java.util.Locale

data class ScanProgress(val stage: String, val fraction: Float)

data class ImportedScanResult(
    val groups: List<TargetGroup>,
    val notices: List<ScanNotice>,
)

class Scanner(private val context: Context) {
    private val pm: PackageManager = context.packageManager

    suspend fun scan(
        options: ScanOptions,
        rootAvailable: Boolean,
        adbAvailable: Boolean = false,
        onProgress: (ScanProgress) -> Unit,
    ): ScanReport {
        val started = SystemClock.elapsedRealtime()
        val targets = mutableListOf<TargetGroup>()
        val notices = mutableListOf<ScanNotice>()
        var scannedPackages = 0
        var scannedApkFiles = 0
        var scannedScripts = 0
        var scannedModules = 0
        var scannedFiles = 0

        // Checks recovered from the supplied APK (Hook maps, Hook packages,
        // Substrate and emulator markers) need neither Root nor ADB.
        val aceEnvironmentFindings = AceDeviceScanner.scan(context).toMutableList()
        val rootEnvironmentFindings = mutableListOf<RawFinding>()

        if (rootAvailable) {
            onProgress(ScanProgress("正在检查 Root 环境与模块", 0.06f))
            val rootResult = RootScanner(context).scan(options.fullRootScan)
            scannedModules = rootResult.modules.size
            scannedFiles += rootResult.scannedFiles
            rootResult.notices.forEach { text ->
                notices += ScanNotice(text, isWarning = text.contains("超时") || text.contains("未完整"))
            }
            if (rootResult.fullRootRequested && rootResult.fullRootCompleted) {
                notices += ScanNotice("根目录全盘文件名扫描已完成。")
            }

            // Modules are the unit of presentation. Every hit found in a script
            // below the module directory is merged into its parent module.
            rootResult.modules.forEach { module ->
                val findings = rootResult.moduleFindings[module.path].orEmpty().filterNot {
                    RuleCatalog.byId[it.ruleId]?.category == ScanCategory.ACE
                }
                if (findings.isEmpty()) return@forEach
                val matches = Aggregation.merge(findings)
                if (matches.isEmpty()) return@forEach
                val typeLabels = buildList {
                    if (module.isLsp) add("LSP 模块")
                    if (module.isZygisk) add("Zygisk")
                    if (module.isDisabled) add("已禁用")
                }.joinToString(" · ")
                val updatePath = pendingUpdatePath(module)
                val removalPaths = buildList {
                    add(module.path)
                    if (updatePath != null) add(updatePath)
                }
                targets += TargetGroup(
                    id = "module:${module.path}",
                    title = module.name,
                    subtitle = listOfNotNull(
                        module.id,
                        module.version.takeIf { it.isNotBlank() }?.let { "v$it" },
                        module.author.takeIf { it.isNotBlank() },
                        typeLabels.takeIf { it.isNotBlank() },
                    ).joinToString(" · "),
                    kind = TargetKind.MODULE,
                    hits = matches,
                    removal = Removal(
                        kind = RemovalKind.DELETE_MODULE,
                        label = "删除模块",
                        paths = removalPaths,
                        note = "将删除模块目录，重启后生效",
                    ),
                    path = module.path,
                )
            }
            rootResult.environmentFindings.filter {
                RuleCatalog.byId[it.ruleId]?.category == ScanCategory.ROOT
            }.forEach(rootEnvironmentFindings::add)
            rootResult.environmentFindings.filter {
                RuleCatalog.byId[it.ruleId]?.category == ScanCategory.ACE
            }.forEach(aceEnvironmentFindings::add)
            if (rootResult.lspConfigFindings.isNotEmpty()) {
                targets += TargetGroup(
                    id = "lsp:config",
                    title = "LSPosed 配置与守护文件",
                    subtitle = "/data/adb/lspd · lspd 进程",
                    kind = TargetKind.FILE,
                    hits = Aggregation.merge(rootResult.lspConfigFindings),
                    path = "/data/adb/lspd",
                )
            }
            rootResult.scriptGroups.forEach { (dir, allFindings) ->
                val findings = allFindings.filterNot {
                    RuleCatalog.byId[it.ruleId]?.category == ScanCategory.ACE
                }
                if (findings.isEmpty()) return@forEach
                targets += TargetGroup(
                    id = "scripts:$dir",
                    title = "Root 脚本 · ${dir.substringAfterLast('/')}",
                    subtitle = dir,
                    kind = TargetKind.FILE,
                    hits = Aggregation.merge(findings),
                    path = dir,
                )
            }
        } else {
            notices += ScanNotice("未获得 Root，已跳过 /data/adb 与根目录扫描。", isWarning = true)
        }

        if (rootEnvironmentFindings.isNotEmpty()) {
            targets += TargetGroup(
                id = "root:environment",
                title = "Root 环境与系统痕迹",
                subtitle = "su · Root 管理器 · 挂载 · Root 脚本",
                kind = TargetKind.FILE,
                hits = Aggregation.merge(rootEnvironmentFindings),
                path = null,
            )
        }
        if (aceEnvironmentFindings.isNotEmpty()) {
            targets += TargetGroup(
                id = "ace:environment",
                title = "ACE 环境检测",
                subtitle = "Hook 映射 · Hook 包 · Substrate · QEMU / 调试",
                kind = TargetKind.FILE,
                hits = Aggregation.merge(aceEnvironmentFindings),
                path = null,
            )
        }

        onProgress(ScanProgress("正在扫描安装包", if (rootAvailable) 0.45f else 0.12f))
        val installed = scanInstalledPackages(
            options = options,
            onProgress = { index, count ->
                val base = if (rootAvailable) 0.45f else 0.12f
                val span = if (rootAvailable) 0.48f else 0.80f
                onProgress(
                    ScanProgress(
                        "正在扫描安装包 $index / $count",
                        base + span * (index.toFloat() / count.coerceAtLeast(1)),
                    ),
                )
            },
        )
        scannedPackages += installed.first
        targets += installed.second

        // APK files in shared storage are intentionally a separate scan and a
        // separate PACKAGE category from installed applications.
        onProgress(ScanProgress("正在检查手机存储中的 APK 与脚本", 0.93f))
        if (StorageScanner.hasStorageAccess(context)) {
            val storage = StorageScanner(context).scan(options) { stage ->
                onProgress(ScanProgress(stage, 0.94f))
            }
            targets += storage.groups
            scannedApkFiles += storage.scannedApks
            scannedScripts += storage.scannedScripts
            notices += storage.notices
        } else {
            notices += ScanNotice("未授权“所有文件访问”，已跳过手机存储中的 APK 与脚本扫描。", isWarning = true)
        }

        if (adbAvailable) {
            onProgress(ScanProgress("正在通过本地 ADB Shell 检测", 0.97f))
            val adb = AdbScanner(context).scan()
            targets += adb.groups
            scannedScripts += adb.scannedScripts
            notices += adb.notices
        }

        onProgress(ScanProgress("正在整理结果", 0.99f))
        val sorted = targets.sortedWith(
            compareByDescending<TargetGroup> { it.severity.rank }
                .thenByDescending { group -> group.hits.count { it.rule.category == com.yg.roottrace.model.ScanCategory.ACE } }
                .thenByDescending { it.matchedRules }
                .thenBy { it.title.lowercase(Locale.CHINA) },
        )
        return ScanReport(
            rootAvailable = rootAvailable,
            options = options,
            durationMs = SystemClock.elapsedRealtime() - started,
            scannedPackages = scannedPackages,
            scannedApkFiles = scannedApkFiles,
            scannedScripts = scannedScripts,
            scannedModules = scannedModules,
            scannedFiles = scannedFiles,
            adbAvailable = adbAvailable,
            targets = sorted,
            notices = notices,
        )
    }

    private fun pendingUpdatePath(module: RootModule): String? {
        val base = module.base.trimEnd('/')
        if (!base.endsWith("/modules")) return null
        val updateBase = base.removeSuffix("/modules") + "/modules_update"
        val candidate = "$updateBase/${module.id}"
        return candidate.takeIf { it != module.path }
    }

    @Suppress("DEPRECATION")
    private fun scanInstalledPackages(
        options: ScanOptions,
        onProgress: (Int, Int) -> Unit,
    ): Pair<Int, List<TargetGroup>> {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_META_DATA or PackageManager.GET_SERVICES
        val packages = runCatching { pm.getInstalledPackages(flags) }.getOrElse { emptyList() }
        val inspector = ApkInspector()
        val groups = mutableListOf<TargetGroup>()
        var scanned = 0
        val candidates = packages.filter { info ->
            if (info.packageName == context.packageName) return@filter false
            val app = info.applicationInfo ?: return@filter false
            val isSystem = app.flags and ApplicationInfo.FLAG_SYSTEM != 0
            options.includeSystemApps || !isSystem
        }.sortedBy { info ->
            runCatching { info.applicationInfo?.loadLabel(pm)?.toString().orEmpty().lowercase(Locale.CHINA) }.getOrDefault("")
        }
        candidates.forEachIndexed { index, info ->
            onProgress(index + 1, candidates.size)
            val app = info.applicationInfo ?: return@forEachIndexed
            val label = safeLabel(info)
            val apk = runCatching { app.sourceDir?.let(::File) }.getOrNull()
            val primaryFindings = inspector.inspect(
                packageName = info.packageName,
                label = label,
                apk = apk,
                packageInfo = info,
                sourceLabel = "应用: ${info.packageName}",
            )
            val splitCveFindings = app.splitSourceDirs.orEmpty()
                .mapNotNull { runCatching { File(it) }.getOrNull() }
                .filter { it.isFile && it.absolutePath != apk?.absolutePath }
                .flatMap { split ->
                    inspector.inspect(
                        packageName = info.packageName,
                        label = label,
                        apk = split,
                        packageInfo = null,
                        sourceLabel = "应用分包: ${info.packageName}",
                        cveDeepScan = true,
                    ).filter { it.ruleId == "VULN-CVE-001" }
                }
            val findings = (primaryFindings + splitCveFindings)
                .filter { RuleCatalog.byId[it.ruleId]?.category != ScanCategory.PACKAGE }
                .withoutRootForRootExploit()
            scanned++
            if (findings.isNotEmpty()) {
                val matches = Aggregation.merge(findings)
                if (matches.isNotEmpty()) {
                    groups += TargetGroup(
                        id = "app:${info.packageName}",
                        title = label,
                        subtitle = buildString {
                            append(info.packageName)
                            info.versionName?.let { append(" · v$it") }
                            if (app.flags and ApplicationInfo.FLAG_SYSTEM != 0) append(" · 系统应用")
                        },
                        kind = TargetKind.APP,
                        hits = matches,
                        removal = Removal(
                            kind = RemovalKind.UNINSTALL_APP,
                            label = "卸载",
                            packageName = info.packageName,
                            note = "打开系统卸载界面，卸载当前用户下的应用",
                        ),
                        packageName = info.packageName,
                        path = apk?.absolutePath,
                    )
                }
            }
        }
        return scanned to groups
    }

    private fun safeLabel(info: PackageInfo): String =
        runCatching { info.applicationInfo?.loadLabel(pm)?.toString() }.getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?: info.packageName

    /** Import APKs through SAF and inspect them in depth, including DEX strings. */
    @Suppress("DEPRECATION")
    fun scanImportedApks(uris: List<Uri>, onProgress: (ScanProgress) -> Unit): ImportedScanResult {
        val groups = mutableListOf<TargetGroup>()
        val notices = mutableListOf<ScanNotice>()
        val inspector = ApkInspector()
        val importDir = File(context.cacheDir, "imported_apks").apply { mkdirs() }
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_META_DATA or PackageManager.GET_SERVICES
        uris.forEachIndexed { index, uri ->
            onProgress(ScanProgress("正在解析 APK ${index + 1} / ${uris.size}", (index + 1f) / uris.size.coerceAtLeast(1)))
            val name = displayName(uri)
            val safeName = name.replace(Regex("[^A-Za-z0-9._\\-\\u4e00-\\u9fff]"), "_").take(80)
                .ifBlank { "package.apk" }
            val file = File(importDir, "${System.nanoTime()}_$safeName")
            try {
                context.contentResolver.openInputStream(uri)?.use { input ->
                    file.outputStream().use { output -> input.copyTo(output) }
                } ?: throw IllegalStateException("没有读取该文件的输入流")
                var info = pm.getPackageArchiveInfo(file.absolutePath, flags)
                if (info == null) {
                    notices += ScanNotice("无法解析 APK 清单：$name", isWarning = true)
                    file.delete()
                    return@forEachIndexed
                }
                val app = info.applicationInfo
                if (app != null) {
                    app.sourceDir = file.absolutePath
                    app.publicSourceDir = file.absolutePath
                }
                val label = runCatching { app?.loadLabel(pm)?.toString() }.getOrNull()
                    ?.takeIf { it.isNotBlank() } ?: name
                val packageName = info.packageName
                val alreadyInstalled = runCatching {
                    pm.getPackageInfo(packageName, 0)
                    true
                }.getOrDefault(false)
                val findings = inspector.inspect(
                    packageName = packageName,
                    label = label,
                    apk = file,
                    packageInfo = info,
                    sourceLabel = "APK: $name",
                    cveDeepScan = true,
                ).let { raw ->
                    if (alreadyInstalled) raw.filterNot {
                        RuleCatalog.byId[it.ruleId]?.category == ScanCategory.PACKAGE
                    } else {
                        raw
                    }
                }.withoutRootForRootExploit()
                if (findings.isEmpty()) {
                    notices += ScanNotice(
                        if (alreadyInstalled) "该 APK 对应的应用已安装，不作为安装包显示：$name"
                        else "未命中规则：$name",
                    )
                    file.delete()
                    return@forEachIndexed
                }
                val ruleIds = findings.map { it.ruleId }.distinct().take(10).joinToString(", ")
                val summaryFindings = if (alreadyInstalled) {
                    emptyList()
                } else {
                    listOf(
                        RawFinding(
                            "PKG-APK-001",
                            file.absolutePath,
                            "外部 APK 命中风险规则: $ruleIds",
                        ),
                    )
                }
                val matches = Aggregation.merge(findings + summaryFindings)
                if (matches.isNotEmpty()) {
                    groups += TargetGroup(
                        id = "apk:${packageName}:${file.name}",
                        title = label,
                        subtitle = "$packageName · v${info.versionName ?: "-"} · $name",
                        kind = TargetKind.APK_ARCHIVE,
                        hits = matches,
                        removal = Removal(
                            kind = RemovalKind.REMOVE_RECORD,
                            label = "移除记录",
                            paths = listOf(file.absolutePath),
                            packageName = packageName,
                            note = "只移除列表记录，不改动原始 APK",
                        ),
                        packageName = packageName,
                        path = file.absolutePath,
                    )
                    notices += ScanNotice("已深度扫描：$name")
                }
            } catch (error: Throwable) {
                notices += ScanNotice("APK 读取失败：$name（${error.message?.take(80).orEmpty()}）", isWarning = true)
                file.delete()
            }
        }
        return ImportedScanResult(groups, notices)
    }

    private fun displayName(uri: Uri): String {
        runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val value = cursor.getString(0)
                    if (!value.isNullOrBlank()) return value
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "package.apk"
    }
}
