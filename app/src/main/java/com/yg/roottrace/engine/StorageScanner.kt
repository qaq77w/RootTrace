package com.yg.roottrace.engine

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import com.yg.roottrace.model.Aggregation
import com.yg.roottrace.model.RawFinding
import com.yg.roottrace.model.Removal
import com.yg.roottrace.model.RemovalKind
import com.yg.roottrace.model.RuleCatalog
import com.yg.roottrace.model.ScanCategory
import com.yg.roottrace.model.ScanNotice
import com.yg.roottrace.model.ScanOptions
import com.yg.roottrace.model.TargetGroup
import com.yg.roottrace.model.TargetKind
import com.yg.roottrace.model.withoutRootForRootExploit
import java.io.File
import java.util.ArrayDeque
import java.util.Locale

data class StorageScanResult(
    val groups: List<TargetGroup>,
    val scannedApks: Int,
    val scannedScripts: Int,
    val notices: List<ScanNotice>,
)

/**
 * Finds risky APK files and loose root/exploit scripts in shared storage.
 * This is deliberately separate from the installed-application scan.
 */
class StorageScanner(private val context: Context) {
    private val pm: PackageManager = context.packageManager

    fun scan(options: ScanOptions, onProgress: (String) -> Unit = {}): StorageScanResult {
        val groups = mutableListOf<TargetGroup>()
        val notices = mutableListOf<ScanNotice>()
        val root = Environment.getExternalStorageDirectory()
        if (root == null || !root.isDirectory) {
            notices += ScanNotice("手机共享存储不可用，已跳过安装包文件扫描。", isWarning = true)
            return StorageScanResult(emptyList(), 0, 0, notices)
        }

        val apkFiles = mutableListOf<File>()
        val scriptFiles = mutableListOf<File>()
        enumerate(root, apkFiles, scriptFiles)

        // Browser downloads keep in-progress/trashed copies as hidden .pending-*
        // or .trashed-* files. They are not user-visible installer files and an
        // already-installed app can still have such a temporary copy around.
        val temporaryFiles = (apkFiles + scriptFiles).filter { isTemporaryDownload(it.name) }
        if (temporaryFiles.isNotEmpty()) {
            apkFiles.removeAll { isTemporaryDownload(it.name) }
            scriptFiles.removeAll { isTemporaryDownload(it.name) }
            notices += ScanNotice("已跳过 ${temporaryFiles.size} 个下载中或回收站临时文件，不作为安装包显示。")
        }

        val apksToScan = apkFiles.sortedByDescending { it.lastModified() }.take(MAX_APK_FILES)
        if (apkFiles.size > apksToScan.size) {
            notices += ScanNotice("存储中发现 ${apkFiles.size} 个 APK，本次扫描最近修改的 ${apksToScan.size} 个。")
        }
        val scriptsToScan = scriptFiles.sortedByDescending { it.lastModified() }.take(MAX_SCRIPT_FILES)
        val inspector = ApkInspector()
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_META_DATA or PackageManager.GET_SERVICES
        val installedPackages = runCatching {
            pm.getInstalledPackages(0).map { it.packageName }.toSet()
        }.getOrDefault(emptySet())
        val seenApkKeys = HashSet<String>()
        var scannedApks = 0
        var scannedScripts = 0
        var unreadableApks = 0
        var skippedInstalledApks = 0
        var skippedDuplicateApks = 0

        apksToScan.forEachIndexed { index, file ->
            onProgress("正在检查存储 APK ${index + 1} / ${apksToScan.size}")
            val name = file.name
            val info = runCatching { pm.getPackageArchiveInfo(file.absolutePath, flags) }.getOrNull()
            val archivePackage = info?.packageName
            if (archivePackage != null && archivePackage in installedPackages) {
                skippedInstalledApks++
                return@forEachIndexed
            }
            if (archivePackage != null) {
                val key = "$archivePackage:${info.longVersionCode}"
                if (!seenApkKeys.add(key)) {
                    skippedDuplicateApks++
                    return@forEachIndexed
                }
            }
            scannedApks++
            val app: ApplicationInfo? = info?.applicationInfo
            if (app != null) {
                app.sourceDir = file.absolutePath
                app.publicSourceDir = file.absolutePath
            }
            val label = runCatching { app?.loadLabel(pm)?.toString() }.getOrNull()
                ?.takeIf { it.isNotBlank() } ?: name.substringBeforeLast('.')
            val packageName = info?.packageName ?: "未知包名"
            val findings = runCatching {
                inspector.inspect(
                    packageName = packageName,
                    label = label,
                    apk = file,
                    packageInfo = info,
                    sourceLabel = "APK 文件: $name",
                    cveDeepScan = true,
                ).withoutRootForRootExploit()
            }.getOrElse {
                unreadableApks++
                emptyList()
            }
            if (findings.isEmpty()) return@forEachIndexed
            val ruleIds = findings.map { it.ruleId }.distinct().take(10).joinToString(", ")
            val summary = RawFinding(
                "PKG-APK-001",
                file.absolutePath,
                "存储 APK 命中风险规则: $ruleIds",
            )
            val matches = Aggregation.merge(findings + summary)
            if (matches.isNotEmpty()) {
                groups += TargetGroup(
                    id = "storage-apk:${file.absolutePath}",
                    title = label,
                    subtitle = "$packageName · v${info?.versionName ?: "-"} · ${file.parentFile?.name ?: "存储"}",
                    kind = TargetKind.APK_ARCHIVE,
                    hits = matches,
                    removal = Removal(
                        kind = RemovalKind.DELETE_APK_FILE,
                        label = "删除 APK",
                        paths = listOf(file.absolutePath),
                        packageName = packageName,
                        note = "删除这个 APK 文件（无 Root 时使用系统文件夹授权），不会卸载已安装应用",
                    ),
                    packageName = packageName,
                    path = file.absolutePath,
                )
            }
        }

        val textFindings = mutableMapOf<File, List<RawFinding>>()
        scriptsToScan.forEachIndexed { index, file ->
            if (index % 10 == 0) onProgress("正在检查存储脚本 ${index + 1} / ${scriptsToScan.size}")
            scannedScripts++
            val text = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: return@forEachIndexed
            val textBudget = text.take(256 * 1024)
            val findings = buildList {
                addAll(ContentRules.scanText(textBudget, file.absolutePath, inPackage = false, includeAce = false))
                addAll(ContentRules.scanHighSignal(textBudget, file.absolutePath, inPackage = false, includeAce = false))
            }.filter { finding ->
                RuleCatalog.byId[finding.ruleId]?.category in setOf(ScanCategory.ROOT, ScanCategory.CHEAT)
            }
            if (findings.isNotEmpty()) textFindings[file] = findings
        }
        textFindings.forEach { (file, findings) ->
            val matches = Aggregation.merge(findings)
            if (matches.isNotEmpty()) {
                groups += TargetGroup(
                    id = "storage-script:${file.absolutePath}",
                    title = file.name,
                    subtitle = "存储脚本 · ${file.parentFile?.absolutePath ?: "存储"}",
                    kind = TargetKind.FILE,
                    hits = matches,
                    removal = Removal(
                        kind = RemovalKind.DELETE_FILE,
                        label = "删除脚本",
                        paths = listOf(file.absolutePath),
                        note = "删除这个脚本文件（无 Root 时使用系统文件夹授权）",
                    ),
                    path = file.absolutePath,
                )
            }
        }

        if (unreadableApks > 0) notices += ScanNotice("有 $unreadableApks 个 APK 无法读取或解析，已跳过。", isWarning = true)
        if (skippedInstalledApks > 0) {
            notices += ScanNotice("已跳过 $skippedInstalledApks 个已安装应用的 APK 副本，安装包分类只保留未安装的 APK 文件。")
        }
        if (skippedDuplicateApks > 0) {
            notices += ScanNotice("已跳过 $skippedDuplicateApks 个同包名同版本的重复 APK 文件。")
        }
        if (groups.isNotEmpty()) {
            notices += ScanNotice("存储扫描完成：检查 ${scannedApks} 个 APK、${scannedScripts} 个脚本，发现 ${groups.size} 个风险文件。")
        }
        return StorageScanResult(groups, scannedApks, scannedScripts, notices)
    }

    private fun isTemporaryDownload(name: String): Boolean {
        val lower = name.lowercase(Locale.ROOT)
        return lower.startsWith(".pending-") || lower.startsWith(".trashed-") ||
            lower.startsWith(".tmp") || lower.endsWith(".tmp") || lower.endsWith(".partial")
    }

    private fun enumerate(root: File, apks: MutableList<File>, scripts: MutableList<File>) {
        val queue = ArrayDeque<Pair<File, Int>>()
        queue.add(root to 0)
        var visited = 0
        while (queue.isNotEmpty() && visited < MAX_VISITED) {
            val (dir, depth) = queue.removeFirst()
            val children = runCatching { dir.listFiles() }.getOrNull() ?: continue
            children.sortedBy { priority(it.name) }.forEach { child ->
                visited++
                if (child.isDirectory) {
                    if (depth >= MAX_DEPTH) return@forEach
                    if (child.name.startsWith(".") || child.name in SKIPPED_DIRS) return@forEach
                    queue.add(child to depth + 1)
                } else if (child.isFile) {
                    val lower = child.name.lowercase(Locale.ROOT)
                    when {
                        lower.endsWith(".apk") && child.length() > 0L && apks.size < MAX_FOUND_APKS -> apks += child
                        (lower.endsWith(".sh") || lower.endsWith(".rc")) &&
                            child.length() in 1..(512 * 1024L) && scripts.size < MAX_FOUND_SCRIPTS -> scripts += child
                    }
                }
            }
        }
    }

    private fun priority(name: String): Int {
        val order = listOf("Download", "Documents", "Desktop", "DCIM", "Movies", "Music", "Pictures")
        return order.indexOfFirst { it.equals(name, ignoreCase = true) }.let { if (it < 0) 50 else it }
    }

    companion object {
        private const val MAX_APK_FILES = 300
        private const val MAX_SCRIPT_FILES = 200
        private const val MAX_FOUND_APKS = 600
        private const val MAX_FOUND_SCRIPTS = 400
        private const val MAX_DEPTH = 5
        private const val MAX_VISITED = 60_000
        private val SKIPPED_DIRS = setOf("Android", "thumbnails", "trash", "cache")

        fun hasStorageAccess(context: Context): Boolean =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                Environment.isExternalStorageManager()
            } else {
                context.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
            }
    }
}
