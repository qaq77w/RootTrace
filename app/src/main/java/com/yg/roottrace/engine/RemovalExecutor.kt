package com.yg.roottrace.engine

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.provider.DocumentsContract
import com.yg.roottrace.model.RemovalKind
import com.yg.roottrace.model.TargetGroup
import java.io.File

sealed interface RemovalOutcome {
    data class Finished(val message: String) : RemovalOutcome
    data class LaunchSystemUninstall(val packageName: String) : RemovalOutcome
    /** Shared-storage deletion needs the system folder picker on Android 11+. */
    data class RequestStorageAccess(val paths: List<String>) : RemovalOutcome
    data class Failed(val message: String) : RemovalOutcome
}

class RemovalExecutor(private val context: Context) {
    private val packagePattern = Regex("""^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$""")

    suspend fun perform(group: TargetGroup, rootAvailable: Boolean): RemovalOutcome {
        val removal = group.removal ?: return RemovalOutcome.Failed("该项目没有可执行的清理操作")
        return when (removal.kind) {
            RemovalKind.UNINSTALL_APP -> uninstallApp(removal.packageName)
            RemovalKind.DELETE_MODULE -> deleteModule(removal.paths, rootAvailable)
            RemovalKind.DELETE_FILE -> deleteLooseFiles(removal.paths, rootAvailable)
            RemovalKind.DELETE_APK_FILE -> deleteStorageFiles(removal.paths, rootAvailable)
            RemovalKind.REMOVE_RECORD -> removeRecord(removal.paths)
        }
    }

    private fun uninstallApp(packageName: String?): RemovalOutcome {
        val pkg = packageName?.trim().orEmpty()
        if (!packagePattern.matches(pkg)) return RemovalOutcome.Failed("包名格式无效")
        // Uninstalling never requires root: let the system package installer show
        // its own confirmation dialog. This also works when local ADB is absent.
        return RemovalOutcome.LaunchSystemUninstall(pkg)
    }

    private suspend fun deleteModule(paths: List<String>, rootAvailable: Boolean): RemovalOutcome {
        if (!rootAvailable) return RemovalOutcome.Failed("删除模块需要 Root 权限")
        val valid = paths.distinct().filter { isAllowedModulePath(it) }
        if (valid.isEmpty()) return RemovalOutcome.Failed("模块路径未通过安全校验")
        val commands = buildList {
            valid.forEach { path ->
                val quoted = shellQuote(path)
                add(
                    "if [ -e $quoted ] || [ -L $quoted ]; then " +
                        "(rm -rf -- $quoted && echo REMOVED || echo FAILED) || echo FAILED; " +
                        "else echo MISSING; fi",
                )
            }
        }
        val script = commands.joinToString("\n") + "\n"
        val result = RootShell.runScript(script, 45_000, 64 * 1024)
        if (result.startError != null) return RemovalOutcome.Failed("无法执行 su：${result.startError}")
        val removed = result.stdout.lineSequence().any { it.trim() == "REMOVED" }
        val failed = result.stdout.lineSequence().any { it.trim() == "FAILED" }
        return when {
            failed -> RemovalOutcome.Failed("至少一个模块目录删除失败，请查看 Root 日志或文件权限")
            removed -> RemovalOutcome.Finished("已删除模块目录，重启后生效")
            else -> RemovalOutcome.Failed("模块目录已不存在")
        }
    }

    private suspend fun deleteLooseFiles(paths: List<String>, rootAvailable: Boolean): RemovalOutcome {
        val valid = paths.distinct().filter { isAllowedLooseFile(it) || isAllowedStorageFile(it) }
        if (valid.isEmpty()) return RemovalOutcome.Failed("文件路径未通过安全校验")
        val storagePaths = valid.filter { isAllowedStorageFile(it) }
        val rootPaths = valid.filterNot { isAllowedStorageFile(it) }
        val hasStorage = StorageScanner.hasStorageAccess(context)
        if (storagePaths.isNotEmpty() && !hasStorage && !rootAvailable) {
            return RemovalOutcome.RequestStorageAccess(storagePaths)
        }

        var removed = 0
        var failed = 0
        var rootNeeded = 0
        storagePaths.forEach { path ->
            when {
                hasStorage && runCatching { File(path).delete() }.getOrDefault(false) -> removed++
                hasStorage -> failed++
                rootAvailable -> {
                    val result = deleteWithRoot(path)
                    if (result == "REMOVED") removed++ else if (result == "FAILED") failed++
                }
                else -> failed++
            }
        }
        rootPaths.forEach { path ->
            if (rootAvailable) {
                val result = deleteWithRoot(path)
                if (result == "REMOVED") removed++ else if (result == "FAILED") failed++
            } else {
                rootNeeded++
            }
        }
        return when {
            failed > 0 || rootNeeded > 0 -> RemovalOutcome.Failed(
                buildString {
                    if (failed > 0) append("有 $failed 个文件删除失败")
                    if (rootNeeded > 0) {
                        if (isNotEmpty()) append("；")
                        append("有 $rootNeeded 个 Root 路径需要 Root 权限")
                    }
                },
            )
            removed > 0 -> RemovalOutcome.Finished("已删除 $removed 个文件")
            else -> RemovalOutcome.Failed("文件已不存在")
        }
    }

    /**
     * Deletes shared-storage files through a user-selected Storage Access
     * Framework tree. Works without root, ADB, or MANAGE_EXTERNAL_STORAGE.
     */
    fun deleteStorageWithDocumentTree(group: TargetGroup, treeUri: Uri): RemovalOutcome {
        val removal = group.removal ?: return RemovalOutcome.Failed("该项目没有可执行的清理操作")
        if (removal.kind != RemovalKind.DELETE_APK_FILE && removal.kind != RemovalKind.DELETE_FILE) {
            return RemovalOutcome.Failed("这个项目不支持文件夹授权删除")
        }
        val valid = removal.paths.distinct().filter { isAllowedStorageFile(it) }
        if (valid.isEmpty()) return RemovalOutcome.Failed("文件路径未通过安全校验")
        var removed = 0
        var failed = 0
        valid.forEach { path ->
            if (deleteDocument(context.contentResolver, treeUri, path)) removed++ else failed++
        }
        return when {
            removed == 0 && failed > 0 -> RemovalOutcome.Failed("无法删除：请选择包含该文件的文件夹（例如 Download）")
            failed > 0 -> RemovalOutcome.Failed("有 $failed 个文件删除失败")
            else -> RemovalOutcome.Finished("已删除 $removed 个文件")
        }
    }

    private fun deleteDocument(resolver: ContentResolver, treeUri: Uri, path: String): Boolean {
        return runCatching {
            val canonical = File(path).canonicalFile
            val root = Environment.getExternalStorageDirectory().canonicalFile
            if (!canonical.path.startsWith(root.path + File.separator)) return false
            val relative = canonical.path.removePrefix(root.path + File.separator)
            if (relative.isBlank() || relative.contains("..")) return false
            val documentId = "primary:$relative"
            val treeDocumentId = DocumentsContract.getTreeDocumentId(treeUri).trimEnd('/')
            val insideTree = treeDocumentId == "primary" || treeDocumentId == "primary:" ||
                documentId.startsWith(treeDocumentId + "/")
            if (!insideTree) return false
            val documentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, documentId)
            DocumentsContract.deleteDocument(resolver, documentUri)
        }.getOrDefault(false)
    }

    private suspend fun deleteStorageFiles(paths: List<String>, rootAvailable: Boolean): RemovalOutcome {
        val valid = paths.distinct().filter { isAllowedStorageFile(it) }
        if (valid.isEmpty()) return RemovalOutcome.Failed("APK 路径未通过安全校验")
        return deleteLooseFiles(valid, rootAvailable)
    }

    private suspend fun deleteWithRoot(path: String): String {
        val quoted = shellQuote(path)
        val result = RootShell.run(
            "if [ -f $quoted ] || [ -L $quoted ]; then rm -f -- $quoted && echo REMOVED || echo FAILED; else echo MISSING; fi",
            25_000,
        )
        return when {
            result.stdout.contains("REMOVED") -> "REMOVED"
            result.stdout.contains("FAILED") -> "FAILED"
            else -> "MISSING"
        }
    }

    private fun removeRecord(paths: List<String>): RemovalOutcome {
        val importRoot = File(context.cacheDir, "imported_apks").canonicalFile
        var removed = 0
        paths.forEach { raw ->
            val file = File(raw)
            val canonical = runCatching { file.canonicalFile }.getOrNull() ?: return@forEach
            if (canonical.path.startsWith(importRoot.path + File.separator) && canonical.isFile) {
                if (canonical.delete()) removed++
            }
        }
        return RemovalOutcome.Finished(if (removed > 0) "已移除记录和临时副本" else "已从结果列表移除")
    }

    private fun isSuccess(result: ShellResult): Boolean =
        result.startError == null && !result.timedOut && result.exitCode == 0

    private fun isAllowedModulePath(path: String): Boolean {
        if (path.contains("..") || path.contains('\n') || path.contains('\u0000')) return false
        val normalized = path.trimEnd('/')
        val bases = listOf(
            "/data/adb/modules",
            "/data/adb/modules_update",
            "/data/adb/ksu/modules",
            "/data/adb/ksu/modules_update",
            "/data/adb/ap/modules",
            "/data/adb/ap/modules_update",
        )
        return bases.any { base ->
            normalized.startsWith(base + "/") &&
                normalized.removePrefix(base + "/").let { rest -> rest.isNotBlank() && !rest.contains('/') }
        }
    }

    private fun isAllowedLooseFile(path: String): Boolean {
        if (path.contains("..") || path.contains('\n') || path.contains('\u0000')) return false
        return path.startsWith("/data/local/tmp/") ||
            path.startsWith("/data/adb/service.d/") ||
            path.startsWith("/data/adb/post-fs-data.d/")
    }

    private fun isAllowedStorageFile(path: String): Boolean {
        if (path.contains("..") || path.contains('\n') || path.contains('\u0000')) return false
        val root = runCatching { Environment.getExternalStorageDirectory().canonicalFile }.getOrNull() ?: return false
        val file = runCatching { File(path).canonicalFile }.getOrNull() ?: return false
        if (!file.path.startsWith(root.path + File.separator)) return false
        val lower = file.name.lowercase()
        return lower.endsWith(".apk") || lower.endsWith(".sh") || lower.endsWith(".rc") ||
            lower.endsWith(".so") || lower.endsWith(".ko") || lower.endsWith(".bin") ||
            lower.endsWith(".img") || lower.endsWith(".dex") || lower.endsWith(".jar") ||
            lower.endsWith(".elf")
    }

    private fun shellQuote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
