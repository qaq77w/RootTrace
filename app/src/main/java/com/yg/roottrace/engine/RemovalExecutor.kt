package com.yg.roottrace.engine

import android.content.Context
import android.os.Environment
import com.yg.roottrace.model.RemovalKind
import com.yg.roottrace.model.TargetGroup
import java.io.File

sealed interface RemovalOutcome {
    data class Finished(val message: String) : RemovalOutcome
    data class LaunchSystemUninstall(val packageName: String) : RemovalOutcome
    data class Failed(val message: String) : RemovalOutcome
}

class RemovalExecutor(private val context: Context) {
    private val packagePattern = Regex("""^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$""")

    suspend fun perform(group: TargetGroup, rootAvailable: Boolean): RemovalOutcome {
        val removal = group.removal ?: return RemovalOutcome.Failed("该项目没有可执行的清理操作")
        return when (removal.kind) {
            RemovalKind.UNINSTALL_APP -> uninstallApp(removal.packageName, rootAvailable)
            RemovalKind.DELETE_MODULE -> deleteModule(removal.paths, rootAvailable)
            RemovalKind.DELETE_FILE -> deleteLooseFiles(removal.paths, rootAvailable)
            RemovalKind.DELETE_APK_FILE -> deleteStorageFiles(removal.paths, rootAvailable)
            RemovalKind.REMOVE_RECORD -> removeRecord(removal.paths)
        }
    }

    private suspend fun uninstallApp(packageName: String?, rootAvailable: Boolean): RemovalOutcome {
        val pkg = packageName?.trim().orEmpty()
        if (!packagePattern.matches(pkg)) return RemovalOutcome.Failed("包名格式无效")
        if (!rootAvailable) return RemovalOutcome.LaunchSystemUninstall(pkg)

        val quoted = shellQuote(pkg)
        val first = RootShell.run("pm uninstall $quoted", 45_000)
        if (isSuccess(first) && first.stdout.contains("Success", ignoreCase = true)) {
            return RemovalOutcome.Finished("已卸载 $pkg")
        }
        // System apps and apps with residual data for other users usually need
        // the explicit per-user form. This still only removes the app itself.
        val second = RootShell.run("pm uninstall --user 0 $quoted", 45_000)
        if (isSuccess(second) && second.stdout.contains("Success", ignoreCase = true)) {
            return RemovalOutcome.Finished("已为当前用户卸载 $pkg")
        }
        if (second.timedOut || first.timedOut) return RemovalOutcome.Failed("卸载超时")
        val detail = (second.stdout + "\n" + second.stderr).trim().take(180)
        return RemovalOutcome.Failed("系统未完成卸载：${detail.ifEmpty { "pm 拒绝该操作" }}")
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
        if (!rootAvailable) return RemovalOutcome.Failed("删除这些文件需要 Root 权限")
        val valid = paths.distinct().filter { isAllowedLooseFile(it) || isAllowedStorageFile(it) }
        if (valid.isEmpty()) return RemovalOutcome.Failed("文件路径未通过安全校验")
        var removed = 0
        var failed = 0
        valid.forEach { path ->
            when {
                isAllowedStorageFile(path) -> {
                    if (StorageScanner.hasStorageAccess(context)) {
                        if (runCatching { File(path).delete() }.getOrDefault(false)) removed++ else failed++
                    } else if (rootAvailable) {
                        val result = deleteWithRoot(path)
                        if (result == "REMOVED") removed++ else if (result == "FAILED") failed++
                    } else {
                        failed++
                    }
                }
                rootAvailable -> {
                    val result = deleteWithRoot(path)
                    if (result == "REMOVED") removed++ else if (result == "FAILED") failed++
                }
                else -> failed++
            }
        }
        return if (failed > 0) {
            RemovalOutcome.Failed("有 $failed 个文件删除失败")
        } else if (removed > 0) {
            RemovalOutcome.Finished("已删除 $removed 个文件")
        } else {
            RemovalOutcome.Failed("文件已不存在")
        }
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
        return lower.endsWith(".apk") || lower.endsWith(".sh") || lower.endsWith(".rc")
    }

    private fun shellQuote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
