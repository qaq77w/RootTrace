package com.yg.roottrace.engine

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Process
import com.yg.roottrace.ipc.AdbShellService
import com.yg.roottrace.ipc.IAdbShellService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume

enum class AdbStatus {
    NOT_INSTALLED,
    NOT_RUNNING,
    PERMISSION_REQUIRED,
    READY,
}

data class AdbShellResult(
    val output: String,
    val error: String? = null,
) {
    val ok: Boolean get() = error == null
}

object ShizukuBridge {
    const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
    const val STELLAR_PACKAGE = "roro.stellar.manager"

    fun status(context: Context): AdbStatus {
        val installed = listOf(SHIZUKU_PACKAGE, STELLAR_PACKAGE).any { pkg ->
            runCatching {
                context.packageManager.getPackageInfo(pkg, 0)
                true
            }.getOrDefault(false)
        }
        val binderAlive = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
        if (!binderAlive) return if (installed) AdbStatus.NOT_RUNNING else AdbStatus.NOT_INSTALLED
        val uid = runCatching { Shizuku.getUid() }.getOrDefault(-1)
        if (uid != Process.SHELL_UID && uid != 0) return AdbStatus.NOT_RUNNING
        return if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
            AdbStatus.READY
        } else {
            AdbStatus.PERMISSION_REQUIRED
        }
    }

    fun openManager(context: Context): Boolean {
        for (pkg in listOf(SHIZUKU_PACKAGE, STELLAR_PACKAGE)) {
            val intent = context.packageManager.getLaunchIntentForPackage(pkg) ?: continue
            intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
            if (runCatching { context.startActivity(intent) }.isSuccess) return true
        }
        return false
    }

    /**
     * Binds our UserService through Shizuku, runs the command as uid 2000, and
     * returns bounded stdout. Commands are bundled by AdbScanner into one call.
     */
    suspend fun run(context: Context, command: String): AdbShellResult =
        withContext(Dispatchers.Main.immediate) {
            if (status(context) != AdbStatus.READY) {
                return@withContext AdbShellResult("", "ADB 权限未就绪")
            }
            suspendCancellableCoroutine { continuation ->
                val args = Shizuku.UserServiceArgs(
                    ComponentName(context.packageName, AdbShellService::class.java.name),
                )
                    .daemon(false)
                    .processNameSuffix("adbscan")
                    .debuggable(false)
                    .version(3)
                val handler = Handler(Looper.getMainLooper())
                val done = AtomicBoolean(false)
                lateinit var connection: ServiceConnection
                lateinit var connectTimeout: Runnable
                var overallTimeout: Runnable? = null

                fun finish(result: AdbShellResult, unbind: Boolean) {
                    if (done.compareAndSet(false, true)) {
                        handler.removeCallbacks(connectTimeout)
                        overallTimeout?.let(handler::removeCallbacks)
                        if (unbind) runCatching { Shizuku.unbindUserService(args, connection, true) }
                        if (continuation.isActive) continuation.resume(result)
                    }
                }

                connectTimeout = Runnable {
                    finish(AdbShellResult("", "Shizuku UserService 连接超时"), true)
                }
                overallTimeout = Runnable {
                    finish(AdbShellResult("", "ADB Shell 命令超时"), true)
                }

                connection = object : ServiceConnection {
                    override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                        if (done.get()) return
                        Thread({
                            val result = runCatching {
                                val service = IAdbShellService.Stub.asInterface(binder)
                                val uid = service.uid
                                if (uid != Process.SHELL_UID && uid != 0) {
                                    error("UserService UID=$uid，不是 ADB shell")
                                }
                                val output = service.runCommand(command)
                                if (output.startsWith("ERR\t")) {
                                    AdbShellResult(output, output.removePrefix("ERR\t").trim())
                                } else {
                                    AdbShellResult(output)
                                }
                            }.getOrElse { error ->
                                AdbShellResult("", error.message ?: "ADB Shell 调用失败")
                            }
                            finish(result, true)
                        }, "roottrace-shizuku-command").start()
                    }

                    override fun onServiceDisconnected(name: ComponentName) {
                        finish(AdbShellResult("", "Shizuku UserService 已断开"), false)
                    }
                }
                continuation.invokeOnCancellation {
                    finish(AdbShellResult("", "ADB Shell 调用已取消"), true)
                }
                runCatching { Shizuku.bindUserService(args, connection) }
                    .onFailure { finish(AdbShellResult("", "无法绑定 Shizuku UserService: ${it.message}"), false) }
                handler.postDelayed(connectTimeout, 8_000)
                handler.postDelayed(overallTimeout, 40_000)
            }
        }
}
