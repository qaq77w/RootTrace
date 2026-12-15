package com.yg.roottrace.ipc

import android.content.Context
import android.os.Process
import java.io.ByteArrayOutputStream
import java.util.concurrent.TimeUnit

/**
 * Runs inside Shizuku's UserService process with the ADB shell UID. Only
 * read-only scanning commands are sent here by the app.
 */
class AdbShellService(
    @Suppress("UNUSED_PARAMETER") context: Context,
) : IAdbShellService.Stub() {
    override fun getUid(): Int = Process.myUid()

    override fun runCommand(command: String): String {
        val uid = Process.myUid()
        if (uid != Process.SHELL_UID && uid != 0) {
            return "ERR\tunexpected_uid:$uid\n"
        }
        return try {
            val process = ProcessBuilder("sh", "-c", command)
                .redirectErrorStream(true)
                .start()
            process.outputStream.close()
            val output = ByteArrayOutputStream()
            val reader = Thread({
                try {
                    process.inputStream.use { input ->
                        val buffer = ByteArray(16 * 1024)
                        var total = 0
                        while (true) {
                            val read = input.read(buffer)
                            if (read < 0) break
                            if (total < MAX_OUTPUT_BYTES) {
                                val keep = minOf(read, MAX_OUTPUT_BYTES - total)
                                synchronized(output) { output.write(buffer, 0, keep) }
                                total += keep
                            }
                        }
                    }
                } catch (_: Throwable) {
                }
            }, "roottrace-adb-reader")
            reader.isDaemon = true
            reader.start()
            val finished = process.waitFor(28, TimeUnit.SECONDS)
            if (!finished) process.destroyForcibly()
            reader.join(1_500)
            synchronized(output) { output.toString(Charsets.UTF_8.name()) }
        } catch (error: Throwable) {
            "ERR\t${error.message?.replace('\n', ' ').orEmpty()}\n"
        }
    }

    private companion object {
        const val MAX_OUTPUT_BYTES = 768 * 1024
    }
}
