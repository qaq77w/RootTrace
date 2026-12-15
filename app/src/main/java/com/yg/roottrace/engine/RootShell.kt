package com.yg.roottrace.engine

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

data class ShellResult(
    val stdout: String,
    val stderr: String,
    val exitCode: Int,
    val timedOut: Boolean,
    val startError: String? = null,
) {
    val successful: Boolean
        get() = startError == null && !timedOut && exitCode == 0
}

/** Minimal root-shell bridge. It never retries and never escalates silently. */
object RootShell {
    suspend fun checkRoot(): Boolean = withContext(Dispatchers.IO) {
        val result = run("id -u", 25_000)
        result.startError == null && result.stdout.lineSequence().any { it.trim() == "0" }
    }

    suspend fun run(command: String, timeoutMs: Long): ShellResult = withContext(Dispatchers.IO) {
        execute(listOf("su", "-c", command), null, 256 * 1024, timeoutMs)
    }

    suspend fun runScript(script: String, timeoutMs: Long, maxCaptureBytes: Int = 16 * 1024 * 1024): ShellResult =
        withContext(Dispatchers.IO) {
            execute(listOf("su", "-c", "sh -s"), script.toByteArray(Charsets.UTF_8), maxCaptureBytes, timeoutMs)
        }


    private fun execute(
        command: List<String>,
        stdin: ByteArray?,
        maxCaptureBytes: Int,
        timeoutMs: Long = 30_000,
    ): ShellResult {
        val process = try {
            ProcessBuilder(command).start()
        } catch (error: Throwable) {
            return ShellResult("", error.message.orEmpty(), -1, false, error.message ?: "无法启动 su")
        }
        val pool = Executors.newFixedThreadPool(3)
        try {
            val stdoutFuture = pool.submit<String> { readLimited(process.inputStream.bufferedReader(), maxCaptureBytes) }
            val stderrFuture = pool.submit<String> { readLimited(process.errorStream.bufferedReader(), 128 * 1024) }
            val writerFuture = pool.submit {
                try {
                    process.outputStream.use { stream ->
                        if (stdin != null) stream.write(stdin)
                        stream.flush()
                    }
                } catch (_: Throwable) {
                    // The child may close stdin early; its exit code is still valid.
                }
            }
            val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            val timedOut = !finished
            if (timedOut) process.destroyForcibly()
            writerFuture.get(2, TimeUnit.SECONDS)
            val stdout = stdoutFuture.get(3, TimeUnit.SECONDS)
            val stderr = stderrFuture.get(3, TimeUnit.SECONDS)
            val exit = if (timedOut) -1 else runCatching { process.exitValue() }.getOrDefault(-1)
            return ShellResult(stdout, stderr, exit, timedOut)
        } catch (error: Throwable) {
            runCatching { process.destroyForcibly() }
            return ShellResult("", error.message.orEmpty(), -1, false, error.message ?: "Root 命令执行失败")
        } finally {
            pool.shutdownNow()
        }
    }

    private fun readLimited(reader: BufferedReader, maxBytes: Int): String {
        val out = StringBuilder()
        var stored = 0
        reader.use { input ->
            while (true) {
                val line = input.readLine() ?: break
                if (stored < maxBytes) {
                    val remaining = maxBytes - stored
                    val piece = if (line.length <= remaining) line else line.substring(0, remaining)
                    out.append(piece).append('\n')
                    stored += piece.length + 1
                }
            }
        }
        return out.toString()
    }
}
