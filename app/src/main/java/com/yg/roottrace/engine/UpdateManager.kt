package com.yg.roottrace.engine

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

data class UpdateInfo(
    val versionCode: Long,
    val versionName: String,
    val apkUrl: String,
    val releaseUrl: String,
    val notes: String,
)

/**
 * Public update feed stored in the project's GitHub repository:
 * https://github.com/qaq77w/RootTrace
 * The app only reads update.json over HTTPS and compares versionCode.
 */
object UpdateManager {
    const val REPO_URL = "https://github.com/qaq77w/RootTrace"
    const val UPDATE_JSON_URL = "https://raw.githubusercontent.com/qaq77w/RootTrace/refs/heads/main/update.json"
    private const val UPDATE_JSON_MIRROR = "https://cdn.jsdelivr.net/gh/qaq77w/RootTrace@main/update.json"

    suspend fun fetchLatest(): UpdateInfo = withContext(Dispatchers.IO) {
        var lastError: Throwable? = null
        for (url in listOf(UPDATE_JSON_URL, UPDATE_JSON_MIRROR)) {
            try {
                return@withContext fetchFrom(url)
            } catch (error: Throwable) {
                lastError = error
            }
        }
        throw lastError ?: IOException("无法连接更新服务器")
    }

    private fun fetchFrom(url: String): UpdateInfo {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 8_000
            readTimeout = 8_000
            instanceFollowRedirects = true
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "RootTrace-UpdateChecker")
        }
        try {
            val code = connection.responseCode
            if (code !in 200..299) throw IOException("更新服务器返回 HTTP $code")
            val text = connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                val out = StringBuilder()
                val buffer = CharArray(4096)
                while (true) {
                    val read = reader.read(buffer)
                    if (read < 0) break
                    out.append(buffer, 0, read)
                    if (out.length > 128 * 1024) break
                }
                out.toString()
            }
            return parse(text)
        } finally {
            connection.disconnect()
        }
    }

    fun parse(text: String): UpdateInfo {
        val json = JSONObject(text)
        val versionCode = json.optLong("versionCode", -1L)
        val versionName = json.optString("versionName").trim()
        val apkUrl = json.optString("apkUrl").trim()
        val releaseUrl = json.optString("releaseUrl").trim().ifEmpty { "$REPO_URL/releases" }
        val notes = json.optString("notes").trim().take(600)
        if (versionCode <= 0L) throw IOException("update.json 缺少有效的 versionCode")
        if (versionName.isEmpty()) throw IOException("update.json 缺少 versionName")
        if (!apkUrl.startsWith("https://")) throw IOException("update.json 的 apkUrl 必须是 HTTPS")
        if (!releaseUrl.startsWith("https://")) throw IOException("releaseUrl 必须是 HTTPS")
        return UpdateInfo(versionCode, versionName, apkUrl, releaseUrl, notes)
    }

    fun currentVersionCode(context: Context): Long {
        val info = context.packageManager.getPackageInfo(context.packageName, 0)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong()
        }
    }

    fun currentVersionName(context: Context): String =
        runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName
        }.getOrNull() ?: "1.0.0"

    fun hasUpdate(context: Context, info: UpdateInfo): Boolean =
        info.versionCode > currentVersionCode(context)

    fun lastCheckedLabel(): String =
        java.text.SimpleDateFormat("HH:mm", java.util.Locale.CHINA).format(java.util.Date())
}
