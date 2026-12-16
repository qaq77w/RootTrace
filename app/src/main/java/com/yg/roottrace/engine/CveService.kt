package com.yg.roottrace.engine

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

data class CveInfo(
    val id: String,
    val title: String,
    val description: String,
    val url: String,
    val state: String,
) {
    /** Full official title when present, otherwise the official description. */
    val displayName: String
        get() = title.ifBlank { description }.ifBlank { "CVE 官方记录未提供名称" }
}

/**
 * Reads the public CVE Program record API. It is used only for CVE IDs already
 * found in scanned content, and results are cached locally.
 */
object CveService {
    const val API_BASE = "https://cveawg.mitre.org/api/cve/"
    private const val CACHE_NAME = "roottrace_cve_cache"
    private val idPattern = Regex("^CVE-\\d{4}-\\d{4,}$")

    suspend fun fetchInfo(context: Context, rawId: String): CveInfo? = withContext(Dispatchers.IO) {
        val id = rawId.uppercase()
        if (!idPattern.matches(id)) return@withContext null
        readCache(context, id)?.let { return@withContext it }
        val info = runCatching { fetchRemote(id, 5_000) }.getOrNull() ?: return@withContext null
        writeCache(context, info)
        info
    }

    private fun fetchRemote(id: String, timeoutMs: Int): CveInfo {
        val connection = (URL(API_BASE + id).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            instanceFollowRedirects = true
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "RootTrace/1.0 CVE check")
        }
        try {
            val code = connection.responseCode
            if (code !in 200..299) error("CVE API HTTP $code")
            val body = connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                val out = StringBuilder()
                val buffer = CharArray(4096)
                while (true) {
                    val read = reader.read(buffer)
                    if (read < 0) break
                    out.append(buffer, 0, read)
                    if (out.length > 512 * 1024) break
                }
                out.toString()
            }
            return parse(id, body)
        } finally {
            connection.disconnect()
        }
    }

    fun parse(id: String, body: String): CveInfo {
        val root = JSONObject(body)
        val cna = root.optJSONObject("containers")?.optJSONObject("cna")
        val metadata = root.optJSONObject("cveMetadata")
        val title = cna?.optString("title")?.trim().orEmpty()
        val description = pickDescription(cna?.optJSONArray("descriptions"))
        return CveInfo(
            id = id,
            title = title,
            description = description.take(4000),
            url = "https://www.cve.org/CVERecord?id=$id",
            state = metadata?.optString("state").orEmpty(),
        )
    }

    private fun pickDescription(items: JSONArray?): String {
        if (items == null) return ""
        var fallback = ""
        for (i in 0 until items.length()) {
            val item = items.optJSONObject(i) ?: continue
            val value = item.optString("value").trim()
            if (value.isEmpty()) continue
            if (item.optString("lang").startsWith("en", ignoreCase = true)) return value
            if (fallback.isEmpty()) fallback = value
        }
        return fallback
    }

    private fun readCache(context: Context, id: String): CveInfo? {
        val raw = context.getSharedPreferences(CACHE_NAME, Context.MODE_PRIVATE).getString(id, null) ?: return null
        return runCatching {
            val json = JSONObject(raw)
            CveInfo(
                id = id,
                title = json.optString("title"),
                description = json.optString("description"),
                url = json.optString("url"),
                state = json.optString("state"),
            )
        }.getOrNull()
    }

    private fun writeCache(context: Context, info: CveInfo) {
        val json = JSONObject()
            .put("title", info.title)
            .put("description", info.description)
            .put("url", info.url)
            .put("state", info.state)
            .toString()
        context.getSharedPreferences(CACHE_NAME, Context.MODE_PRIVATE).edit().putString(info.id, json).apply()
    }
}
