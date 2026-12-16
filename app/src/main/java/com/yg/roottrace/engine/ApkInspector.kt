package com.yg.roottrace.engine

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import com.yg.roottrace.model.RawFinding
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Reads package identity, manifest metadata, permissions, and (optionally)
 * APK entries. Installed packages are scanned from their base APK.
 */
class ApkInspector {
    private data class CveFingerprint(
        val name: String,
        val packages: Set<String>,
        val nativeLibs: Set<String> = emptySet(),
        val cveIds: List<String>,
    )

    private val cveFingerprints = listOf(
        CveFingerprint(
            name = "DirtyFrag / DFRoot",
            packages = setOf("df.root"),
            nativeLibs = setOf("libdfroot.so"),
            cveIds = listOf("CVE-2026-43284"),
        ),
    )


    fun inspect(
        packageName: String,
        label: String,
        apk: File?,
        packageInfo: PackageInfo?,
        sourceLabel: String,
        cveDeepScan: Boolean = false,
    ): List<RawFinding> {
        val findings = mutableListOf<RawFinding>()
        fun add(rule: String, evidence: String, path: String? = null) {
            findings += RawFinding(rule, path ?: sourceLabel, evidence)
        }

        // Package identity is only used as a hint for deeper CVE scanning.
        // A normal app that merely supports "run as root" must not be reported
        // as a vulnerability tool without content evidence (CVE/exploit script).
        val lowerPackage = packageName.lowercase(Locale.ROOT)
        knownRootPackages[lowerPackage]?.let { name ->
            add("ROOT-APP-014", "Root 管理器: $name ($packageName)")
        }
        if (lowerPackage == "org.lsposed.manager") {
            add("LSP-MANAGER-007", "LSPosed 管理器 ($packageName)")
        }
        val identityExploitHint = knownExploitRootPackages.containsKey(lowerPackage) ||
            exploitRootLabelKeywords.any { label.contains(it, ignoreCase = true) }

        // Verified exploit fingerprints for CVE IDs that are not always written
        // as plain strings inside an APK. DirtyFrag-vr / DFRoot (df.root) is a
        // public CVE-2026-43284 exploit; some 1.16-vr builds only embed the
        // exploit module and never contain the literal CVE ID.
        val fingerprintFindings = mutableListOf<RawFinding>()
        val fingerprintCves = HashSet<String>()
        fun addFingerprint(findingsTarget: MutableList<RawFinding>, fp: CveFingerprint, path: String, evidence: String) {
            fp.cveIds.forEach { cveId ->
                if (fingerprintCves.add(cveId)) {
                    findingsTarget += RawFinding(
                        ruleId = "VULN-CVE-001",
                        path = path,
                        evidence = evidence,
                        cveId = cveId,
                    )
                }
            }
        }
        cveFingerprints.forEach { fp ->
            if (lowerPackage in fp.packages) {
                addFingerprint(
                    fingerprintFindings,
                    fp,
                    sourceLabel,
                    "已知漏洞利用程序指纹: ${fp.name} ($packageName) → ${fp.cveIds.joinToString(", ")}",
                )
            }
        }

        if (packageInfo != null) {
            val appFlags = packageInfo.applicationInfo?.flags ?: 0
            if (appFlags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
                add("PKG-DEBUG-007", "ApplicationInfo.FLAG_DEBUGGABLE")
                add("ACE-DEBUG-008", "应用开启 android:debuggable")
            }
            if (appFlags and ApplicationInfo.FLAG_TEST_ONLY != 0) {
                add("PKG-DEBUG-007", "ApplicationInfo.FLAG_TEST_ONLY")
            }
            packageInfo.applicationInfo?.metaData?.let { meta ->
                val xposedFlag = runCatching {
                    meta.getBoolean("xposedmodule") || meta.getString("xposedmodule") == "true"
                }.getOrElse { false }
                if (xposedFlag || meta.containsKey("xposedminversion") || meta.containsKey("xposeddescription")) {
                    add("LSP-META-001", "AndroidManifest 声明 xposedmodule / xposed 元数据")
                    add("PKG-LSP-001", "安装包声明 Xposed 模块元数据")
                }
                runCatching {
                    @Suppress("DEPRECATION")
                    val scope = meta.getStringArray("xposedscope")
                    if (!scope.isNullOrEmpty()) {
                        add("LSP-SCOPE-006", "Manifest 作用域: ${scope.take(12).joinToString(", ")}")
                    }
                }
            }
        }

        if (apk == null || !apk.isFile) {
            val existing = findings.filter { it.ruleId == "VULN-CVE-001" }.mapNotNull { it.cveId }.toSet()
            findings += fingerprintFindings.filter { it.cveId !in existing }
            return findings
        }
        val deepCve = cveDeepScan || identityExploitHint ||
            findings.any { it.ruleId == "VULN-ROOTEXP-002" } || fingerprintFindings.isNotEmpty()
        val apkPath = apk.absolutePath
        try {
            ZipFile(apk).use { zip ->
                var cveTextBudget = 256 * 1024
                var cveCoreBudget = 16 * 1024 * 1024
                var cveDeepBudget = 24 * 1024 * 1024
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val name = entry.name.replace('\\', '/')
                    val lower = name.lowercase(Locale.ROOT)

                    val baseName = lower.substringAfterLast('/')
                    cveFingerprints.forEach { fp ->
                        if (baseName in fp.nativeLibs) {
                            addFingerprint(
                                fingerprintFindings,
                                fp,
                                "$apkPath!/$name",
                                "漏洞利用原生库指纹: ${fp.name} ($name) → ${fp.cveIds.joinToString(", ")}",
                            )
                        }
                    }

                    // Entry names are cheap and catch module metadata and native
                    // hooking libraries without reading file bodies.
                    addAll(findings, ContentRules.scanPath(name, packageEntry = true), apkPath, name)


                    // A narrow script pass runs for every APK: only explicit
                    // Temp-Root tool names or a CVE paired with a root action
                    // qualify, plus commands that tear down an ACE process.
                    if ((lower.endsWith(".sh") || lower.endsWith(".rc")) && entry.size in 1..(192 * 1024)) {
                        val script = readEntry(zip, name, 192 * 1024)
                        if (script != null) {
                            addAll(
                                findings,
                                ContentRules.scanHighSignal(script, "$apkPath!/$name", inPackage = true, includeAce = true),
                                apkPath,
                                name,
                            )
                            addAll(
                                findings,
                                ContentRules.scanCveReferences(script, "$apkPath!/$name", inPackage = true),
                                apkPath,
                                name,
                            )
                        }
                    }

                    // Public CVE IDs are collected from small text assets for
                    // every APK, and from DEX/native/resources for identified
                    // exploit tools or explicitly selected APK files.
                    if (!lower.endsWith(".sh") && !lower.endsWith(".rc") &&
                        cveTextBudget > 0 && entry.size in 1..(64 * 1024) &&
                        isCveTextEntry(lower)
                    ) {
                        val text = readEntry(zip, name, minOf(entry.size.toLong(), cveTextBudget.toLong()).toInt())
                        if (text != null) {
                            cveTextBudget -= text.toByteArray(Charsets.UTF_8).size
                            addAll(
                                findings,
                                ContentRules.scanCveReferences(text, "$apkPath!/$name", inPackage = true),
                                apkPath,
                                name,
                            )
                        }
                    }
                    val isCoreCveEntry = lower.endsWith(".dex") || lower == "resources.arsc"
                    // DEX and resources.arsc are always scanned for CVE IDs,
                    // even for apps with a harmless-looking name. This avoids
                    // missing real CVE strings in an installed application.
                    if (isCoreCveEntry && cveCoreBudget > 0 && entry.size in 1..(12 * 1024 * 1024)) {
                        val allowed = minOf(entry.size.toLong(), cveCoreBudget.toLong()).toInt()
                        val bytes = readEntryBytes(zip, name, allowed)
                        if (bytes != null) {
                            cveCoreBudget -= bytes.size
                            addAll(
                                findings,
                                ContentRules.scanCveBlobBytes(bytes, "$apkPath!/$name", inPackage = true),
                                apkPath,
                                name,
                            )
                        }
                    }
                    // Exploit-likely and explicitly selected APKs get a wider
                    // pass across native libraries, assets and other entries.
                    if (deepCve && !isCoreCveEntry && cveDeepBudget > 0 &&
                        entry.size in 1..(8 * 1024 * 1024) &&
                        !lower.endsWith(".sh") && !lower.endsWith(".rc") &&
                        !(isCveTextEntry(lower) && entry.size <= 64 * 1024)
                    ) {
                        val allowed = minOf(entry.size.toLong(), cveDeepBudget.toLong()).toInt()
                        val bytes = readEntryBytes(zip, name, allowed)
                        if (bytes != null) {
                            cveDeepBudget -= bytes.size
                            addAll(
                                findings,
                                ContentRules.scanCveBlobBytes(bytes, "$apkPath!/$name", inPackage = true),
                                apkPath,
                                name,
                            )
                        }
                    }

                    if (lower == "meta-inf/xposed/module.prop" ||
                        lower == "meta-inf/xposed/java_init.list" ||
                        lower == "meta-inf/xposed/scope.list" ||
                        lower == "assets/xposed_init"
                    ) {
                        val text = readEntry(zip, name, 64 * 1024)
                        if (text != null) {
                            when {
                                lower.endsWith("module.prop") -> {
                                    val props = parseProps(text)
                                    val moduleName = props["name"] ?: props["id"] ?: "未命名 LSP 模块"
                                    val version = props["version"] ?: props["versionCode"] ?: "-"
                                    val author = props["author"]?.let { " / $it" }.orEmpty()
                                    val evidence = "LSP 模块: $moduleName v$version$author"
                                    findings += RawFinding("LSP-META-001", "$apkPath!/$name", evidence)
                                    findings += RawFinding("PKG-LSP-001", "$apkPath!/$name", evidence)
                                }
                                lower.endsWith("scope.list") -> {
                                    val scopes = text.lineSequence()
                                        .map { it.trim() }
                                        .filter { it.isNotEmpty() && !it.startsWith("#") }
                                        .take(24)
                                        .toList()
                                    if (scopes.isNotEmpty()) {
                                        findings += RawFinding(
                                            "LSP-SCOPE-006",
                                            "$apkPath!/$name",
                                            "作用域: ${scopes.take(12).joinToString(", ")}",
                                        )
                                    }
                                }
                                lower == "assets/xposed_init" -> {
                                    val classes = text.lineSequence()
                                        .map { it.trim() }
                                        .filter { it.isNotEmpty() }
                                        .take(4)
                                        .toList()
                                    findings += RawFinding(
                                        "LSP-INIT-002",
                                        "$apkPath!/$name",
                                        "Hook 入口: ${classes.joinToString(", ").ifEmpty { "xposed_init" }}",
                                    )
                                    findings += RawFinding("PKG-LSP-001", "$apkPath!/$name", "Xposed 模块入口清单")
                                }
                            }
                        }
                    }


                }

            }
        } catch (_: Throwable) {
            // A malformed or protected APK still yields identity findings.
        }
        val existingCves = findings.filter { it.ruleId == "VULN-CVE-001" }.mapNotNull { it.cveId }.toSet()
        findings += fingerprintFindings.filter { it.cveId !in existingCves }
        return findings
    }

    private fun addAll(
        out: MutableList<RawFinding>,
        extra: List<RawFinding>,
        apkPath: String,
        entryName: String,
    ) {
        extra.forEach { finding ->
            // Entry-based evidence is more useful with the APK location
            // attached, while package identity findings keep their own text.
            val alreadyLocated = finding.path.startsWith(apkPath) || finding.path == apkPath
            out += if (alreadyLocated) finding else finding.copy(
                path = "$apkPath!/$entryName",
                evidence = finding.evidence,
            )
        }
    }

    private fun isCveTextEntry(lowerName: String): Boolean {
        val ext = lowerName.substringAfterLast('.', "")
        return ext in setOf("txt", "json", "js", "prop", "conf", "cfg", "list", "py", "lua", "xml", "html", "md")
    }

    private fun readEntry(zip: ZipFile, name: String, maxBytes: Int): String? =
        try {
            zip.getInputStream(zip.getEntry(name)).use { stream ->
                readBounded(stream, maxBytes)?.toString(Charsets.UTF_8)
            }
        } catch (_: Throwable) {
            null
        }

    private fun readEntryBytes(zip: ZipFile, name: String, maxBytes: Int): ByteArray? =
        try {
            if (maxBytes <= 0) null else zip.getInputStream(zip.getEntry(name)).use { readBounded(it, maxBytes) }
        } catch (_: Throwable) {
            null
        }

    private fun readBounded(stream: InputStream, maxBytes: Int): ByteArray? {
        val out = ByteArrayOutputStream(minOf(maxBytes, 64 * 1024))
        val buffer = ByteArray(16 * 1024)
        var total = 0
        while (total < maxBytes) {
            val read = stream.read(buffer, 0, minOf(buffer.size, maxBytes - total))
            if (read < 0) break
            out.write(buffer, 0, read)
            total += read
        }
        return out.toByteArray()
    }

    private fun parseProps(text: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        text.lineSequence().forEach { line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) return@forEach
            val index = trimmed.indexOf('=')
            if (index > 0) {
                val key = trimmed.substring(0, index).trim().lowercase(Locale.ROOT)
                val value = trimmed.substring(index + 1).trim()
                if (key.isNotEmpty()) result[key] = value.take(160)
            }
        }
        return result
    }

    companion object {
        val knownRootPackages: Map<String, String> = mapOf(
            "com.topjohnwu.magisk" to "Magisk",
            "me.weishu.kernelsu" to "KernelSU",
            "me.weishu.kernelsu.pr" to "KernelSU Next",
            "com.sukisu.ultra" to "SukiSU Ultra",
            "com.sukisu.ultra.pr" to "SukiSU Ultra",
            "com.sukisu.nova" to "SukiSU Nova",
            "com.kowx712.supermanager" to "SuperManager",
            "me.bmax.apatch" to "APatch",
            "me.yuki.fina" to "FinaSU",
            "com.rifsxd.ksunext" to "KernelSU Next",
            "io.github.vvb2060.magisk" to "Magisk Alpha",
            "io.github.huskydg.magisk" to "Magisk Delta",
            "eu.chainfire.supersu" to "SuperSU",
            "com.noshufou.android.su" to "Superuser",
            "com.koushikdutta.superuser" to "Superuser",
            "com.devadvance.rootcloak2" to "RootCloak",
            "com.formyhm.hideroot" to "Hide Root",
        )

        val knownExploitRootPackages: Map<String, String> = mapOf(
            "com.kingroot.kinguser" to "KingRoot",
            "com.kingroot.kingo" to "KingoRoot",
            "com.kingo.root" to "KingoRoot",
            "com.geohot.towelroot" to "TowelRoot",
            "com.zachspong.temprootremovejb" to "Temporary Root",
            "com.zhiqupk.root.global" to "Root 提权工具",
            "com.qihoo.root" to "360 一键 ROOT",
            "com.mgyun.shua.root" to "刷机大师 ROOT 工具",
            "com.ting.root" to "KSuRoot 临时 Root 工具",
            "com.kai.exphub" to "KuiRoot 提权工具",
            "com.lmhcodes.nrfr.root" to "Nrfr Root 提权工具",
            "df.root" to "DirtyFrag 提权工具",
            "com.rootmyvivo" to "RootMyVivo Vivo 提权工具",
            "com.byyc.yciqroot.test" to "YcIQRootv2 Test 临时 Root 测试",
            "roro.stellar.yuehong" to "月虹提权助手",
            "org.lsposed.lsprivilege" to "LSPrivilege / GhostLock 提权工具",
        )

        private val exploitRootLabelKeywords = listOf(
            "一键root", "一键 root", "一键ROOT", "临时root", "临时 root", "临时ROOT",
            "免解锁root", "免解锁 root", "漏洞提权", "强root", "强 root",
            "KingRoot", "KingoRoot", "TowelRoot", "DirtyCow", "DirtyPipe", "完美root", "超级root",
            "KSuRoot", "KuiRoot", "Nrfr Root", "DirtyFrag", "RootMyVivo", "YcIQRoot",
            "月虹提权", "月红提权", "月虹Root", "提权助手", "GhostLock", "LSPrivilege",
        )

    }
}
