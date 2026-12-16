package com.yg.roottrace.engine

import com.yg.roottrace.model.RawFinding
import java.util.Locale

/**
 * Aho-free, deliberately small content detector: every rule is a readable
 * regular expression plus cheap needles that skip irrelevant files.
 */
object ContentRules {
    private data class TextCheck(
        val primary: String,
        val extras: List<String> = emptyList(),
        val regex: Regex,
        val needles: List<String> = emptyList(),
        val scanBlob: Boolean = false,
    )

    private val ignoreCase = setOf(RegexOption.IGNORE_CASE)

    private val checks = listOf(
        TextCheck(
            primary = "LSP-CONFIG-005",
            regex = Regex("""(/data/adb/lspd|/data/misc/lspd|lspd\.db|lspd\.log|\blspd\b)""", ignoreCase),
            needles = listOf("lspd", "lsposed"),
        ),
        TextCheck(
            primary = "LSP-INIT-002",
            regex = Regex("""(\bxposed_init\b|java_init\.list|IXposedHook(?:InitZygote|LoadPackage|InitPackageResources))""", ignoreCase),
            needles = listOf("xposed", "java_init.list"),
        ),
        TextCheck(
            primary = "ACE-FRIDA-003",
            regex = Regex("""(frida[-_ ]?(server|gadget|agent)|libfrida|frida\.core|frida-linux|FRIDA_PORT|\bfrida\b)""", ignoreCase),
            needles = listOf("frida"),
        ),
        TextCheck(
            primary = "ACE-PROC-013",
            regex = Regex("""((kill(all)?\s+[^\n]*(ace|tersafe|tss|anti[-_ ]?cheat))|(force-stop\s+[^\n]*(ace|tersafe|tss|com\.tencent))|(\bpm\s+(uninstall|disable)[^\n]*(ace|tersafe|tss))|(rm\s+[^\n]*(libtersafe|libtsssdk|libace))|disable[^\n]*AntiCheatExpert)""", ignoreCase),
            needles = listOf("kill", "force-stop", "pm uninstall", "pm disable", "libtersafe", "libtsssdk", "libace", "anticheatexpert"),
            scanBlob = true,
        ),
        TextCheck(
            primary = "ROOT-SCRIPT-004",
            regex = Regex("""((^|[;&|]\s*)(su\s+(-c|--command|-s|sh)|/system/(x)?bin/su|/sbin/su|/su/bin/su)\b|magisk\s+su\b)""", ignoreCase),
            needles = listOf("su -c", "su --command", "su -s", "su sh", "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "magisk su"),
        ),
        TextCheck(
            primary = "ROOT-REMOUNT-005",
            regex = Regex("""(mount\s+[^\n]*(-o\s*[^\n]*(rw|remount)|--bind)|setenforce\s+0|chmod\s+(-R\s+)?(777|666)\b|chcon\s+[^\n]*u:object_r:(su|magisk))""", ignoreCase),
            needles = listOf("mount", "setenforce", "chmod", "chcon"),
        ),
        TextCheck(
            primary = "ROOT-PROP-006",
            regex = Regex("""(\bresetprop\b|magisk\s+--sqlite|magiskpolicy\b|\bksud\b|\bapd\b)""", ignoreCase),
            needles = listOf("resetprop", "magiskpolicy", "magisk --sqlite", "ksud", "apd "),
        ),
        TextCheck(
            primary = "ROOT-REMOTE-007",
            regex = Regex("""((curl|wget)\s+[^\n|;]+\|\s*(sh|bash|ash)|base64\s+(-d|--decode)[^\n|]*\|\s*(sh|bash)|eval\s+\$\((curl|wget)[^\n)]*\))""", ignoreCase),
            needles = listOf("curl", "wget", "base64"),
        ),
        TextCheck(
            primary = "ROOT-PERSIST-008",
            regex = Regex("""(install-recovery\.sh|/system/etc/init\.d|/data/adb/service\.d|/data/adb/post-fs-data\.d|on\s+(boot|early-boot|post-fs-data)\b)""", ignoreCase),
            needles = listOf("install-recovery.sh", "/system/etc/init.d", "/data/adb/service.d", "/data/adb/post-fs-data.d", "on boot", "on early-boot", "on post-fs-data"),
        ),
        TextCheck(
            primary = "ROOT-HIDE-009",
            regex = Regex("""(magiskhide|shamiko|\bdenylist\b|hide[^\n]{0,24}root|root[^\n]{0,24}hide|resetprop[^\n]*(ro\.debuggable|ro\.secure|ro\.boot|verifiedboot)|unshare\s+-m)""", ignoreCase),
            needles = listOf("magiskhide", "shamiko", "denylist", "hide", "resetprop", "unshare"),
        ),
        TextCheck(
            primary = "ROOT-DESTROY-010",
            regex = Regex("""(rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(--no-preserve-root\s+)?(/(\s|$)|/system/?(\s|$)|/data/?(\s|$)|/vendor/?(\s|$)|/sdcard/?(\s|$)|/storage/?(\s|$))|mkfs\.|format\s+(system|userdata)|dd\s+if=[^\n]*of=/dev/block)""", ignoreCase),
            needles = listOf("rm -", "mkfs", "format system", "format userdata", "dd if="),
        ),
    )

    private val packageExtras = mapOf(
        "LSP-INIT-002" to listOf("PKG-LSP-001"),
    )

    private data class PathRule(
        val regex: Regex,
        val rules: List<String>,
        val packageRules: List<String> = emptyList(),
        val basenameOnly: Boolean = true,
    )

    private val pathRules = listOf(
        PathRule(Regex("""^su$""", ignoreCase), listOf("ROOT-BIN-001")),
        PathRule(Regex("""^(magisk|magiskd|magiskinit|magiskpolicy|magisk32|magisk64|ksud|ksu|apd|apd64)$""", ignoreCase), listOf("ROOT-MGR-002")),
        PathRule(Regex("""^lib(kernelsu|ksud).*\.so$""", ignoreCase), listOf("ROOT-MGR-002")),
        PathRule(Regex("""^lib(lspd|lsposed|xposed).*\.so$""", ignoreCase), listOf("LSP-NATIVE-004"), listOf("PKG-HOOK-003")),
        PathRule(Regex("""(^|/)data/adb/lspd(/|$)""", ignoreCase), listOf("LSP-CONFIG-005"), basenameOnly = false),
        PathRule(Regex("""^(frida-server.*|frida-agent.*|libfrida-(gadget|agent).*\.so|frida-gadget.*)$""", ignoreCase), listOf("ACE-FRIDA-003"), listOf("PKG-FRIDA-002")),
        PathRule(Regex("""^(towelroot.*|kingroot.*|kingoroot.*|dirtycow.*|dirtypipe.*|dirty[_-]?pipe.*)$""", ignoreCase), listOf("VULN-ROOTEXP-002")),
        PathRule(Regex("""^libsubstrate.*\.so$""", ignoreCase), listOf("ACE-SUBSTRATE-021")),
        PathRule(Regex("""(^|/)data/data/(de\.robv\.android\.xposed\.installer|io\.va\.exposed|com\.saurik\.substrate)(/|$)""", ignoreCase), listOf("ACE-HOOKPKG-020"), basenameOnly = false),
        PathRule(Regex("""(^|/)(META-INF/xposed/.*)$""", ignoreCase), listOf("LSP-META-001"), listOf("PKG-LSP-001"), basenameOnly = false),
        PathRule(Regex("""(^|/)(assets/xposed_init)$""", ignoreCase), listOf("LSP-INIT-002"), listOf("PKG-LSP-001"), basenameOnly = false),
    )

    private val cveIdPattern = Regex("""\bCVE-\d{4}-\d{4,}\b""", ignoreCase)

    /** Extract distinct, normalized CVE IDs from arbitrary text. */
    fun extractCveIds(text: String, max: Int = 32): List<String> {
        if (!text.contains("CVE-", ignoreCase = true)) return emptyList()
        return cveIdPattern.findAll(text)
            .map { it.value.uppercase() }
            .distinct()
            .take(max)
            .toList()
    }

    /**
     * One finding per distinct CVE ID in a text file. The matching line is kept
     * as evidence; full official names are resolved later through CveService.
     */
    fun scanCveReferences(
        text: String,
        path: String,
        inPackage: Boolean = false,
        max: Int = 16,
    ): List<RawFinding> {
        if (!text.contains("CVE-", ignoreCase = true)) return emptyList()
        val findings = mutableListOf<RawFinding>()
        val seen = HashSet<String>()
        text.lineSequence().forEachIndexed { index, rawLine ->
            cveIdPattern.findAll(rawLine).forEach { match ->
                if (findings.size >= max) return findings
                val id = match.value.uppercase()
                if (seen.add(id)) {
                    findings += RawFinding(
                        ruleId = "VULN-CVE-001",
                        path = path,
                        evidence = "CVE 引用: $id · ${rawLine.trim().take(180)}",
                        line = index + 1,
                        cveId = id,
                    )
                }
            }
        }
        return findings
    }

    /** Binary/DEX variant: no meaningful line numbers, evidence around match. */
    fun scanCveBlob(
        text: String,
        path: String,
        inPackage: Boolean = false,
        max: Int = 24,
    ): List<RawFinding> {
        if (!text.contains("CVE-", ignoreCase = true)) return emptyList()
        val findings = mutableListOf<RawFinding>()
        val seen = HashSet<String>()
        cveIdPattern.findAll(text).forEach { match ->
            if (findings.size >= max) return findings
            val id = match.value.uppercase()
            if (seen.add(id)) {
                val from = (match.range.first - 28).coerceAtLeast(0)
                val to = (match.range.last + 44).coerceAtMost(text.length)
                val evidence = text.substring(from, to)
                    .map { ch -> if (ch.code in 32..126) ch else ' ' }
                    .joinToString("")
                    .replace(Regex("\\s+"), " ")
                    .trim()
                findings += RawFinding(
                    ruleId = "VULN-CVE-001",
                    path = path,
                    evidence = "CVE 引用 $id: $evidence",
                    cveId = id,
                )
            }
        }
        return findings
    }

    /** Binary variant that also understands UTF-16 CVE strings in resources. */
    fun scanCveBlobBytes(
        bytes: ByteArray,
        path: String,
        inPackage: Boolean = false,
        max: Int = 24,
    ): List<RawFinding> {
        val latin = String(bytes, Charsets.ISO_8859_1)
        val findings = scanCveBlob(latin, path, inPackage, max).toMutableList()
        if (latin.contains("C\u0000V\u0000E\u0000-\u0000")) {
            findings += scanCveBlob(String(bytes, Charsets.UTF_16LE), path, inPackage, max)
        }
        if (latin.contains("\u0000C\u0000V\u0000E\u0000-")) {
            findings += scanCveBlob(String(bytes, Charsets.UTF_16BE), path, inPackage, max)
        }
        return findings.distinctBy { it.cveId }.take(max)
    }

    fun scanText(
        text: String,
        path: String,
        inPackage: Boolean = false,
        maxHitsPerRule: Int = 3,
        includeAce: Boolean = true,
    ): List<RawFinding> {
        val findings = mutableListOf<RawFinding>()
        val perRule = HashMap<String, Int>()
        text.lineSequence().forEachIndexed { index, rawLine ->
            if (rawLine.isBlank() || rawLine.length > 1200) return@forEachIndexed
            val line = rawLine.trim()
            val lower = line.lowercase(Locale.ROOT)
            checks.forEach { check ->
                if (check.needles.isNotEmpty() && check.needles.none { lower.contains(it) }) return@forEach
                if (check.regex.containsMatchIn(line)) {
                    emit(findings, perRule, maxHitsPerRule, check, path, index + 1, line.take(240), inPackage, includeAce)
                }
            }
        }
        findings += scanCveReferences(text, path, inPackage)
        return findings
    }

    fun scanBlob(
        text: String,
        path: String,
        inPackage: Boolean,
        maxHitsPerRule: Int = 2,
        includeAce: Boolean = true,
    ): List<RawFinding> {
        val findings = mutableListOf<RawFinding>()
        val perRule = HashMap<String, Int>()
        val lower = text.lowercase(Locale.ROOT)
        checks.filter { it.scanBlob }.forEach { check ->
            if (check.needles.isNotEmpty() && check.needles.none { lower.contains(it) }) return@forEach
            val match = check.regex.find(text) ?: return@forEach
            val from = (match.range.first - 48).coerceAtLeast(0)
            val to = (match.range.last + 96).coerceAtMost(text.length)
            val evidence = text.substring(from, to)
                .map { ch -> if (ch.code in 32..126 || ch.code > 0x2E80) ch else ' ' }
                .joinToString("")
                .replace(Regex("\\s+"), " ")
                .trim()
            emit(findings, perRule, maxHitsPerRule, check, path, null, evidence, inPackage, includeAce)
        }
        return findings
    }

    private fun emit(
        findings: MutableList<RawFinding>,
        perRule: MutableMap<String, Int>,
        maxHitsPerRule: Int,
        check: TextCheck,
        path: String,
        line: Int?,
        evidence: String,
        inPackage: Boolean,
        includeAce: Boolean,
    ) {
        val rules = LinkedHashSet<String>()
        rules += check.primary
        rules += check.extras
        if (inPackage) rules += packageExtras[check.primary].orEmpty()
        rules.forEach { ruleId ->
            if (!includeAce && ruleId.startsWith("ACE-")) return@forEach
            val count = perRule[ruleId] ?: 0
            if (count < maxHitsPerRule) {
                findings += RawFinding(ruleId, path, evidence, line)
                perRule[ruleId] = count + 1
            }
        }
    }

    private val exploitToolRegex = Regex(
        """\b(towelroot|kingroot|kingoroot|dirtycow|dirtypipe|dirty[ _-]?pipe|dirty[ _-]?cow|oneclickroot)\b""",
        ignoreCase,
    )
    private val exploitCveRegex = Regex(
        """\bCVE-(2014-3153|2015-3636|2016-5195|2017-1000112|2017-6074|2019-2215|2020-0041|2021-22555|2022-0847|2022-2588|2023-0386|2023-35674|2024-0044)\b""",
        ignoreCase,
    )
    private val exploitRootActionRegex = Regex(
        """(\b(su|magisk|magiskpolicy|ksud|apd)\b|/system/(x)?bin/su|chmod\s+(?:0?[0-7]*[4-7][0-7]{3}|[4-7][0-7]{3})|setuid\s*\(\s*0\s*\)|setresuid|setenforce\s+0|mount\s+[^\n]*remount|/data/local/tmp|/system/bin/sh|pm\s+install)""",
        ignoreCase,
    )
    private val aceTamperRegex = Regex(
        """(([^\n]*\b(kill|killall)\b[^\n]*(ace|tersafe|tss|anti[-_ ]?cheat))|(force-stop[^\n]*(ace|tersafe|tss|com\.tencent))|(\bpm\s+(uninstall|disable)[^\n]*(ace|tersafe|tss))|(rm\s+[^\n]*(libtersafe|libtsssdk|libace))|disable[^\n]*AntiCheatExpert)""",
        ignoreCase,
    )

    /**
     * Narrow, high-signal script checks. A CVE id alone is not enough: it needs
     * a root action in the same file. Explicit Temp-Root tool names count alone.
     */
    fun scanHighSignal(
        text: String,
        path: String,
        inPackage: Boolean = false,
        includeAce: Boolean = true,
    ): List<RawFinding> {
        val findings = mutableListOf<RawFinding>()
        val codeLines = text.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .toList()
        if (codeLines.isEmpty()) return findings
        val code = codeLines.joinToString("\n")
        val toolLine = codeLines.firstOrNull { exploitToolRegex.containsMatchIn(it) }
        val cveLine = codeLines.firstOrNull {
            exploitCveRegex.containsMatchIn(it) && exploitRootActionRegex.containsMatchIn(code)
        }
        val exploitLine = toolLine ?: cveLine
        if (exploitLine != null) {
            findings += RawFinding("VULN-ROOTEXP-002", path, exploitLine.take(240))
        }
        if (includeAce) {
            aceTamperRegex.find(code)?.let { match ->
                val from = (match.range.first - 24).coerceAtLeast(0)
                val to = (match.range.last + 48).coerceAtMost(code.length)
                findings += RawFinding("ACE-PROC-013", path, code.substring(from, to).replace('\n', ' ').trim().take(240))
            }
        }
        return findings
    }

    /** Path-only checks. `packageEntry` means the path lives inside an APK/zip. */
    fun scanPath(
        path: String,
        packageEntry: Boolean = false,
        includeAce: Boolean = true,
    ): List<RawFinding> {
        val normalized = path.replace('\\', '/')
        val lower = normalized.lowercase(Locale.ROOT)
        val basename = lower.substringAfterLast('/')
        val results = mutableListOf<RawFinding>()
        pathRules.forEach { rule ->
            val subjectForMatch = if (rule.basenameOnly) basename else lower
            if (!rule.regex.containsMatchIn(subjectForMatch)) return@forEach
            val ids = LinkedHashSet<String>()
            ids += rule.rules
            if (packageEntry) ids += rule.packageRules
            ids.forEach { id ->
                results += RawFinding(id, path, if (packageEntry) "APK 条目: $normalized" else "路径: $normalized")
            }
        }
        if (packageEntry) {
            if (lower == "meta-inf/xposed/scope.list" || lower.endsWith("/meta-inf/xposed/scope.list")) {
                results += RawFinding("LSP-SCOPE-006", path, "APK 条目: $normalized")
            }
            if (lower == "meta-inf/xposed/java_init.list") {
                results += RawFinding("LSP-INIT-002", path, "APK 条目: $normalized")
            }
        }
        return if (includeAce) results else results.filterNot { it.ruleId.startsWith("ACE-") }
    }
}
