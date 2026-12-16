package com.yg.roottrace.model

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class ScanCategory(val label: String, val compact: String) {
    ACE("ACE 检测", "ACE"),
    ROOT("Root 环境", "Root"),
    CHEAT("漏洞检测", "漏洞"),
    LSP("LSP 模块", "LSP"),
    PACKAGE("安装包", "安装包"),
}

enum class Severity(val label: String, val rank: Int) {
    INFO("信息", 0),
    LOW("低风险", 1),
    MEDIUM("中风险", 2),
    HIGH("高风险", 3),
    CRITICAL("严重", 4),
}

enum class TargetKind(val label: String) {
    APP("应用"),
    MODULE("模块"),
    FILE("文件"),
    APK_ARCHIVE("APK"),
}

enum class RemovalKind {
    UNINSTALL_APP,
    DELETE_MODULE,
    DELETE_FILE,
    DELETE_APK_FILE,
    REMOVE_RECORD,
}

data class RuleDefinition(
    val id: String,
    val category: ScanCategory,
    val severity: Severity,
    val title: String,
    val description: String,
)

data class HitSnippet(
    val path: String,
    val line: Int? = null,
    val evidence: String,
    val removable: Boolean = false,
    val cveId: String? = null,
)

data class RuleMatch(
    val rule: RuleDefinition,
    val snippets: List<HitSnippet>,
)

data class Removal(
    val kind: RemovalKind,
    val label: String,
    val paths: List<String> = emptyList(),
    val packageName: String? = null,
    val note: String = "",
)

data class TargetGroup(
    val id: String,
    val title: String,
    val subtitle: String,
    val kind: TargetKind,
    val hits: List<RuleMatch>,
    val removal: Removal? = null,
    val packageName: String? = null,
    val path: String? = null,
    /** Optional display filter; hits stay available in the detail view. */
    val displayCategories: List<ScanCategory>? = null,
) {
    val categories: List<ScanCategory>
        get() = displayCategories ?: hits.map { it.rule.category }.distinct()

    val severity: Severity
        get() = hits.maxOfOrNull { it.rule.severity } ?: Severity.INFO

    val matchedRules: Int
        get() = hits.size

    val snippetCount: Int
        get() = hits.sumOf { it.snippets.size }
}

data class ScanOptions(
    val fullRootScan: Boolean = false,
    val includeSystemApps: Boolean = false,
)

data class ScanNotice(
    val text: String,
    val isWarning: Boolean = false,
)

data class ScanReport(
    val generatedAt: Long = System.currentTimeMillis(),
    val rootAvailable: Boolean = false,
    val options: ScanOptions = ScanOptions(),
    val durationMs: Long = 0,
    val scannedPackages: Int = 0,
    val scannedApkFiles: Int = 0,
    val scannedScripts: Int = 0,
    val scannedModules: Int = 0,
    val scannedFiles: Int = 0,
    val adbAvailable: Boolean = false,
    val targets: List<TargetGroup> = emptyList(),
    val notices: List<ScanNotice> = emptyList(),
) {
    val riskyGroups: Int
        get() = targets.count { it.severity.rank >= Severity.MEDIUM.rank }

    val highRiskGroups: Int
        get() = targets.count { it.severity.rank >= Severity.HIGH.rank }

    fun count(category: ScanCategory): Int =
        targets.count { group -> group.categories.contains(category) }

    fun generatedLabel(): String =
        SimpleDateFormat("MM-dd HH:mm", Locale.CHINA).format(Date(generatedAt))
}

/** Normalized raw finding produced by text, package, or root scanners. */
data class RawFinding(
    val ruleId: String,
    val path: String,
    val evidence: String,
    val line: Int? = null,
    val cveId: String? = null,
)

object Aggregation {
    /**
     * Merge findings by rule inside one target so a module with forty matching
     * scripts is still presented as one module with one entry per rule.
     */
    fun merge(
        findings: List<RawFinding>,
        removablePaths: Set<String> = emptySet(),
        maxSnippetsPerRule: Int = 8,
    ): List<RuleMatch> {
        val grouped = LinkedHashMap<String, MutableList<HitSnippet>>()
        val seen = HashSet<String>()
        findings.forEach { finding ->
            val cleanEvidence = finding.evidence
                .replace('\t', ' ')
                .trim()
                .take(240)
            val key = "${finding.ruleId}\u0000${finding.path}\u0000${finding.line}\u0000${finding.cveId}\u0000$cleanEvidence"
            if (!seen.add(key)) return@forEach
            val snippets = grouped.getOrPut(finding.ruleId) { mutableListOf() }
            val limit = if (finding.ruleId == "VULN-CVE-001") maxOf(maxSnippetsPerRule, 24) else maxSnippetsPerRule
            if (snippets.size < limit) {
                snippets += HitSnippet(
                    path = finding.path,
                    line = finding.line,
                    evidence = cleanEvidence.ifEmpty { "命中规则" },
                    removable = finding.path in removablePaths,
                    cveId = finding.cveId,
                )
            }
        }
        return grouped.mapNotNull { (ruleId, snippets) ->
            RuleCatalog.byId[ruleId]?.let { RuleMatch(it, snippets) }
        }.sortedWith(
            compareByDescending<RuleMatch> { it.rule.severity.rank }
                .thenByDescending { it.snippets.size }
                .thenBy { it.rule.id },
        )
    }
}

/** An app identified as a privilege-escalation tool is not a Root manager. */
fun List<RawFinding>.withoutRootForRootExploit(): List<RawFinding> {
    val isExploitTool = any { it.ruleId == "VULN-ROOTEXP-002" }
    if (!isExploitTool) return this
    return filterNot { RuleCatalog.byId[it.ruleId]?.category == ScanCategory.ROOT }
}

