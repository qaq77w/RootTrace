package com.yg.roottrace.ui

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.yg.roottrace.engine.CveInfo
import com.yg.roottrace.engine.DetectorController
import com.yg.roottrace.model.HitSnippet
import com.yg.roottrace.model.RuleCatalog
import com.yg.roottrace.model.RuleMatch
import com.yg.roottrace.model.ScanCategory
import com.yg.roottrace.model.ScanReport
import com.yg.roottrace.model.Severity
import com.yg.roottrace.model.TargetGroup
import com.yg.roottrace.model.TargetKind
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text

@Composable
fun CategoryScreen(
    controller: DetectorController,
    category: ScanCategory,
    onBack: () -> Unit,
    onScanStorageApks: () -> Unit,
    onOpenTarget: (TargetGroup) -> Unit,
) {
    val state = controller.state
    val colors = traceColors()
    val report = state.report
    val categoryTargets = report?.targets?.filter { group ->
        group.hits.any { it.rule.category == category }
    }.orEmpty()
    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 12.dp, end = 12.dp, top = 14.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            RoundIconButton(
                icon = Icons.Rounded.ArrowBack,
                contentDescription = "返回检测首页",
                onClick = onBack,
                background = colors.surfaceAlt,
            )
            Spacer(Modifier.width(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = category.label,
                    color = colors.text,
                    fontSize = 24.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                )
                Text(
                    text = report?.let { "${categoryTargets.size} 项 · ${it.generatedLabel()}" } ?: "等待扫描",
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (category == ScanCategory.PACKAGE) {
                HeaderIconAction(
                    icon = Icons.Rounded.FolderOpen,
                    description = "扫描手机存储中的 APK",
                    onClick = onScanStorageApks,
                    enabled = !state.scanning,
                )
                Spacer(Modifier.width(8.dp))
            }
            HeaderIconAction(
                icon = Icons.Rounded.Refresh,
                description = "重新扫描",
                onClick = controller::startScan,
                enabled = !state.scanning && !state.rootChecking,
            )
        }
        if (report == null) {
            if (state.scanning) {
                ScanningPane(state.stage, state.progress)
            } else {
                EmptyState(
                    title = "还没有${category.label}结果",
                    body = if (category == ScanCategory.PACKAGE) {
                        "安装包分类只显示文件管理器中尚未安装的 APK；授权后扫描 Download、Documents 等目录。"
                    } else {
                        "点击开始检测后，命中的目标会直接列在这里。"
                    },
                    actionLabel = if (category == ScanCategory.PACKAGE && !state.storageAccess) "授权并扫描 APK" else "开始检测",
                    onAction = {
                        if (category == ScanCategory.PACKAGE && !state.storageAccess) {
                            onScanStorageApks()
                        } else {
                            controller.startScan()
                        }
                    },
                )
            }
            return@Column
        }
        if (state.scanning) {
            Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp)) {
                Text(text = state.stage, color = colors.accent, fontSize = 11.sp, maxLines = 1)
                Spacer(Modifier.height(5.dp))
                ThinProgress(progress = state.progress)
            }
        }
        CategorySummary(
            report = report,
            category = category,
            categoryTargets = categoryTargets,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
        )
        SearchBox(
            value = state.query,
            onValueChange = controller::setQuery,
            placeholder = "搜索名称、路径或规则编号",
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
        val groups = filteredGroups(report, state.query, category)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 20.dp, end = 20.dp, top = 2.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "命中项目",
                color = colors.text,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
            )
            Text(text = "${groups.size} 项", color = colors.textSecondary, fontSize = 11.sp)
        }
        if (groups.isEmpty()) {
            if (categoryTargets.isEmpty()) {
                EmptyState(
                    title = "暂无${category.label}命中",
                    body = if (category == ScanCategory.PACKAGE) {
                        "当前没有发现未安装的风险 APK；已安装应用的 APK 副本不会显示在这里。"
                    } else {
                        "本次扫描没有发现符合该分类规则的项目。"
                    },
                    actionLabel = if (category == ScanCategory.PACKAGE && !state.storageAccess) "授权并扫描 APK" else "重新扫描",
                    onAction = {
                        if (category == ScanCategory.PACKAGE && !state.storageAccess) {
                            onScanStorageApks()
                        } else {
                            controller.startScan()
                        }
                    },
                    modifier = Modifier.weight(1f),
                )
            } else {
                EmptyState(
                    title = "没有符合条件的结果",
                    body = "换一个关键词查看该分类下的命中项目。",
                    actionLabel = "清除搜索",
                    onAction = { controller.setQuery("") },
                    modifier = Modifier.weight(1f),
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(groups, key = { it.id }) { group ->
                    TargetCard(
                        group = group,
                        cveInfos = state.cveInfos,
                        cveLookupActive = state.cveLookupActive,
                        onClick = { onOpenTarget(group) },
                    )
                }
            }
        }
    }
}

@Composable
private fun CategorySummary(
    report: ScanReport,
    category: ScanCategory,
    categoryTargets: List<TargetGroup>,
    modifier: Modifier = Modifier,
) {
    val colors = traceColors()
    val ruleCount = categoryTargets.sumOf { group ->
        group.hits.count { it.rule.category == category }
    }
    val highRisk = categoryTargets.count { it.severity.rank >= Severity.HIGH.rank }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(colors.surface)
            .padding(horizontal = 14.dp, vertical = 12.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SummaryMetric("本类命中", categoryTargets.size.toString(), categoryColor(category, colors), Modifier.weight(1f))
            SummaryMetric("本类规则", ruleCount.toString(), colors.accent, Modifier.weight(1f))
            SummaryMetric("高风险项目", highRisk.toString(), colors.danger, Modifier.weight(1f))
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = when (category) {
                ScanCategory.PACKAGE -> "只统计未安装 APK · 已扫存储 APK ${report.scannedApkFiles} 个"
                ScanCategory.ROOT -> "Root 管理器与 Root 脚本 · 漏洞检测不在此列"
                else -> "${report.generatedLabel()} · 应用 ${report.scannedPackages} · 用时 ${"%.1f".format(report.durationMs / 1000.0)} 秒"
            },
            color = colors.textSecondary,
            fontSize = 10.5.sp,
            lineHeight = 15.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

private fun filteredGroups(report: ScanReport, query: String, category: ScanCategory?): List<TargetGroup> {
    val q = query.trim().lowercase()
    return report.targets.filter { group ->
        val categoryOk = category == null || group.hits.any { it.rule.category == category }
        if (!categoryOk) return@filter false
        if (q.isEmpty()) return@filter true
        group.title.lowercase().contains(q) ||
            group.subtitle.lowercase().contains(q) ||
            group.path?.lowercase()?.contains(q) == true ||
            group.packageName?.lowercase()?.contains(q) == true ||
            group.hits.any { match ->
                match.rule.id.lowercase().contains(q) ||
                    match.rule.title.lowercase().contains(q) ||
                    match.rule.description.lowercase().contains(q) ||
                    match.snippets.any { snippet ->
                        snippet.path.lowercase().contains(q) || snippet.evidence.lowercase().contains(q)
                    }
            }
    }
}

@Composable
private fun ReportSummary(report: ScanReport, modifier: Modifier = Modifier) {
    val colors = traceColors()
    val rules = report.targets.sumOf { it.matchedRules }
    val riskyApks = report.targets.count { group -> group.hits.any { it.rule.category == ScanCategory.PACKAGE } }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(colors.surface)
            .padding(horizontal = 14.dp, vertical = 12.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SummaryMetric("高危项目", report.highRiskGroups.toString(), colors.danger, Modifier.weight(1f))
            SummaryMetric("命中规则", rules.toString(), colors.accent, Modifier.weight(1f))
            SummaryMetric("风险 APK", riskyApks.toString(), colors.teal, Modifier.weight(1f))
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = "应用 ${report.scannedPackages} · APK 文件 ${report.scannedApkFiles} · 脚本 ${report.scannedScripts} · 模块 ${report.scannedModules} · " +
                when {
                    report.rootAvailable && report.adbAvailable -> "Root + ADB"
                    report.rootAvailable -> "Root"
                    report.adbAvailable -> "ADB"
                    else -> "免 Root"
                } +
                " · ${"%.1f".format(report.durationMs / 1000.0)} 秒",
            color = colors.textSecondary,
            fontSize = 10.5.sp,
            lineHeight = 15.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun SummaryMetric(label: String, value: String, color: Color, modifier: Modifier = Modifier) {
    val colors = traceColors()
    Column(modifier = modifier) {
        Text(text = value, color = color, fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Text(text = label, color = colors.textSecondary, fontSize = 10.sp, maxLines = 1)
    }
}

@Composable
private fun FilterChips(
    report: ScanReport,
    selected: ScanCategory?,
    onSelect: (ScanCategory?) -> Unit,
) {
    val colors = traceColors()
    val totalRules = report.targets.sumOf { it.matchedRules }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        FilterChip("全部", totalRules, selected == null, colors.accent, colors.accentSoft) { onSelect(null) }
        ScanCategory.entries.forEach { category ->
            val count = report.targets.filter { group -> group.hits.any { it.rule.category == category } }
                .sumOf { group -> group.hits.count { it.rule.category == category } }
            val fg = categoryColor(category, colors)
            FilterChip(category.label, count, selected == category, fg, categorySoftColor(category, colors)) {
                onSelect(if (selected == category) null else category)
            }
        }
    }
}

@Composable
private fun FilterChip(
    label: String,
    count: Int,
    selected: Boolean,
    fg: Color,
    selectedBackground: Color,
    onClick: () -> Unit,
) {
    val colors = traceColors()
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(if (selected) selectedBackground else colors.surface)
            .clickable(onClick = onClick)
            .padding(horizontal = 13.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            color = if (selected) fg else colors.textSecondary,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
        )
        Spacer(Modifier.width(5.dp))
        Text(
            text = count.toString(),
            color = if (selected) fg.copy(alpha = 0.8f) else colors.textTertiary,
            fontSize = 10.sp,
            fontWeight = FontWeight.Medium,
        )
    }
}

@Composable
fun TargetCard(
    group: TargetGroup,
    cveInfos: Map<String, CveInfo> = emptyMap(),
    cveLookupActive: Boolean = false,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = traceColors()
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(21.dp))
            .background(colors.surface)
            .clickable(onClick = onClick)
            .padding(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            TargetIcon(group = group, size = 46.dp)
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = group.title,
                    color = colors.text,
                    fontSize = 15.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    text = group.subtitle,
                    color = colors.textSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(6.dp))
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = "查看详情",
                tint = colors.textTertiary,
                modifier = Modifier.size(21.dp),
            )
        }
        Spacer(Modifier.height(10.dp))
        Row(
            modifier = Modifier.padding(start = 58.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            SeverityPill(group.severity)
            group.categories.take(2).forEach { category ->
                Spacer(Modifier.width(5.dp))
                Pill(
                    text = category.compact,
                    foreground = categoryColor(category, colors),
                    background = categorySoftColor(category, colors),
                )
            }
            Spacer(Modifier.weight(1f))
            Text(
                text = "${group.matchedRules} 条规则",
                color = colors.textSecondary,
                fontSize = 10.5.sp,
                maxLines = 1,
            )
        }
        Spacer(Modifier.height(8.dp))
        Row(
            modifier = Modifier
                .padding(start = 58.dp)
                .fillMaxWidth()
                .clip(RoundedCornerShape(10.dp))
                .background(colors.surfaceAlt)
                .padding(horizontal = 9.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = group.hits.take(2).joinToString(" · ") { it.rule.id } +
                    if (group.hits.size > 2) "  +${group.hits.size - 2}" else "",
                color = colors.textSecondary,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
        }
        val cveSnippets = group.hits
            .filter { it.rule.id == "VULN-CVE-001" }
            .flatMap { it.snippets }
            .filter { it.cveId != null }
        val firstCve = cveSnippets.firstOrNull()
        if (firstCve?.cveId != null) {
            Spacer(Modifier.height(8.dp))
            Column(
                modifier = Modifier
                    .padding(start = 58.dp)
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(colors.dangerSoft)
                    .padding(horizontal = 9.dp, vertical = 7.dp),
            ) {
                val info = cveInfos[firstCve.cveId]
                val name = info?.displayName ?: if (cveLookupActive) {
                    "正在联网读取 CVE 官方名称…"
                } else {
                    "CVE 官方名称尚未获取（联网后重试）"
                }
                Text(
                    text = "CVE 漏洞 · ${firstCve.cveId}",
                    color = colors.danger,
                    fontSize = 9.5.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = name + if (cveSnippets.mapNotNull { it.cveId }.distinct().size > 1) {
                        "（共 ${cveSnippets.mapNotNull { it.cveId }.distinct().size} 个 CVE）"
                    } else {
                        ""
                    },
                    color = colors.text,
                    fontSize = 11.sp,
                    lineHeight = 15.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
fun TargetIcon(group: TargetGroup, size: Dp, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val colors = traceColors()
    val packageName = group.packageName
    val image = remember(group.id) {
        if (group.kind == TargetKind.APP && packageName != null) {
            runCatching {
                val drawable = context.packageManager.getApplicationIcon(packageName)
                Bitmap.createBitmap(96, 96, Bitmap.Config.ARGB_8888).also { target ->
                    val canvas = Canvas(target)
                    drawable.setBounds(0, 0, 96, 96)
                    drawable.draw(canvas)
                }
            }.getOrNull()
        } else {
            null
        }
    }
    if (group.kind == TargetKind.APP && image != null) {
        Image(
            bitmap = image.asImageBitmap(),
            contentDescription = group.title,
            modifier = modifier
                .size(size)
                .clip(RoundedCornerShape(size * 0.3f)),
        )
    } else {
        val category = group.hits.firstOrNull()?.rule?.category ?: ScanCategory.PACKAGE
        CategoryBadge(category = category, size = size, modifier = modifier)
    }
}

@Composable
private fun ScanningPane(stage: String, progress: Float) {
    val colors = traceColors()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 30.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        CategoryBadge(category = ScanCategory.ACE, size = 68.dp)
        Spacer(Modifier.height(16.dp))
        Text(text = "正在扫描", color = colors.text, fontSize = 19.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(5.dp))
        Text(text = stage.ifEmpty { "准备中…" }, color = colors.textSecondary, fontSize = 12.sp)
        Spacer(Modifier.height(16.dp))
        ThinProgress(progress = progress, modifier = Modifier.fillMaxWidth(0.78f))
        Spacer(Modifier.height(7.dp))
        Text(text = "${(progress * 100).toInt().coerceIn(0, 100)}%", color = colors.textTertiary, fontSize = 10.sp)
    }
}

@Composable
fun TargetDetailDialog(
    group: TargetGroup,
    cveInfos: Map<String, CveInfo> = emptyMap(),
    cveLookupActive: Boolean = false,
    onDismiss: () -> Unit,
    onRemove: () -> Unit,
) {
    val colors = traceColors()
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .padding(14.dp),
            contentAlignment = Alignment.Center,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .fillMaxHeight(0.93f)
                    .clip(RoundedCornerShape(28.dp))
                    .background(colors.surface),
            ) {
                Row(
                    modifier = Modifier.padding(start = 18.dp, end = 12.dp, top = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    TargetIcon(group, size = 46.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = group.title,
                            color = colors.text,
                            fontSize = 18.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = group.subtitle,
                            color = colors.textSecondary,
                            fontSize = 11.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    RoundIconButton(
                        icon = Icons.Rounded.Close,
                        contentDescription = "关闭",
                        onClick = onDismiss,
                        background = colors.surfaceAlt,
                        modifier = Modifier.size(38.dp),
                    )
                }
                Spacer(Modifier.height(11.dp))
                Row(
                    modifier = Modifier.padding(horizontal = 18.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    SeverityPill(group.severity)
                    Spacer(Modifier.width(6.dp))
                    group.categories.forEach { category ->
                        Pill(
                            text = category.label,
                            foreground = categoryColor(category, colors),
                            background = categorySoftColor(category, colors),
                        )
                        Spacer(Modifier.width(5.dp))
                    }
                    Spacer(Modifier.weight(1f))
                    Text(
                        text = "${group.matchedRules} 条 · ${group.snippetCount} 处",
                        color = colors.textSecondary,
                        fontSize = 10.5.sp,
                        maxLines = 1,
                    )
                }
                Spacer(Modifier.height(10.dp))
                DividerLine()
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(group.hits, key = { it.rule.id }) { match ->
                        RuleCard(
                            match = match,
                            group = group,
                            cveInfos = cveInfos,
                            cveLookupActive = cveLookupActive,
                        )
                    }
                }
                if (group.removal != null) {
                    DividerLine()
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = group.removal.label,
                                color = colors.danger,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = group.removal.note,
                                color = colors.textSecondary,
                                fontSize = 10.5.sp,
                                maxLines = 2,
                                lineHeight = 14.sp,
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        PillButton(
                            text = group.removal.label,
                            onClick = onRemove,
                            container = colors.danger,
                            content = Color.White,
                            icon = Icons.Rounded.DeleteOutline,
                            fontSize = 12,
                        )
                    }
                } else {
                    OutlinePillButton(
                        text = "关闭",
                        onClick = onDismiss,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun RuleCard(
    match: RuleMatch,
    group: TargetGroup,
    cveInfos: Map<String, CveInfo>,
    cveLookupActive: Boolean,
) {
    val colors = traceColors()
    var expanded by remember(match.rule.id) { mutableStateOf(false) }
    val fg = categoryColor(match.rule.category, colors)
    val visible = if (expanded) match.snippets else match.snippets.take(2)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(17.dp))
            .background(colors.surfaceAlt)
            .padding(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Pill(
                text = match.rule.id,
                foreground = fg,
                background = categorySoftColor(match.rule.category, colors),
                fontSize = 10,
            )
            Spacer(Modifier.width(6.dp))
            SeverityPill(match.rule.severity)
            Spacer(Modifier.weight(1f))
            Text(
                text = "${match.snippets.size} 处",
                color = colors.textTertiary,
                fontSize = 10.sp,
            )
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = match.rule.title,
            color = colors.text,
            fontSize = 14.5.sp,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = match.rule.description,
            color = colors.textSecondary,
            fontSize = 11.5.sp,
            lineHeight = 16.sp,
        )
        Spacer(Modifier.height(9.dp))
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            visible.forEachIndexed { index, snippet ->
                SnippetBox(
                    snippet = snippet,
                    showPath = true,
                    cveInfos = cveInfos,
                    cveLookupActive = cveLookupActive,
                )
                if (!expanded && index == visible.lastIndex && match.snippets.size > visible.size) {
                    Text(
                        text = "还有 ${match.snippets.size - visible.size} 处命中",
                        color = colors.textTertiary,
                        fontSize = 10.5.sp,
                        modifier = Modifier.padding(start = 2.dp),
                    )
                }
            }
        }
        if (match.snippets.size > 2) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = if (expanded) "收起证据" else "展开全部 ${match.snippets.size} 处证据",
                color = colors.accent,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Medium,
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .clickable { expanded = !expanded }
                    .padding(horizontal = 4.dp, vertical = 5.dp),
            )
        }
    }
}

@Composable
private fun SnippetBox(
    snippet: HitSnippet,
    showPath: Boolean,
    cveInfos: Map<String, CveInfo>,
    cveLookupActive: Boolean,
) {
    val colors = traceColors()
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(11.dp))
            .background(colors.surface)
            .padding(horizontal = 10.dp, vertical = 8.dp),
    ) {
        if (showPath) {
            val line = snippet.line?.let { ":$it" }.orEmpty()
            Text(
                text = snippet.path + line,
                color = colors.accentDeep,
                fontSize = 9.5.sp,
                fontFamily = FontFamily.Monospace,
                lineHeight = 13.sp,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(4.dp))
        }
        Text(
            text = snippet.evidence,
            color = colors.textSecondary,
            fontSize = 10.5.sp,
            fontFamily = FontFamily.Monospace,
            lineHeight = 15.sp,
            maxLines = 4,
            overflow = TextOverflow.Ellipsis,
        )
        snippet.cveId?.let { cveId ->
            val info = cveInfos[cveId]
            Spacer(Modifier.height(7.dp))
            DividerLine()
            Spacer(Modifier.height(6.dp))
            Text(
                text = "CVE 官方漏洞名称",
                color = colors.danger,
                fontSize = 9.5.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = info?.displayName ?: if (cveLookupActive) {
                    "正在联网读取 CVE 官方记录…"
                } else {
                    "未能从 CVE 官方记录获取名称，联网后可重新扫描"
                },
                color = colors.text,
                fontSize = 12.sp,
                lineHeight = 17.sp,
                fontWeight = FontWeight.Medium,
            )
            if (info != null && info.title.isNotBlank() && info.description.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "官方描述：${info.description}",
                    color = colors.textSecondary,
                    fontSize = 10.5.sp,
                    lineHeight = 15.sp,
                    maxLines = 4,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
fun RemoveConfirmDialog(
    group: TargetGroup,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    val colors = traceColors()
    val removal = group.removal ?: return
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .padding(20.dp),
            contentAlignment = Alignment.Center,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(26.dp))
                    .background(colors.surface)
                    .padding(20.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(46.dp)
                        .clip(RoundedCornerShape(15.dp))
                        .background(colors.dangerSoft),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteOutline,
                        contentDescription = null,
                        tint = colors.danger,
                        modifier = Modifier.size(23.dp),
                    )
                }
                Spacer(Modifier.height(14.dp))
                Text(
                    text = "${removal.label} · ${group.title}",
                    color = colors.text,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = removal.note + "。",
                    color = colors.textSecondary,
                    fontSize = 12.5.sp,
                    lineHeight = 18.sp,
                )
                Spacer(Modifier.height(10.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(13.dp))
                        .background(colors.surfaceAlt)
                        .padding(11.dp),
                ) {
                    Text(
                        text = group.subtitle,
                        color = colors.text,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 3,
                        overflow = TextOverflow.Ellipsis,
                    )
                    group.path?.let { path ->
                        Spacer(Modifier.height(3.dp))
                        Text(
                            text = path,
                            color = colors.textSecondary,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                Spacer(Modifier.height(9.dp))
                Text(
                    text = if (removal.kind == com.yg.roottrace.model.RemovalKind.REMOVE_RECORD) {
                        "只影响当前结果和内部临时文件，原始 APK 保持不变。"
                    } else {
                        "此操作不可撤销，请先确认目标。"
                    },
                    color = colors.danger,
                    fontSize = 11.sp,
                    lineHeight = 16.sp,
                )
                Spacer(Modifier.height(16.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinePillButton(
                        text = "取消",
                        onClick = onDismiss,
                        modifier = Modifier.weight(1f),
                        content = colors.textSecondary,
                    )
                    PillButton(
                        text = removal.label,
                        onClick = onConfirm,
                        modifier = Modifier.weight(1f),
                        container = colors.danger,
                        content = Color.White,
                        fontSize = 13,
                    )
                }
            }
        }
    }
}

/** Keeps the rule library inspectable without exposing implementation files. */
@Composable
fun RuleLibraryDialog(onDismiss: () -> Unit) {
    val colors = traceColors()
    val rules = RuleCatalog.all
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .padding(14.dp),
            contentAlignment = Alignment.Center,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .fillMaxHeight(0.93f)
                    .clip(RoundedCornerShape(28.dp))
                    .background(colors.surface),
            ) {
                Row(
                    modifier = Modifier.padding(start = 20.dp, end = 12.dp, top = 18.dp, bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(text = "规则库", color = colors.text, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "${rules.size} 条本地规则 · 按编号可追溯",
                            color = colors.textSecondary,
                            fontSize = 11.5.sp,
                        )
                    }
                    RoundIconButton(
                        icon = Icons.Rounded.Close,
                        contentDescription = "关闭",
                        onClick = onDismiss,
                        background = colors.surfaceAlt,
                        modifier = Modifier.size(38.dp),
                    )
                }
                DividerLine()
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    ScanCategory.entries.forEach { category ->
                        item(key = "header-${category.name}") {
                            Row(
                                modifier = Modifier.padding(top = 8.dp, bottom = 2.dp, start = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                CategoryBadge(category, size = 28.dp)
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = category.label,
                                    color = colors.text,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = "${rules.count { it.category == category }} 条",
                                    color = colors.textTertiary,
                                    fontSize = 10.5.sp,
                                )
                            }
                        }
                        items(rules.filter { it.category == category }, key = { it.id }) { rule ->
                            RuleLibraryRow(rule)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RuleLibraryRow(rule: com.yg.roottrace.model.RuleDefinition) {
    val colors = traceColors()
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(colors.surfaceAlt)
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = rule.id,
                color = categoryColor(rule.category, colors),
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Medium,
            )
            Spacer(Modifier.width(6.dp))
            SeverityPill(rule.severity)
        }
        Spacer(Modifier.height(5.dp))
        Text(text = rule.title, color = colors.text, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        Text(
            text = rule.description,
            color = colors.textSecondary,
            fontSize = 11.sp,
            lineHeight = 15.sp,
        )
    }
}
