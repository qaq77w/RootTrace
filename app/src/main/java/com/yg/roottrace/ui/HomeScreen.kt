package com.yg.roottrace.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.yg.roottrace.engine.AdbStatus
import com.yg.roottrace.engine.DetectorController
import com.yg.roottrace.engine.DetectorState
import com.yg.roottrace.model.ScanCategory
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text

@Composable
fun HomeScreen(controller: DetectorController, onPickApk: () -> Unit, onScanStorageApks: () -> Unit) {
    val state = controller.state
    val colors = traceColors()
    val report = state.report
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 0.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            PageHeader(
                title = "根迹扫描",
                subtitle = "ROOTTRACE · 本地环境检测",
                modifier = Modifier.padding(horizontal = 0.dp),
            )
        }
        item {
            HeroCard(state = state, onScan = controller::startScan, onRootClick = {
                controller.refreshRoot(userRequested = true)
            })
        }
        if (report != null) {
            item { ReportSnapshot(report) }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(11.dp)) {
                Text(
                    text = "检测范围",
                    color = colors.text,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(start = 4.dp, top = 2.dp, bottom = 2.dp),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    CategoryTile(
                        category = ScanCategory.ACE,
                        count = report?.count(ScanCategory.ACE),
                        hint = "应用内容 / 环境检测",
                        modifier = Modifier.weight(1f),
                        onClick = { openCategory(controller, state, ScanCategory.ACE) },
                    )
                    CategoryTile(
                        category = ScanCategory.ROOT,
                        count = report?.count(ScanCategory.ROOT),
                        hint = "su / KSU / Root 脚本",
                        modifier = Modifier.weight(1f),
                        onClick = { openCategory(controller, state, ScanCategory.ROOT) },
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    CategoryTile(
                        category = ScanCategory.CHEAT,
                        count = report?.count(ScanCategory.CHEAT),
                        hint = "CVE 漏洞 / 利用漏洞工具",
                        modifier = Modifier.weight(1f),
                        onClick = { openCategory(controller, state, ScanCategory.CHEAT) },
                    )
                    CategoryTile(
                        category = ScanCategory.LSP,
                        count = report?.count(ScanCategory.LSP),
                        hint = "Xposed / LSPosed 模块",
                        modifier = Modifier.weight(1f),
                        onClick = { openCategory(controller, state, ScanCategory.LSP) },
                    )
                }
                CategoryTile(
                    category = ScanCategory.PACKAGE,
                    count = report?.count(ScanCategory.PACKAGE),
                    hint = "存储中的风险 APK 安装包",
                    modifier = Modifier.fillMaxWidth(),
                    wide = true,
                    onClick = {
                        when {
                            !state.storageAccess -> onScanStorageApks()
                            report == null -> {
                                controller.openCategory(ScanCategory.PACKAGE)
                                controller.startScan()
                            }
                            else -> controller.openCategory(ScanCategory.PACKAGE)
                        }
                    },
                )
            }
        }
        item {
            RootAccessCard(state, onRequest = { controller.refreshRoot(userRequested = true) })
        }
        item {
            StorageAccessCard(state, onScan = onScanStorageApks)
        }
        item {
            AdbAccessCard(state, onRequest = controller::requestAdbAccess)
        }
        item {
            InfoCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(42.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(colors.tealSoft),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.FolderOpen,
                            contentDescription = null,
                            tint = colors.teal,
                            modifier = Modifier.size(22.dp),
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(text = "选择 APK 文件扫描", color = colors.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(text = "通过系统文件选择器打开任意 APK，结构化检查后再决定是否安装", color = colors.textSecondary, fontSize = 11.5.sp, lineHeight = 16.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    OutlinePillButton(
                        text = "选择",
                        onClick = onPickApk,
                        enabled = !state.scanning,
                    )
                }
            }
        }
        item {
            InfoCard(background = colors.surface.copy(alpha = 0.72f)) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(text = "扫描说明", color = colors.text, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                    ExplainRow("按检测域归类", "ACE 只显示 ACE/Hook 检测内容；KSU、FinaSU 等 Root 管理器归 Root 环境，CVE 与漏洞利用工具归“漏洞检测”。")
                    ExplainRow("安装包单独统计", "普通已安装应用与手机存储里的 APK 文件分开；APK 文件可单独归类并删除。")
                    ExplainRow("模块本体聚合", "同一模块里的脚本命中统一归到模块本体，同时显示命中的规则编号。")
                    ExplainRow("扫描只在本机运行", "扫描结果不上传；联网只用于在“关于”中检查更新和下载仓库 APK。Root 扫描经过 su，存储 APK 扫描使用“所有文件访问”，ADB 模式使用 Shizuku。")
                }
            }
        }
    }
}

private fun openCategory(controller: DetectorController, state: DetectorState, category: ScanCategory) {
    if (state.report == null) {
        controller.openCategory(category)
        controller.startScan()
    } else {
        controller.openCategory(category)
    }
}

@Composable
private fun StorageAccessCard(state: DetectorState, onScan: () -> Unit) {
    val colors = traceColors()
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(colors.tealSoft),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.FolderOpen,
                    contentDescription = null,
                    tint = colors.teal,
                    modifier = Modifier.size(21.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(text = "手机里的 APK 安装包", color = colors.text, fontSize = 14.5.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (state.storageAccess) {
                        "已授权；扫描 Download、Documents 等目录中的 APK 与脚本"
                    } else {
                        "发现存储里的风险 APK，与普通已安装应用分开统计"
                    },
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                )
            }
            Spacer(Modifier.width(8.dp))
            OutlinePillButton(
                text = if (state.storageAccess) "扫描" else "授权",
                onClick = onScan,
                enabled = !state.scanning,
                content = colors.teal,
            )
        }
    }
}

@Composable
private fun AdbAccessCard(state: DetectorState, onRequest: () -> Unit) {
    val colors = traceColors()
    val ready = state.adbStatus == AdbStatus.READY
    val title = when (state.adbStatus) {
        AdbStatus.READY -> "本地 ADB 权限检测已就绪"
        AdbStatus.PERMISSION_REQUIRED -> "本地 ADB 权限检测需要授权"
        AdbStatus.NOT_RUNNING -> "ADB 管理器服务未运行"
        AdbStatus.NOT_INSTALLED -> "未安装 Shizuku / Stellar"
    }
    val subtitle = when (state.adbStatus) {
        AdbStatus.READY -> "扫描时自动用 ADB Shell 检查进程、系统属性和 /data/local/tmp"
        AdbStatus.PERMISSION_REQUIRED -> "ADB 管理器已运行，授权后可读取 ADB Shell 可见的检测项"
        AdbStatus.NOT_RUNNING -> "在 Shizuku / Stellar 中启动服务后返回，再请求 ADB 权限"
        AdbStatus.NOT_INSTALLED -> "通过 Shizuku / Stellar 获取本地 ADB 权限，不需要 Root"
    }
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(if (ready) colors.accentSoft else colors.surfaceAlt),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.LockOpen,
                    contentDescription = null,
                    tint = if (ready) colors.accent else colors.textSecondary,
                    modifier = Modifier.size(21.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(text = title, color = colors.text, fontSize = 14.5.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(2.dp))
                Text(text = subtitle, color = colors.textSecondary, fontSize = 11.5.sp, lineHeight = 16.sp)
            }
            Spacer(Modifier.width(8.dp))
            OutlinePillButton(
                text = if (ready) "就绪" else "开启",
                onClick = onRequest,
                enabled = !state.scanning,
                content = if (ready) colors.accent else colors.textSecondary,
            )
        }
    }
}

@Composable
private fun ExplainRow(title: String, body: String) {
    val colors = traceColors()
    Row(verticalAlignment = Alignment.Top) {
        Box(
            modifier = Modifier
                .padding(top = 6.dp)
                .size(5.dp)
                .clip(CircleShape)
                .background(colors.accent),
        )
        Spacer(Modifier.width(9.dp))
        Column {
            Text(text = title, color = colors.text, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
            Text(text = body, color = colors.textSecondary, fontSize = 11.5.sp, lineHeight = 16.sp)
        }
    }
}

@Composable
private fun HeroCard(state: DetectorState, onScan: () -> Unit, onRootClick: () -> Unit) {
    val colors = traceColors()
    val report = state.report
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(28.dp))
            .background(HeroGradient(colors))
            .padding(18.dp),
    ) {
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(Color.White.copy(alpha = 0.16f)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                    Spacer(Modifier.width(9.dp))
                    Column {
                        Text(text = "ROOTTRACE", color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        Text(
                            text = "本地规则引擎",
                            color = Color.White.copy(alpha = 0.72f),
                            fontSize = 10.sp,
                        )
                    }
                }
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(Color.White.copy(alpha = 0.18f))
                        .clickable(enabled = !state.scanning && !state.rootChecking, onClick = onRootClick)
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(
                                when {
                                    state.rootChecking -> Color.White.copy(alpha = 0.6f)
                                    state.rootAvailable -> Color(0xFF9AF0B5)
                                    else -> Color(0xFFFFD37A)
                                },
                            ),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = when {
                            state.rootChecking -> "检测 Root"
                            state.rootAvailable -> "Root 已授权"
                            else -> "Root 未授权"
                        },
                        color = Color.White,
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
            Spacer(Modifier.height(22.dp))
            Text(
                text = if (report == null) "一次看清五类风险" else if (report.highRiskGroups > 0) "发现 ${report.highRiskGroups} 个高风险项目" else "本次扫描未见高风险项目",
                color = Color.White,
                fontSize = 23.sp,
                fontWeight = FontWeight.Bold,
            )
            Spacer(Modifier.height(5.dp))
            Text(
                text = when {
                    state.scanning -> state.stage.ifEmpty { "正在扫描…" }
                    report == null -> "ACE 检测 · Root 环境 · 漏洞检测 · LSP 模块 · 安装包"
                    else -> "${report.generatedLabel()} · ${report.targets.size} 个项目 · 应用 ${report.scannedPackages} · 风险 APK ${report.count(ScanCategory.PACKAGE)}"
                },
                color = Color.White.copy(alpha = 0.82f),
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
            if (state.scanning) {
                Spacer(Modifier.height(16.dp))
                ThinProgress(
                    progress = state.progress,
                    track = Color.White.copy(alpha = 0.22f),
                    fill = Color.White,
                )
            }
            Spacer(Modifier.height(18.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                PillButton(
                    text = when {
                        state.scanning -> "扫描中…"
                        report == null -> "开始检测"
                        else -> "重新扫描"
                    },
                    onClick = onScan,
                    enabled = !state.scanning && !state.rootChecking,
                    container = Color.White,
                    content = colors.heroStart,
                    icon = Icons.Rounded.Shield,
                    fontSize = 14,
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = when {
                        state.scanning -> "${(state.progress * 100).toInt().coerceIn(0, 100)}%"
                        state.rootAvailable -> "Root 深度扫描已启用"
                        else -> "未授权 Root 时自动跳过 /data/adb"
                    },
                    color = Color.White.copy(alpha = 0.78f),
                    fontSize = 10.5.sp,
                    lineHeight = 14.sp,
                    maxLines = 2,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun ReportSnapshot(report: com.yg.roottrace.model.ScanReport) {
    val colors = traceColors()
    val rules = report.targets.sumOf { it.matchedRules }
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        SnapshotCell("高危项目", report.highRiskGroups.toString(), colors.danger, colors.dangerSoft, Modifier.weight(1f))
        SnapshotCell("命中规则", rules.toString(), colors.accent, colors.accentSoft, Modifier.weight(1f))
        SnapshotCell("已扫应用", report.scannedPackages.toString(), colors.teal, colors.tealSoft, Modifier.weight(1f))
    }
}

@Composable
private fun SnapshotCell(label: String, value: String, fg: Color, bg: Color, modifier: Modifier = Modifier) {
    val colors = traceColors()
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(18.dp))
            .background(colors.surface)
            .padding(horizontal = 12.dp, vertical = 12.dp),
    ) {
        Text(text = value, color = fg, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(2.dp))
        Text(text = label, color = colors.textSecondary, fontSize = 10.5.sp, maxLines = 1)
    }
}

@Composable
private fun CategoryTile(
    category: ScanCategory,
    count: Int?,
    hint: String,
    modifier: Modifier = Modifier,
    wide: Boolean = false,
    onClick: () -> Unit,
) {
    val colors = traceColors()
    val accent = categoryColor(category, colors)
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(21.dp))
            .background(colors.surface)
            .clickable(onClick = onClick)
            .padding(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            CategoryBadge(category = category, size = 36.dp)
            Spacer(Modifier.weight(1f))
            Text(
                text = if (count == null) "—" else count.toString(),
                color = if (count == null) colors.textTertiary else colors.text,
                fontSize = if (wide) 26.sp else 23.sp,
                fontWeight = FontWeight.Bold,
            )
            if (wide) {
                Spacer(Modifier.width(4.dp))
                Text(text = "个", color = colors.textSecondary, fontSize = 11.sp)
            }
        }
        Spacer(Modifier.height(10.dp))
        Text(
            text = category.label,
            color = colors.text,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = if (count == null) "扫描后显示命中数" else hint,
            color = colors.textSecondary,
            fontSize = 10.5.sp,
            lineHeight = 14.sp,
            maxLines = if (wide) 2 else 1,
        )
    }
}

@Composable
private fun RootAccessCard(state: DetectorState, onRequest: () -> Unit) {
    val colors = traceColors()
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(if (state.rootAvailable) colors.successSoft else colors.warningSoft),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.LockOpen,
                    contentDescription = null,
                    tint = if (state.rootAvailable) colors.success else colors.warning,
                    modifier = Modifier.size(21.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = if (state.rootAvailable) "Root 深度扫描" else "Root 深度扫描未启用",
                    color = colors.text,
                    fontSize = 14.5.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (state.rootAvailable) {
                        "扫描 /data/adb、已解压模块、Root 脚本与根目录"
                    } else {
                        "授权后可扫描 /data/adb、模块脚本与整个根目录"
                    },
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                )
            }
            Spacer(Modifier.width(8.dp))
            OutlinePillButton(
                text = when {
                    state.rootChecking -> "检测中"
                    state.rootAvailable -> "重检"
                    else -> "授权"
                },
                onClick = onRequest,
                enabled = !state.rootChecking && !state.scanning,
                content = if (state.rootAvailable) colors.success else colors.warning,
            )
        }
    }
}
