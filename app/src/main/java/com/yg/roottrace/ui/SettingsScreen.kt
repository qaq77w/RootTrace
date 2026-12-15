package com.yg.roottrace.ui

import androidx.compose.foundation.Image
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.yg.roottrace.R
import com.yg.roottrace.engine.AdbStatus
import com.yg.roottrace.engine.DetectorController
import com.yg.roottrace.engine.DetectorState
import com.yg.roottrace.model.RuleCatalog
import com.yg.roottrace.model.ScanCategory
import com.yg.roottrace.model.ScanOptions
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text

@Composable
fun SettingsScreen(controller: DetectorController, onScanStorageApks: () -> Unit, onOpenAbout: () -> Unit) {
    LaunchedEffect(Unit) {
        controller.refreshAdbStatus()
        controller.refreshStorageAccess()
    }
    val state = controller.state
    val colors = traceColors()
    val options = state.options
    val lockedByScan = state.scanning
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 0.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            PageHeader(
                title = "设置",
                subtitle = "Root 权限 · 存储权限 · 扫描选项 · 关于",
                modifier = Modifier.padding(horizontal = 0.dp),
            )
        }
        item {
            RootStatusCard(state = state, onRequest = { controller.refreshRoot(userRequested = true) })
        }
        item { SectionLabel("权限与检测方式") }
        item {
            StorageStatusCard(state = state, onScan = onScanStorageApks)
        }
        item {
            AdbStatusCard(state = state, onRequest = controller::requestAdbAccess)
        }
        item { SectionLabel("扫描选项") }
        item {
            OptionCard(
                title = "全盘扫描根目录 /",
                description = "在 /data、/system、/vendor 等目录查找 su、Frida、LSP 与注入库文件名。耗时较长。",
                checked = options.fullRootScan && state.rootAvailable,
                enabled = state.rootAvailable && !lockedByScan,
                onChange = { checked -> controller.updateOptions { it.copy(fullRootScan = checked) } },
                accent = colors.warning,
                lockedHint = if (!state.rootAvailable) "需要 Root 授权" else null,
            )
        }
        item {
            OptionCard(
                title = "包含系统应用",
                description = "系统预装应用也参与 Root 管理器、LSP 模块和提权工具检测。",
                checked = options.includeSystemApps,
                enabled = !lockedByScan,
                onChange = { checked -> controller.updateOptions { it.copy(includeSystemApps = checked) } },
                accent = colors.accent,
            )
        }
        item { SectionLabel("关于") }
        item {
            InfoCard(modifier = Modifier.clickable(onClick = onOpenAbout)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Image(
                        painter = painterResource(id = R.drawable.app_icon),
                        contentDescription = "根迹扫描",
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(15.dp)),
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(text = "关于根迹扫描", color = colors.text, fontSize = 14.5.sp, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "版本号、应用用途、检测内容、仓库地址和在线更新",
                            color = colors.textSecondary,
                            fontSize = 11.5.sp,
                            lineHeight = 16.sp,
                        )
                    }
                    Icon(
                        imageVector = Icons.Rounded.ChevronRight,
                        contentDescription = "打开关于页面",
                        tint = colors.textTertiary,
                        modifier = Modifier.size(21.dp),
                    )
                }
            }
        }
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "ACE · ROOT · PRIVILEGE · LSP · APK",
                    color = colors.textTertiary,
                    fontSize = 9.5.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
        }
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text = text,
        color = traceColors().text,
        fontSize = 15.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(start = 4.dp, top = 5.dp, bottom = 1.dp),
    )
}

@Composable
private fun StorageStatusCard(state: DetectorState, onScan: () -> Unit) {
    val colors = traceColors()
    val granted = state.storageAccess
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(15.dp))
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
                Text(text = "所有文件访问（APK / 脚本）", color = colors.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (granted) {
                        "已授权，可扫描 Download、Documents 等目录中的 APK 与 shell 脚本。"
                    } else {
                        "未授权时跳过存储扫描；已安装应用仍可正常检测。"
                    },
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                )
            }
            Spacer(Modifier.width(8.dp))
            OutlinePillButton(
                text = if (granted) "扫描 APK" else "授权",
                onClick = onScan,
                enabled = !state.scanning,
                content = colors.teal,
            )
        }
    }
}

@Composable
private fun AdbStatusCard(state: DetectorState, onRequest: () -> Unit) {
    val colors = traceColors()
    val ready = state.adbStatus == AdbStatus.READY
    val title = when (state.adbStatus) {
        AdbStatus.READY -> "本地 ADB 权限已就绪"
        AdbStatus.PERMISSION_REQUIRED -> "等待 Shizuku ADB 授权"
        AdbStatus.NOT_RUNNING -> "ADB 管理器服务未运行"
        AdbStatus.NOT_INSTALLED -> "未安装 Shizuku / Stellar"
    }
    val description = when (state.adbStatus) {
        AdbStatus.READY -> "后续扫描会自动通过 Shell UID 2000 检查进程、属性、挂载和 /data/local/tmp。"
        AdbStatus.PERMISSION_REQUIRED -> "点击授权，在 Shizuku 弹窗中允许本应用使用 ADB 权限。"
        AdbStatus.NOT_RUNNING -> "点击打开 Shizuku / Stellar，启动服务后返回本应用。"
        AdbStatus.NOT_INSTALLED -> "本地 ADB 模式通过 Shizuku / Stellar 获取 ADB Shell 权限，不使用 Root。"
    }
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(15.dp))
                    .background(if (ready) colors.accentSoft else colors.surfaceAlt),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.LockOpen,
                    contentDescription = null,
                    tint = if (ready) colors.accent else colors.textSecondary,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(text = title, color = colors.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(2.dp))
                Text(text = description, color = colors.textSecondary, fontSize = 11.5.sp, lineHeight = 16.sp)
            }
            Spacer(Modifier.width(8.dp))
            OutlinePillButton(
                text = when (state.adbStatus) {
                    AdbStatus.READY -> "已就绪"
                    AdbStatus.PERMISSION_REQUIRED -> "授权"
                    AdbStatus.NOT_RUNNING -> "打开"
                    AdbStatus.NOT_INSTALLED -> "说明"
                },
                onClick = onRequest,
                enabled = !state.scanning && !ready,
                content = if (ready) colors.accent else colors.textSecondary,
            )
        }
    }
}

@Composable
private fun RootStatusCard(state: DetectorState, onRequest: () -> Unit) {
    val colors = traceColors()
    val granted = state.rootAvailable
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(15.dp))
                    .background(if (granted) colors.successSoft else colors.warningSoft),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.LockOpen,
                    contentDescription = null,
                    tint = if (granted) colors.success else colors.warning,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = when {
                        state.rootChecking -> "正在向 Root 管理器请求权限"
                        granted -> "Root 已授权"
                        state.rootChecked -> "Root 未授权"
                        else -> "尚未检查 Root"
                    },
                    color = colors.text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (granted) {
                        "可扫描 /data/adb 模块、Root 脚本与根目录。"
                    } else {
                        "免 Root 仍可扫描安装包、LSP 元数据和已知工具。"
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
                    granted -> "重检"
                    else -> "请求 Root"
                },
                onClick = onRequest,
                enabled = !state.rootChecking && !state.scanning,
                icon = if (granted) Icons.Rounded.Refresh else Icons.Rounded.LockOpen,
                content = if (granted) colors.success else colors.warning,
            )
        }
    }
}

@Composable
private fun OptionCard(
    title: String,
    description: String,
    checked: Boolean,
    enabled: Boolean,
    onChange: (Boolean) -> Unit,
    accent: Color,
    lockedHint: String? = null,
) {
    val colors = traceColors()
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .width(4.dp)
                    .height(38.dp)
                    .clip(RoundedCornerShape(50))
                    .background(if (enabled) accent else colors.divider),
            )
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    color = if (enabled) colors.text else colors.textTertiary,
                    fontSize = 14.5.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    text = lockedHint ?: description,
                    color = if (enabled) colors.textSecondary else colors.textTertiary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                )
            }
            Spacer(Modifier.width(10.dp))
            ToggleSwitch(
                checked = checked,
                onCheckedChange = onChange,
                enabled = enabled,
            )
        }
    }
}
