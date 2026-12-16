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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.yg.roottrace.R
import com.yg.roottrace.engine.DetectorController
import com.yg.roottrace.engine.UpdateManager
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text

@Composable
fun AboutScreen(
    controller: DetectorController,
    onBack: () -> Unit,
    onOpenRules: () -> Unit,
) {
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    val colors = traceColors()
    val state = controller.state
    val update = state.update
    val versionName = remember { UpdateManager.currentVersionName(context) }
    val versionCode = remember { UpdateManager.currentVersionCode(context) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 0.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 14.dp, bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RoundIconButton(
                    icon = Icons.Rounded.ArrowBack,
                    contentDescription = "返回设置",
                    onClick = onBack,
                    background = colors.surfaceAlt,
                )
                Spacer(Modifier.width(10.dp))
                Column {
                    Text(text = "关于", color = colors.text, fontSize = 25.sp, fontWeight = FontWeight.Bold)
                    Text(text = "应用信息 · 在线更新 · 仓库", color = colors.textSecondary, fontSize = 11.5.sp)
                }
            }
        }

        item {
            InfoCard {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.app_icon),
                        contentDescription = "根迹扫描应用图标",
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .size(96.dp)
                            .clip(RoundedCornerShape(26.dp)),
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(text = "根迹扫描", color = colors.text, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "正式版 · v$versionName · 版本号 $versionCode",
                        color = colors.accent,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "RootTrace 是一个本地安卓环境与安装包检测工具，用于查看设备上的 ACE/Hook 环境、Root 管理器、CVE 高危漏洞、LSP 模块和手机存储中的 APK 文件。",
                        color = colors.textSecondary,
                        fontSize = 12.sp,
                        lineHeight = 18.sp,
                    )
                }
            }
        }

        item {
            InfoCard {
                Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
                    Text(text = "应用用来做什么", color = colors.text, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                    AboutBullet("ACE 检测", "读取本应用 maps、Hook 包路径、Substrate 库以及模拟器 QEMU/内核特征。")
                    AboutBullet("Root 环境", "识别 FinaSU、KernelSU、Magisk、APatch 等 Root 管理器，以及 Root 模块和 Root 脚本。")
                    AboutBullet("漏洞检测", "扫描 App、APK、文件或脚本中的 CVE 编号，联网读取 CVE 官方公开记录并显示完整漏洞名称；只有发现 CVE 或明确的漏洞利用脚本证据时才命中，不再仅凭应用名称或“可以 Root 启动”判定漏洞。")
                    AboutBullet("LSP 模块", "解析 Xposed / LSPosed 模块元数据、Hook 入口和作用域。")
                    AboutBullet("安装包", "列出手机存储中的风险 APK 文件；文件和已安装应用本身是两条记录，同名应用的升级包/下载副本仍会检查；.pending 等下载临时文件会跳过。")
                    AboutBullet("本地 ADB", "可通过 Shizuku / Stellar 提供的本地 ADB Shell 权限检测进程、系统属性和 /data/local/tmp 脚本。")
                }
            }
        }

        item {
            InfoCard {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(text = "检测内容", color = colors.text, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                    Text(
                        text = "ACE 规则来自项目样本 APK 内实际可见的检测逻辑；其余分类按 Root 管理器、CVE 漏洞检测、LSP 模块和安装包分开。所有结果都给出规则编号、目标路径和证据片段；CVE 命中会联网读取 cve.org / CVE Services 官方记录。",
                        color = colors.textSecondary,
                        fontSize = 12.sp,
                        lineHeight = 18.sp,
                    )
                    Text(
                        text = "扫描结果只保存在本机；联网仅用于“检查更新”和下载仓库中的 APK。",
                        color = colors.textSecondary,
                        fontSize = 11.5.sp,
                        lineHeight = 17.sp,
                    )
                }
            }
        }

        item {
            InfoCard {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(text = "版本与更新", color = colors.text, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = "当前版本 v$versionName（$versionCode）",
                                color = colors.textSecondary,
                                fontSize = 11.5.sp,
                            )
                        }
                        Pill(
                            text = if (update.available != null) "有新版本" else "已安装",
                            foreground = if (update.available != null) colors.accent else colors.success,
                            background = if (update.available != null) colors.accentSoft else colors.successSoft,
                        )
                    }
                    DividerLine()
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(text = "自动检测更新", color = colors.text, fontSize = 13.5.sp, fontWeight = FontWeight.Medium)
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = "启动应用时联网读取仓库 update.json；可随时手动关闭",
                                color = colors.textSecondary,
                                fontSize = 11.sp,
                                lineHeight = 15.sp,
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        ToggleSwitch(
                            checked = update.autoCheck,
                            onCheckedChange = controller::setAutoUpdateEnabled,
                            enabled = !update.checking,
                        )
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(text = "手动检查", color = colors.text, fontSize = 13.5.sp, fontWeight = FontWeight.Medium)
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = when {
                                    update.checking -> "正在联网检查更新…"
                                    update.error != null -> "检查失败：${update.error}"
                                    update.available != null -> "发现新版本 v${update.available.versionName}"
                                    update.checkedAtLabel != null -> "上次检查 ${update.checkedAtLabel} · 已是最新版本"
                                    else -> "读取 GitHub 仓库中的版本信息"
                                },
                                color = if (update.error != null) colors.danger else colors.textSecondary,
                                fontSize = 11.sp,
                                lineHeight = 15.sp,
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        OutlinePillButton(
                            text = if (update.checking) "检查中" else "检查更新",
                            onClick = { controller.checkForUpdates(manual = true) },
                            enabled = !update.checking,
                            icon = Icons.Rounded.Refresh,
                            content = colors.accent,
                        )
                    }
                    update.available?.let { info ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .background(colors.accentSoft)
                                .padding(12.dp),
                        ) {
                            Text(
                                text = "发现新版本 v${info.versionName}（${info.versionCode}）",
                                color = colors.accentDeep,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            if (info.notes.isNotBlank()) {
                                Spacer(Modifier.height(5.dp))
                                Text(
                                    text = info.notes,
                                    color = colors.textSecondary,
                                    fontSize = 11.5.sp,
                                    lineHeight = 17.sp,
                                    maxLines = 5,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Spacer(Modifier.height(10.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                PillButton(
                                    text = "下载更新",
                                    onClick = controller::downloadUpdate,
                                    container = colors.accent,
                                    content = colors.onAccent,
                                    icon = Icons.Rounded.Download,
                                    fontSize = 12,
                                )
                                Spacer(Modifier.width(8.dp))
                                OutlinePillButton(
                                    text = "暂不更新",
                                    onClick = controller::skipUpdate,
                                    content = colors.textSecondary,
                                )
                            }
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = "更新不强制：可以暂不更新，也可以只手动检查；下载完成后自行决定是否安装。",
                                color = colors.textSecondary,
                                fontSize = 10.5.sp,
                                lineHeight = 15.sp,
                            )
                        }
                    }
                }
            }
        }

        item {
            InfoCard(modifier = Modifier.clickable { uriHandler.openUri(UpdateManager.REPO_URL) }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(42.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(colors.accentSoft),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ChevronRight,
                            contentDescription = null,
                            tint = colors.accent,
                            modifier = Modifier.size(22.dp),
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(text = "GitHub 仓库", color = colors.text, fontSize = 14.5.sp, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(3.dp))
                        Text(
                            text = UpdateManager.REPO_URL,
                            color = colors.accent,
                            fontSize = 11.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "源码、APK、更新配置与使用说明",
                            color = colors.textSecondary,
                            fontSize = 10.5.sp,
                        )
                    }
                    Icon(
                        imageVector = Icons.Rounded.ChevronRight,
                        contentDescription = "打开仓库",
                        tint = colors.textTertiary,
                        modifier = Modifier.size(21.dp),
                    )
                }
            }
        }

        item {
            InfoCard(modifier = Modifier.clickable(onClick = onOpenRules)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(text = "规则库", color = colors.text, fontSize = 14.5.sp, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "查看所有检测规则、风险级别和命中理由",
                            color = colors.textSecondary,
                            fontSize = 11.5.sp,
                        )
                    }
                    Icon(
                        imageVector = Icons.Rounded.ChevronRight,
                        contentDescription = null,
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
                Box(
                    modifier = Modifier
                        .size(5.dp)
                        .clip(CircleShape)
                        .background(colors.textTertiary),
                )
                Spacer(Modifier.width(6.dp))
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
private fun AboutBullet(title: String, body: String) {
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
