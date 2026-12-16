package com.yg.roottrace.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.List
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.yg.roottrace.engine.DetectorController
import com.yg.roottrace.engine.RemovalOutcome
import com.yg.roottrace.model.RemovalKind
import com.yg.roottrace.model.ScanCategory
import com.yg.roottrace.model.TargetGroup
import kotlinx.coroutines.launch
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text

@Composable
fun DetectorApp() {
    RootTraceTheme {
        val context = LocalContext.current
        val controller = remember { DetectorController(context) }
        DisposableEffect(Unit) {
            onDispose { controller.dispose() }
        }
        val state = controller.state
        val colors = traceColors()
        val scope = rememberCoroutineScope()
        var detailGroup by remember { mutableStateOf<TargetGroup?>(null) }
        var confirmGroup by remember { mutableStateOf<TargetGroup?>(null) }
        var rulesOpen by remember { mutableStateOf(false) }
        var aboutOpen by remember { mutableStateOf(false) }
        var pendingTreeGroup by remember { mutableStateOf<TargetGroup?>(null) }
        var pendingUninstallGroup by remember { mutableStateOf<TargetGroup?>(null) }

        val apkPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
            if (uris.isNotEmpty()) controller.importApks(uris)
        }
        val uninstallLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            val group = pendingUninstallGroup
            pendingUninstallGroup = null
            if (group == null) return@rememberLauncherForActivityResult
            // Check the actual package state instead of trusting vendor-specific
            // result codes. No full rescan is started from this callback.
            val packageName = group.packageName ?: group.removal?.packageName
            if (packageName != null) {
                val stillInstalled = runCatching {
                    context.packageManager.getPackageInfo(packageName, 0)
                    true
                }.getOrDefault(false)
                if (!stillInstalled) controller.removeTargetFromReport(group.id)
            }
        }
        val launchSystemUninstall: (TargetGroup, String) -> Unit = { group, packageName ->
            pendingUninstallGroup = group
            val uri = Uri.parse("package:$packageName")
            val deleteIntent = Intent(Intent.ACTION_DELETE, uri).apply {
                putExtra(Intent.EXTRA_RETURN_RESULT, true)
            }
            runCatching { uninstallLauncher.launch(deleteIntent) }
                .recoverCatching {
                    val fallback = Intent(Intent.ACTION_UNINSTALL_PACKAGE, uri).apply {
                        putExtra(Intent.EXTRA_RETURN_RESULT, true)
                    }
                    uninstallLauncher.launch(fallback)
                }
                .onFailure {
                    Toast.makeText(context, "未能打开系统卸载界面：${it.message.orEmpty()}", Toast.LENGTH_LONG).show()
                }
        }
        val documentTreeLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            val group = pendingTreeGroup
            pendingTreeGroup = null
            if (group == null) return@rememberLauncherForActivityResult
            if (uri == null) {
                Toast.makeText(context, "未选择文件夹，未删除任何文件", Toast.LENGTH_SHORT).show()
                return@rememberLauncherForActivityResult
            }
            runCatching {
                context.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            }
            scope.launch { controller.removeGroupWithDocumentTree(group, uri) }
        }
        val storageSettingsLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            controller.onStorageAccessReturned(autoStart = true)
        }
        val legacyStorageLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
            controller.onStorageAccessReturned(autoStart = true)
        }
        val pickApk = {
            if (!state.scanning) apkPicker.launch(arrayOf("*/*"))
        }
        val scanStorageApks = {
            if (!state.scanning) {
                if (controller.hasStorageAccess()) {
                    controller.openCategory(ScanCategory.PACKAGE)
                    controller.startScan()
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val appSettings = Intent(
                        Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:${context.packageName}"),
                    )
                    runCatching { storageSettingsLauncher.launch(appSettings) }
                        .recoverCatching {
                            storageSettingsLauncher.launch(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
                        }
                        .onFailure {
                            Toast.makeText(context, "无法打开所有文件访问设置", Toast.LENGTH_SHORT).show()
                        }
                } else {
                    legacyStorageLauncher.launch(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE))
                }
            }
        }

        LaunchedEffect(state.message?.id) {
            val message = state.message ?: return@LaunchedEffect
            Toast.makeText(context, message.text, Toast.LENGTH_SHORT).show()
            controller.consumeMessage()
        }

        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(colors.background),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                ) {
                    when {
                        state.tab == 1 && aboutOpen -> AboutScreen(
                            controller = controller,
                            onBack = { aboutOpen = false },
                            onOpenRules = { rulesOpen = true },
                        )
                        state.tab == 1 -> SettingsScreen(
                            controller = controller,
                            onScanStorageApks = scanStorageApks,
                            onOpenAbout = { aboutOpen = true },
                        )
                        state.categoryFilter != null -> CategoryScreen(
                            controller = controller,
                            category = state.categoryFilter,
                            onBack = controller::goHome,
                            onScanStorageApks = scanStorageApks,
                            onOpenTarget = { group -> detailGroup = group },
                        )
                        else -> HomeScreen(
                            controller = controller,
                            onPickApk = pickApk,
                            onScanStorageApks = scanStorageApks,
                        )
                    }
                }
                BottomNav(
                    selected = if (state.tab == 1) 1 else 0,
                    onSelect = { index ->
                        aboutOpen = false
                        if (index == 1) controller.selectTab(1) else controller.goHome()
                    },
                )
            }
        }

        detailGroup?.let { group ->
            TargetDetailDialog(
                group = group,
                cveInfos = state.cveInfos,
                cveLookupActive = state.cveLookupActive,
                onDismiss = { detailGroup = null },
                onRemove = {
                    detailGroup = null
                    if (group.removal?.kind == RemovalKind.UNINSTALL_APP) {
                        // The system installer itself is the confirmation UI.
                        // Opening it directly avoids a redundant local dialog.
                        scope.launch {
                            when (val outcome = controller.removeGroup(group)) {
                                is RemovalOutcome.LaunchSystemUninstall -> launchSystemUninstall(group, outcome.packageName)
                                else -> Unit
                            }
                        }
                    } else {
                        confirmGroup = group
                    }
                },
            )
        }

        confirmGroup?.let { group ->
            RemoveConfirmDialog(
                group = group,
                onDismiss = { confirmGroup = null },
                onConfirm = {
                    confirmGroup = null
                    scope.launch {
                        when (val outcome = controller.removeGroup(group)) {
                            is RemovalOutcome.LaunchSystemUninstall -> launchSystemUninstall(group, outcome.packageName)
                            is RemovalOutcome.RequestStorageAccess -> {
                                pendingTreeGroup = group
                                Toast.makeText(context, "请选择包含该文件的文件夹（例如 Download）", Toast.LENGTH_LONG).show()
                                runCatching { documentTreeLauncher.launch(null) }
                                    .onFailure {
                                        pendingTreeGroup = null
                                        Toast.makeText(context, "未能打开文件夹选择器", Toast.LENGTH_SHORT).show()
                                    }
                            }
                            else -> Unit
                        }
                    }
                },
            )
        }

        if (rulesOpen) {
            RuleLibraryDialog(onDismiss = { rulesOpen = false })
        }
    }
}

@Composable
private fun BottomNav(selected: Int, onSelect: (Int) -> Unit) {
    val colors = traceColors()
    val items: List<Pair<String, ImageVector>> = listOf(
        "检测" to Icons.Rounded.Shield,
        "设置" to Icons.Rounded.Settings,
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp)
            .padding(top = 4.dp, bottom = 9.dp)
            .clip(RoundedCornerShape(24.dp))
            .background(colors.surface)
            .padding(6.dp),
    ) {
        items.forEachIndexed { index, (label, icon) ->
            val active = index == selected
            Row(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(18.dp))
                    .background(if (active) colors.accentSoft else Color.Transparent)
                    .clickable { onSelect(index) }
                    .padding(vertical = 10.dp),
                horizontalArrangement = androidx.compose.foundation.layout.Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = if (active) colors.accent else colors.textTertiary,
                    modifier = Modifier.size(19.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = label,
                    color = if (active) colors.accent else colors.textSecondary,
                    fontSize = 12.sp,
                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                )
            }
        }
    }
}
