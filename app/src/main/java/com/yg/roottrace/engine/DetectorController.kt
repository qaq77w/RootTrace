package com.yg.roottrace.engine

import android.app.DownloadManager
import android.content.Context
import android.content.SharedPreferences
import android.os.Environment
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.yg.roottrace.model.ScanCategory
import com.yg.roottrace.model.ScanReport
import com.yg.roottrace.model.ScanOptions
import com.yg.roottrace.model.TargetGroup
import rikka.shizuku.Shizuku
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class UiMessage(val id: Long, val text: String, val isError: Boolean = false)

data class UpdateUiState(
    val autoCheck: Boolean = true,
    val checking: Boolean = false,
    val available: UpdateInfo? = null,
    val checkedAtLabel: String? = null,
    val error: String? = null,
)

data class DetectorState(
    val tab: Int = 0,
    val query: String = "",
    val categoryFilter: ScanCategory? = null,
    val report: ScanReport? = null,
    val options: ScanOptions = ScanOptions(),
    val scanning: Boolean = false,
    val stage: String = "",
    val progress: Float = 0f,
    val rootAvailable: Boolean = false,
    val rootChecked: Boolean = false,
    val rootChecking: Boolean = false,
    val adbStatus: AdbStatus = AdbStatus.NOT_INSTALLED,
    val storageAccess: Boolean = false,
    val update: UpdateUiState = UpdateUiState(),
    val cveInfos: Map<String, CveInfo> = emptyMap(),
    val cveLookupActive: Boolean = false,
    val message: UiMessage? = null,
)

class DetectorController(context: Context) {
    private val appContext = context.applicationContext
    private val prefs: SharedPreferences = appContext.getSharedPreferences("roottrace_prefs", Context.MODE_PRIVATE)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var scanJob: Job? = null
    private var importJob: Job? = null
    private var cveJob: Job? = null
    private val binderReceived = Shizuku.OnBinderReceivedListener {
        scope.launch { refreshAdbStatus() }
    }
    private val binderDead = Shizuku.OnBinderDeadListener {
        scope.launch { refreshAdbStatus() }
    }
    private val permissionResult = Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
        if (requestCode == ADB_PERMISSION_REQUEST) {
            scope.launch {
                refreshAdbStatus()
                if (grantResult == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                    postMessage("ADB 权限已授权，可开始扫描")
                } else {
                    postMessage("ADB 权限未授权", isError = true)
                }
            }
        }
    }

    var state by mutableStateOf(DetectorState())
        private set

    init {
        state = state.copy(
            adbStatus = ShizukuBridge.status(appContext),
            storageAccess = StorageScanner.hasStorageAccess(appContext),
            update = state.update.copy(autoCheck = prefs.getBoolean("auto_update", true)),
        )
        runCatching {
            Shizuku.addBinderReceivedListenerSticky(binderReceived)
            Shizuku.addBinderDeadListener(binderDead)
            Shizuku.addRequestPermissionResultListener(permissionResult)
        }
        refreshRoot(userRequested = false)
        if (state.update.autoCheck) checkForUpdates(manual = false)
    }

    fun dispose() {
        runCatching {
            Shizuku.removeBinderReceivedListener(binderReceived)
            Shizuku.removeBinderDeadListener(binderDead)
            Shizuku.removeRequestPermissionResultListener(permissionResult)
        }
        scope.cancel()
    }

    fun selectTab(index: Int) {
        val normalized = if (index == 1) 1 else 0
        if (normalized == 1) refreshAdbStatus()
        state = state.copy(tab = normalized)
    }

    /** Bottom-nav “检测”: always returns to the detection dashboard. */
    fun goHome() {
        state = state.copy(tab = 0, categoryFilter = null, query = "")
    }

    fun refreshAdbStatus() {
        val status = runCatching { ShizukuBridge.status(appContext) }.getOrDefault(AdbStatus.NOT_INSTALLED)
        state = state.copy(adbStatus = status)
    }

    fun requestAdbAccess() {
        val status = runCatching { ShizukuBridge.status(appContext) }.getOrDefault(AdbStatus.NOT_INSTALLED)
        state = state.copy(adbStatus = status)
        when (status) {
            AdbStatus.READY -> postMessage("ADB Shell 权限已就绪")
            AdbStatus.PERMISSION_REQUIRED -> runCatching {
                Shizuku.requestPermission(ADB_PERMISSION_REQUEST)
            }.onFailure { postMessage("请求 ADB 权限失败：${it.message}", isError = true) }
            AdbStatus.NOT_RUNNING -> {
                if (!ShizukuBridge.openManager(appContext)) {
                    postMessage("请先启动 Shizuku / Stellar，再回到本应用授权", isError = true)
                } else {
                    postMessage("请在 Shizuku / Stellar 中启动服务并开启 Shizuku 兼容，然后返回本应用")
                }
            }
            AdbStatus.NOT_INSTALLED -> postMessage("未安装 Shizuku / Stellar，本地 ADB 检测需要先安装并启动其一", isError = true)
        }
    }

    fun hasStorageAccess(): Boolean = StorageScanner.hasStorageAccess(appContext)

    fun refreshStorageAccess() {
        state = state.copy(storageAccess = StorageScanner.hasStorageAccess(appContext))
    }

    fun onStorageAccessReturned(autoStart: Boolean = true) {
        val granted = StorageScanner.hasStorageAccess(appContext)
        state = state.copy(storageAccess = granted)
        if (!granted) {
            postMessage("未获得“所有文件访问”权限，无法扫描存储中的 APK", isError = true)
        } else if (autoStart) {
            openCategory(ScanCategory.PACKAGE)
            startScan()
        }
    }

    fun setQuery(query: String) {
        state = state.copy(query = query)
    }

    fun setCategoryFilter(category: ScanCategory?) {
        state = state.copy(categoryFilter = category)
    }

    fun openCategory(category: ScanCategory?) {
        val query = if (state.categoryFilter == category) state.query else ""
        state = state.copy(tab = 0, categoryFilter = category, query = query)
    }

    fun consumeMessage() {
        state = state.copy(message = null)
    }

    private fun postMessage(text: String, isError: Boolean = false) {
        state = state.copy(message = UiMessage(System.nanoTime(), text, isError))
    }

    fun refreshRoot(userRequested: Boolean = true) {
        if (state.rootChecking || state.scanning) return
        state = state.copy(rootChecking = true)
        scope.launch {
            val granted = withContext(Dispatchers.IO) { RootShell.checkRoot() }
            state = state.copy(
                rootAvailable = granted,
                rootChecked = true,
                rootChecking = false,
            )
            if (userRequested) {
                postMessage(if (granted) "Root 已授权" else "Root 未授权，已保留免 Root 扫描能力", isError = !granted)
            }
        }
    }

    fun updateOptions(transform: (ScanOptions) -> ScanOptions) {
        if (state.scanning) return
        state = state.copy(options = transform(state.options))
    }

    fun startScan() {
        if (state.scanning || state.rootChecking) return
        val options = state.options
        val root = state.rootAvailable
        val adb = state.adbStatus == AdbStatus.READY
        scanJob?.cancel()
        state = state.copy(
            scanning = true,
            stage = "准备扫描",
            progress = 0f,
            message = null,
        )
        scanJob = scope.launch {
            try {
                val report = withContext(Dispatchers.IO) {
                    Scanner(appContext).scan(options, root, adb) { progress ->
                        scope.launch {
                            if (state.scanning) {
                                state = state.copy(stage = progress.stage, progress = progress.fraction.coerceIn(0f, 1f))
                            }
                        }
                    }
                }
                state = state.copy(
                    report = report,
                    scanning = false,
                    stage = "",
                    progress = 1f,
                )
                resolveCveDetails(report)
                val hits = report.targets.sumOf { it.matchedRules }
                postMessage("扫描完成：${report.targets.size} 个项目，命中 $hits 条规则")
            } catch (error: Throwable) {
                state = state.copy(scanning = false, stage = "", progress = 0f)
                postMessage("扫描失败：${error.message?.take(120).orEmpty()}", isError = true)
            }
        }
    }

    fun importApks(uris: List<Uri>) {
        if (uris.isEmpty() || state.scanning) {
            if (state.scanning) postMessage("当前扫描尚未结束")
            return
        }
        importJob?.cancel()
        state = state.copy(scanning = true, stage = "准备解析 APK", progress = 0f, message = null)
        importJob = scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    Scanner(appContext).scanImportedApks(uris) { progress ->
                        scope.launch {
                            if (state.scanning) {
                                state = state.copy(stage = progress.stage, progress = progress.fraction.coerceIn(0f, 1f))
                            }
                        }
                    }
                }
                val current = state.report
                val merged = when {
                    current == null && result.groups.isNotEmpty() -> ScanReport(
                        generatedAt = System.currentTimeMillis(),
                        rootAvailable = state.rootAvailable,
                        options = state.options,
                        durationMs = 0,
                        adbAvailable = state.adbStatus == AdbStatus.READY,
                        targets = sortGroups(result.groups),
                        notices = result.notices,
                    )
                    current != null -> current.copy(
                        targets = sortGroups((current.targets + result.groups).distinctBy { it.id }),
                        notices = current.notices + result.notices,
                    )
                    else -> null
                }
                val openPackage = result.groups.isNotEmpty()
                state = state.copy(
                    report = merged,
                    scanning = false,
                    stage = "",
                    progress = 0f,
                    tab = if (openPackage) 0 else state.tab,
                    categoryFilter = if (openPackage) ScanCategory.PACKAGE else state.categoryFilter,
                )
                resolveCveDetails(merged)
                val hitGroups = result.groups.size
                val message = if (hitGroups > 0) "APK 扫描完成：新增 $hitGroups 个项目" else "APK 扫描完成"
                postMessage(message, isError = result.groups.isEmpty() && result.notices.any { it.isWarning })
            } catch (error: Throwable) {
                state = state.copy(scanning = false, stage = "", progress = 0f)
                postMessage("APK 解析失败：${error.message?.take(120).orEmpty()}", isError = true)
            }
        }
    }

    fun setAutoUpdateEnabled(enabled: Boolean) {
        prefs.edit().putBoolean("auto_update", enabled).apply()
        state = state.copy(update = state.update.copy(autoCheck = enabled))
        if (enabled && !state.update.checking) checkForUpdates(manual = false)
    }

    fun checkForUpdates(manual: Boolean = true) {
        if (state.update.checking) return
        if (manual) state = state.copy(message = null)
        state = state.copy(update = state.update.copy(checking = true, error = null))
        scope.launch {
            try {
                val info = withContext(Dispatchers.IO) { UpdateManager.fetchLatest() }
                val hasUpdate = UpdateManager.hasUpdate(appContext, info)
                val skippedVersion = prefs.getLong("skipped_update_version", -1L)
                val showUpdate = hasUpdate && (manual || info.versionCode != skippedVersion)
                state = state.copy(
                    update = state.update.copy(
                        checking = false,
                        available = if (showUpdate) info else null,
                        checkedAtLabel = UpdateManager.lastCheckedLabel(),
                        error = null,
                    ),
                )
                when {
                    showUpdate -> postMessage("发现新版本 v${info.versionName}，可在关于页选择下载或暂不更新")
                    hasUpdate && !showUpdate -> Unit
                    manual -> postMessage("已是最新版本 v${UpdateManager.currentVersionName(appContext)}")
                }
            } catch (error: Throwable) {
                val message = error.message?.take(90).orEmpty().ifEmpty { "网络不可用" }
                state = state.copy(
                    update = state.update.copy(
                        checking = false,
                        checkedAtLabel = UpdateManager.lastCheckedLabel(),
                        error = message,
                    ),
                )
                if (manual) postMessage("检查更新失败：$message", isError = true)
            }
        }
    }

    /** Non-forced update: remember that this version was declined. */
    fun skipUpdate() {
        val info = state.update.available ?: return
        prefs.edit().putLong("skipped_update_version", info.versionCode).apply()
        state = state.copy(update = state.update.copy(available = null))
        postMessage("已选择暂不更新 v${info.versionName}，仍可在关于页手动检查")
    }

    fun downloadUpdate() {
        val info = state.update.available ?: return
        runCatching {
            val uri = Uri.parse(info.apkUrl)
            val manager = appContext.getSystemService(DownloadManager::class.java)
                ?: throw IllegalStateException("系统下载服务不可用")
            val request = DownloadManager.Request(uri)
                .setTitle("RootTrace-v${info.versionName}.apk")
                .setDescription("根迹扫描更新安装包")
                .setMimeType("application/vnd.android.package-archive")
                .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                .setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, "RootTrace-v${info.versionName}.apk")
            manager.enqueue(request)
            postMessage("已开始下载 v${info.versionName}，完成后在通知栏安装")
        }.onFailure { error ->
            postMessage("下载启动失败：${error.message?.take(90).orEmpty()}", isError = true)
        }
    }

    private fun resolveCveDetails(report: ScanReport?) {
        val ids = report?.targets
            ?.flatMap { group -> group.hits.flatMap { it.snippets } }
            ?.mapNotNull { it.cveId }
            ?.distinct()
            ?.take(32)
            .orEmpty()
        if (ids.isEmpty()) {
            state = state.copy(cveLookupActive = false)
            return
        }
        cveJob?.cancel()
        state = state.copy(cveLookupActive = true)
        cveJob = scope.launch {
            try {
                ids.chunked(4).forEach { batch ->
                    val results = coroutineScope {
                        batch
                            .filterNot { state.cveInfos.containsKey(it) }
                            .map { id ->
                                async(Dispatchers.IO) {
                                    id to CveService.fetchInfo(appContext, id)
                                }
                            }
                            .awaitAll()
                    }
                    val found = results.mapNotNull { (id, info) -> info?.let { id to it } }.toMap()
                    if (found.isNotEmpty()) {
                        state = state.copy(cveInfos = state.cveInfos + found)
                    }
                }
            } finally {
                state = state.copy(cveLookupActive = false)
            }
        }
    }

    suspend fun removeGroup(group: TargetGroup): RemovalOutcome {
        val outcome = RemovalExecutor(appContext).perform(group, state.rootAvailable)
        applyRemovalOutcome(group, outcome)
        return outcome
    }

    suspend fun removeGroupWithDocumentTree(group: TargetGroup, treeUri: Uri): RemovalOutcome {
        val outcome = RemovalExecutor(appContext).deleteStorageWithDocumentTree(group, treeUri)
        applyRemovalOutcome(group, outcome)
        return outcome
    }

    /** Used after the system uninstall screen reports that the app is gone. */
    fun removeTargetFromReport(groupId: String) {
        val current = state.report ?: return
        state = state.copy(
            report = current.copy(targets = current.targets.filterNot { it.id == groupId }),
        )
    }

    private fun applyRemovalOutcome(group: TargetGroup, outcome: RemovalOutcome) {
        when (outcome) {
            is RemovalOutcome.Finished -> {
                val current = state.report
                if (current != null) {
                    state = state.copy(
                        report = current.copy(targets = current.targets.filterNot { it.id == group.id }),
                    )
                }
                postMessage(outcome.message)
            }
            is RemovalOutcome.Failed -> postMessage(outcome.message, isError = true)
            is RemovalOutcome.LaunchSystemUninstall,
            is RemovalOutcome.RequestStorageAccess -> Unit
        }
    }

    private fun sortGroups(groups: List<TargetGroup>): List<TargetGroup> =
        groups.sortedWith(
            compareByDescending<TargetGroup> { it.severity.rank }
                .thenByDescending { group -> group.hits.count { it.rule.category == ScanCategory.ACE } }
                .thenByDescending { it.matchedRules }
                .thenBy { it.title.lowercase() },
        )

    private companion object {
        const val ADB_PERMISSION_REQUEST = 4937
    }

}
