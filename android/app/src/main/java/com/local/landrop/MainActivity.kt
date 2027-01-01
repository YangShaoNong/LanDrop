package com.local.landrop

import android.Manifest
import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.MimeTypeMap
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    companion object {
        private const val ASSET_ENTRY_URL = "file:///android_asset/ui/mobile.html"
    }

    @Suppress("DEPRECATION")
    private val appVersion: String by lazy {
        runCatching {
            packageManager.getPackageInfo(packageName, 0).versionName
        }.getOrNull()?.takeIf { it.isNotBlank() } ?: "3.0.3-beta13"
    }

    private lateinit var engine: LanDropEngine
    private lateinit var mediaBrowser: MediaBrowser
    private lateinit var root: FrameLayout
    private lateinit var webView: WebView

    private val handler = Handler(Looper.getMainLooper())
    private val mediaPool = Executors.newFixedThreadPool(3)
    private val diagLogs = CopyOnWriteArrayList<String>()

    @Volatile private var pageLoaded = false
    private var lastPushedVersion = -1L
    private var lastSafeTopPx = 0
    private var lastSafeBottomPx = 0
    private var cachedRemoteShared: Map<String, SharedFile> = emptyMap()
    private var cachedRemotePeerId: String = ""

    private var pendingFileId: String? = null
    private var pendingFileFingerprint: String? = null
    private var pendingFileUrl: String? = null
    private var pendingRemoteTrustRetry: (() -> Unit)? = null
    private var pendingShareUris: List<Uri> = emptyList()
    private var pendingShareText: String? = null
    private var pendingShareSummary: String = ""
    private var webFileChooserCallback: ValueCallback<Array<Uri>>? = null

    private val ticker = object : Runnable {
        override fun run() {
            if (!isFinishing && !isDestroyed && pageLoaded) {
                val ver = engine.version.get()
                val hasActive = engine.uiState().timeline.any { it.status == "active" }
                if (ver != lastPushedVersion || hasActive) {
                    pushStateToWeb(ver)
                }
            }
            handler.postDelayed(this, 300)
        }
    }

    private val sendFilesLauncher = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        val id = pendingFileId
        val url = pendingFileUrl
        val fingerprint = pendingFileFingerprint
        pendingFileId = null
        pendingFileUrl = null
        pendingFileFingerprint = null
        if (uris.isNullOrEmpty()) return@registerForActivityResult
        val target = engine.selectedPeer()
        if (target == null || target.deviceId != id || target.url != url || target.fingerprint != fingerprint) {
            emitEvent("toast", "原设备已离线或发生变化，未发送文件，请重新选择")
            return@registerForActivityResult
        }
        sendUris(target, uris)
    }

    private val sharedImportLauncher = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNullOrEmpty()) return@registerForActivityResult
        emitEvent("toast", "正在加入共享箱…")
        engine.importToShared(uris) { count, error ->
            runOnUiThread {
                val msg = if (error != null) "已加入 $count 个，部分失败：$error" else "已加入共享箱：$count 个文件"
                logDiag("共享箱导入：$msg")
                emitEvent("toast", msg)
                pushStateToWeb()
            }
        }
    }

    private val receiveDirPickerLauncher = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val label = engine.fileStore.setCustomReceiveDir(uri)
            logDiag("接收目录已变更为：$label")
            emitEvent("toast", "接收位置已改为 $label")
            pushStateToWeb()
        } catch (e: Exception) {
            emitEvent("toast", "无法使用所选文件夹：${friendly(e)}")
        }
    }

    private val sharedDirPickerLauncher = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val label = engine.fileStore.setCustomSharedDir(uri)
            logDiag("共享箱目录已变更为：$label")
            emitEvent("toast", "共享箱位置已改为 $label")
            engine.refreshSharedAsync()
            pushStateToWeb()
        } catch (e: Exception) {
            emitEvent("toast", "无法使用所选文件夹：${friendly(e)}")
        }
    }

    private val webImagePickerLauncher = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        val cb = webFileChooserCallback
        webFileChooserCallback = null
        if (cb != null) {
            cb.onReceiveValue(if (uri != null) arrayOf(uri) else null)
        }
    }

    private val wallpaperPickerLauncher = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@registerForActivityResult
        applyWallpaperAsync(uri.toString())
    }

    private val sendFolderLauncher = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        val id = pendingFileId
        val url = pendingFileUrl
        val fingerprint = pendingFileFingerprint
        pendingFileId = null
        pendingFileUrl = null
        pendingFileFingerprint = null
        if (uri == null) return@registerForActivityResult
        val target = engine.selectedPeer()
        if (target == null || target.deviceId != id || target.url != url || target.fingerprint != fingerprint) {
            emitEvent("toast", "原设备已离线或发生变化，未发送文件夹，请重新选择")
            return@registerForActivityResult
        }
        emitEvent("toast", "正在扫描文件夹内容…")
        mediaPool.execute {
            val entries = mediaBrowser.collectFolderEntries(uri)
            runOnUiThread {
                if (entries.isEmpty()) {
                    emitEvent("toast", "所选文件夹为空或无法读取")
                    return@runOnUiThread
                }
                withMutualTrust(target) {
                    engine.sendFilesWithRelPaths(target, entries, allowInternalShared = false)
                    emitEvent("toast", "开始发送文件夹（${entries.size} 个文件）给 ${target.deviceName}")
                    pushStateToWeb()
                }
            }
        }
    }

    private val mediaPermissionLauncher = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        val granted = mediaBrowser.hasMediaPermission()
        val partial = mediaBrowser.isPartialMediaAccess()
        logDiag("媒体权限状态：granted=$granted, partial=$partial")
        emitEvent("mediaPermissionResult", "", mapOf("granted" to granted, "partial" to partial))
    }

    private val allFilesAccessLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        val granted = engine.fileStore.hasAllFilesAccess()
        logDiag("所有文件访问权限：granted=$granted")
        if (granted) engine.refreshSharedAsync()
        emitEvent("allFilesPermissionResult", "", mapOf("granted" to granted))
        pushStateToWeb()
    }

    private val legacyStoragePermLauncher = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        val granted = engine.fileStore.hasAllFilesAccess()
        logDiag("存储读写权限(API 29)：granted=$granted")
        if (granted) engine.refreshSharedAsync()
        emitEvent("allFilesPermissionResult", "", mapOf("granted" to granted))
        pushStateToWeb()
    }

    private val notificationPermissionLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        logDiag(if (granted) "通知权限已授予" else "通知权限未授予（前台保活通知可能受限）")
        pushStateToWeb()
    }

    private val qrScanLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) {
            val qr = result.data?.getStringExtra(QrScanActivity.EXTRA_QR_RESULT)?.trim().orEmpty()
            if (qr.isNotBlank()) {
                connectTunnelFromUi(qr)
            }
        }
    }

    private val cameraPermissionLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) {
            qrScanLauncher.launch(Intent(this, QrScanActivity::class.java))
        } else {
            emitEvent("toast", "未授予相机权限，可在系统设置中开启或使用「剪贴板一键连接」")
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pendingFileId = savedInstanceState?.getString("file_target_id")
        pendingFileFingerprint = savedInstanceState?.getString("file_target_fingerprint")
        pendingFileUrl = savedInstanceState?.getString("file_target_url")

        supportActionBar?.hide()
        engine = LanDropEngine.get(applicationContext)
        mediaBrowser = MediaBrowser(applicationContext, engine.fileStore)
        logDiag("LanDrop Android v$appVersion 启动（API ${Build.VERSION.SDK_INT}）")

        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = Color.TRANSPARENT
        applySystemBarAppearance(isDark = true)

        root = FrameLayout(this).apply {
            setBackgroundColor(0xFF0D1F2D.toInt())
        }
        webView = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            setBackgroundColor(Color.TRANSPARENT)
            overScrollMode = View.OVER_SCROLL_NEVER
            isVerticalScrollBarEnabled = false
            isHorizontalScrollBarEnabled = false
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                allowFileAccess = true
                allowContentAccess = false
                @Suppress("DEPRECATION")
                allowFileAccessFromFileURLs = false
                @Suppress("DEPRECATION")
                allowUniversalAccessFromFileURLs = false
                cacheMode = WebSettings.LOAD_NO_CACHE
                mediaPlaybackRequiresUserGesture = true
                builtInZoomControls = false
                displayZoomControls = false
                setSupportZoom(false)
            }
            addJavascriptInterface(LanDropBridge(), "AndroidBridge")
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val url = request?.url?.toString().orEmpty()
                    return !url.startsWith("file:///android_asset/ui/")
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    pageLoaded = true
                    pushSafeAreaToWeb()
                    pushStateToWeb()
                    if (pendingShareUris.isNotEmpty() || !pendingShareText.isNullOrBlank()) {
                        emitEvent("openShareSheet", "", mapOf("summary" to pendingShareSummary))
                    }
                }
            }
            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(
                    webView: WebView?,
                    filePathCallback: ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?,
                ): Boolean {
                    webFileChooserCallback?.onReceiveValue(null)
                    webFileChooserCallback = filePathCallback
                    return try {
                        webImagePickerLauncher.launch("image/*")
                        true
                    } catch (_: Exception) {
                        webFileChooserCallback = null
                        false
                    }
                }
            }
        }
        root.addView(webView)
        setContentView(root)
        applyWindowInsets()

        webView.loadUrl(ASSET_ENTRY_URL)

        requestNotificationPermissionIfNeeded()
        if (savedInstanceState == null) handleShareIntent(intent)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (!pageLoaded) {
                    moveTaskToBack(true)
                    return
                }
                webView.evaluateJavascript("window.__onNativeBack ? window.__onNativeBack() : false") { result ->
                    if (result != "true") {
                        moveTaskToBack(true)
                    }
                }
            }
        })
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("file_target_id", pendingFileId)
        outState.putString("file_target_fingerprint", pendingFileFingerprint)
        outState.putString("file_target_url", pendingFileUrl)
        super.onSaveInstanceState(outState)
    }

    override fun onStart() {
        super.onStart()
        engine.appInForeground = true
        engine.resumeNetworking()
        engine.rescanNow()
        engine.wan.pingActiveSessions()
        engine.refreshSharedAsync()
        startTransferService()
        handler.removeCallbacks(ticker)
        handler.post(ticker)
    }

    override fun onStop() {
        engine.appInForeground = false
        super.onStop()
        handler.removeCallbacks(ticker)
    }

    override fun onDestroy() {
        webFileChooserCallback?.onReceiveValue(null)
        webFileChooserCallback = null
        pendingRemoteTrustRetry = null
        mediaPool.shutdownNow()
        webView.removeJavascriptInterface("AndroidBridge")
        webView.destroy()
        super.onDestroy()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleShareIntent(intent)
    }

    private fun applySystemBarAppearance(isDark: Boolean) {
        val controller = WindowCompat.getInsetsController(window, window.decorView)
        controller.isAppearanceLightStatusBars = !isDark
        controller.isAppearanceLightNavigationBars = !isDark
    }

    private fun applyWindowInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            val density = resources.displayMetrics.density.coerceAtLeast(1f)
            lastSafeTopPx = (bars.top / density + 0.5f).toInt()
            lastSafeBottomPx = (maxOf(bars.bottom, ime.bottom) / density + 0.5f).toInt()
            pushSafeAreaToWeb()
            insets
        }
        ViewCompat.requestApplyInsets(root)
    }

    private fun pushSafeAreaToWeb() {
        if (!pageLoaded || isFinishing || isDestroyed) return
        webView.evaluateJavascript("window.__onSafeArea && window.__onSafeArea($lastSafeTopPx, $lastSafeBottomPx)", null)
    }

    private fun pushStateToWeb(ver: Long = engine.version.get()) {
        if (!pageLoaded || isFinishing || isDestroyed) return
        lastPushedVersion = ver
        val json = buildStateJson()
        webView.evaluateJavascript("window.__onNativeState && window.__onNativeState(${JSONObject.quote(json)})", null)
    }

    private fun emitEvent(type: String, message: String = "", extras: Map<String, Any> = emptyMap()) {
        runOnUiThread {
            if (!pageLoaded || isFinishing || isDestroyed) {
                if (type == "toast" && message.isNotBlank()) toast(message)
                return@runOnUiThread
            }
            val obj = JSONObject().put("type", type)
            if (message.isNotBlank()) obj.put("message", message)
            for ((k, v) in extras) obj.put(k, v)
            webView.evaluateJavascript("window.__onNativeEvent && window.__onNativeEvent(${JSONObject.quote(obj.toString())})", null)
        }
    }

    private fun logDiag(msg: String) {
        val line = "[${formatClock(System.currentTimeMillis())}] $msg"
        diagLogs.add(0, line)
        while (diagLogs.size > 40) diagLogs.removeAt(diagLogs.size - 1)
    }

    // ---------------- State & Diagnostics JSON Builder ----------------
    private fun buildStateJson(): String {
        val s = engine.uiState()
        val trustedById = s.trusted.associateBy { it.deviceId }

        val peersArr = JSONArray()
        for (p in s.peers) {
            val t = trustedById[p.deviceId]
            val trusted = t != null && t.fingerprint == p.fingerprint
            val mismatch = t != null && t.fingerprint != p.fingerprint
            peersArr.put(
                JSONObject()
                    .put("deviceId", p.deviceId)
                    .put("deviceName", p.deviceName)
                    .put("ip", p.ip)
                    .put("port", p.port)
                    .put("os", p.os)
                    .put("fingerprint", p.fingerprint)
                    .put("source", p.source)
                    .put("wanTransport", p.wanTransport)
                    .put("wanRttMs", p.wanRttMs)
                    .put("trusted", trusted)
                    .put("fingerprintMismatch", mismatch)
            )
        }

        val trustedArr = JSONArray()
        for (t in s.trusted) {
            trustedArr.put(
                JSONObject()
                    .put("deviceId", t.deviceId)
                    .put("deviceName", t.deviceName)
                    .put("fingerprint", t.fingerprint)
            )
        }

        val timelineArr = JSONArray()
        for (item in s.timeline) {
            val elapsed = maxOf(1L, System.currentTimeMillis() - item.timestamp)
            val effBps = when {
                item.speedBps > 0L -> item.speedBps
                item.status == "active" && item.total > 0 && elapsed > 350 -> (item.bytes * 1000L) / elapsed
                else -> 0L
            }
            val effEta = when {
                item.etaSec >= 0L -> item.etaSec
                effBps > 0L && item.total > item.bytes -> (item.total - item.bytes + effBps - 1L) / effBps
                else -> -1L
            }
            timelineArr.put(
                JSONObject()
                    .put("id", item.id)
                    .put("type", item.type)
                    .put("direction", item.direction)
                    .put("peer", item.peer)
                    .put("peerId", item.peerId)
                    .put("text", item.text)
                    .put("filename", item.filename)
                    .put("total", item.total)
                    .put("bytes", item.bytes)
                    .put("status", item.status)
                    .put("error", item.error)
                    .put("timestamp", item.timestamp)
                    .put("timeLabel", formatClock(item.timestamp))
                    .put("savedUri", item.savedUri)
                    .put("savedPath", item.savedPath)
                    .put("sourceUri", item.sourceUri)
                    .put("speedBps", effBps)
                    .put("speedText", formatSpeed(effBps))
                    .put("etaSec", effEta)
                    .put("etaText", formatEta(effEta))
                    .put("resumable", item.resumable)
                    .put("skipped", item.skipped)
            )
        }

        val sharedArr = JSONArray()
        for (f in s.shared) {
            sharedArr.put(
                JSONObject()
                    .put("name", f.name)
                    .put("relPath", f.relPath)
                    .put("size", f.size)
                    .put("sizeText", f.sizeText)
                    .put("mtime", f.mtime)
            )
        }

        return JSONObject()
            .put("version", appVersion)
            .put("deviceId", s.deviceId)
            .put("deviceName", s.deviceName)
            .put("ip", s.ip)
            .put("port", s.port)
            .put("discoveryPort", s.discoveryPort)
            .put("fingerprint", s.fingerprint)
            .put("selectedPeerId", s.selectedPeerId ?: "")
            .put("receiveDirLabel", engine.fileStore.receiveDirLabel())
            .put("hasCustomReceiveDir", engine.fileStore.hasCustomReceiveDir())
            .put("sharedDirLabel", engine.fileStore.sharedDirLabel())
            .put("hasCustomSharedDir", engine.fileStore.hasCustomSharedDir())
            .put("hasAllFilesAccess", engine.fileStore.hasAllFilesAccess())
            .put("recentScanDirs", JSONArray().apply { mediaBrowser.getRecentScanDirs().forEach { put(it) } })
            .put("conflictPolicy", engine.conflictPolicy())
            .put("peers", peersArr)
            .put("trusted", trustedArr)
            .put("unpinnedPeers", JSONArray().apply { s.unpinnedPeers.forEach { put(it) } })
            .put("timeline", timelineArr)
            .put("shared", sharedArr)
            .put("wan", engine.wan.statusJson())
            .put("tunnel", engine.tunnel.statusJson())
            .put("virtualLanIps", JSONArray().apply { engine.virtualLanIps().forEach { put(it) } })
            .put("manualPeers", JSONArray().apply { engine.manualPeersList().forEach { put(it) } })
            .put("diagnostics", buildDiagnosticsJson(s))
            .toString()
    }

    private fun buildDiagnosticsJson(s: UiState): JSONObject {
        val checks = JSONArray()

        // 1. Native HTTPS engine status
        val engineOk = s.port > 0
        checks.put(
            JSONObject()
                .put("id", "native_engine")
                .put("title", "本地传输引擎 (TLS 1.3)")
                .put("status", if (engineOk) "ok" else "error")
                .put(
                    "detail",
                    if (engineOk) "运行中 · HTTPS 端口 ${s.port} · UDP 发现端口 ${s.discoveryPort}"
                    else "本地 HTTPS 服务未启动，可能被系统限制或端口占用"
                )
                .put("fix", if (engineOk) "" else "请重启应用或检查是否开启了极端省电限制。")
        )

        // 2. Disk space & receive directory
        val availBytes = engine.fileStore.availableReceiveSpaceBytes()
        val diskStatus = when {
            availBytes < 200L * 1024L * 1024L -> "error"
            availBytes < 1024L * 1024L * 1024L -> "warn"
            else -> "ok"
        }
        val availStr = if (availBytes == Long.MAX_VALUE) "可用" else formatSize(availBytes)
        checks.put(
            JSONObject()
                .put("id", "disk_space")
                .put("title", "存储空间与接收目录")
                .put("status", diskStatus)
                .put("detail", "剩余空间 $availStr · 保存位置：${engine.fileStore.receiveDirLabel()}")
                .put("fix", if (diskStatus != "ok") "剩余存储空间偏低，建议清理空间后再接收大文件。" else "")
        )

        // 3. Wi-Fi & LAN discovery status
        val wifiReady = isWifiConnected()
        val hasLocalIp = s.ip.isNotBlank() && s.ip != "0.0.0.0"
        val wifiStatus = if (wifiReady || hasLocalIp) "ok" else "warn"
        checks.put(
            JSONObject()
                .put("id", "wifi_discovery")
                .put("title", "Wi-Fi 与局域网发现")
                .put("status", wifiStatus)
                .put(
                    "detail",
                    if (wifiStatus == "ok") "局域网通道就绪 · 本机地址 ${s.ip} · 已发现 ${s.peers.size} 台设备"
                    else "当前未检测到可用 Wi-Fi 局域网地址，自动发现可能受限"
                )
                .put("fix", if (wifiStatus != "ok") "请连接与电脑相同的 Wi-Fi 或个人热点；若已连接可忽略此提醒并手动添加 IP。" else "")
        )

        // 4. Notification permission (Android 13+)
        val notifGranted = Build.VERSION.SDK_INT < 33 ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        checks.put(
            JSONObject()
                .put("id", "notif_permission")
                .put("title", "后台保活通知权限")
                .put("status", if (notifGranted) "ok" else "warn")
                .put(
                    "detail",
                    if (notifGranted) "通知权限已就绪，大文件后台传输可持续保活"
                    else "未授予通知权限，切到后台时系统可能更快冻结传输服务"
                )
                .put("fix", if (notifGranted) "" else "可在系统设置中开启 LanDrop 通知权限；若仅前台使用可忽略此提醒。")
        )

        // 4b. In-app All-Files Access status (informational only, never turns badge yellow)
        val allFilesGranted = engine.fileStore.hasAllFilesAccess()
        checks.put(
            JSONObject()
                .put("id", "all_files_access")
                .put("title", "应用内文件管理权限")
                .put("status", "ok")
                .put(
                    "detail",
                    if (allFilesGranted) "已授予「所有文件访问」权限，可在应用内统一浏览并选择任意文件/目录"
                    else "当前使用媒体库与系统 SAF 兜底模式；授权「所有文件访问」后可获得完整应用内文件管理体验"
                )
                .put("fix", "")
        )

        // 5. Cross-network (HTTPS Tunnel / Virtual LAN)
        val tunCount = engine.tunnel.statusJson().length()
        val vlanIps = engine.virtualLanIps()
        val wanDetail = when {
            tunCount > 0 -> "已通过 HTTPS 隧道连接 $tunCount 台跨网设备（兼容代理 VPN）"
            vlanIps.isNotEmpty() -> "检测到虚拟局域网地址（${vlanIps.joinToString("、")}），可直接作为局域网设备互传"
            else -> "跨网通道待命：在「设备」页扫码、粘贴电脑端 HTTPS 隧道链接或添加虚拟内网 IP 即可连接"
        }
        checks.put(
            JSONObject()
                .put("id", "wan")
                .put("title", "跨网连接（HTTPS 隧道 / 虚拟局域网）")
                .put("status", "ok")
                .put("detail", wanDetail)
                .put("fix", "")
        )

        val logsArr = JSONArray()
        for (l in diagLogs) logsArr.put(l)

        return JSONObject()
            .put("checks", checks)
            .put("logs", logsArr)
    }

    @Suppress("DEPRECATION")
    private fun isWifiConnected(): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        return cm.allNetworks.any { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@any false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }
    }

    // ---------------- JavascriptInterface Bridge ----------------
    private inner class LanDropBridge {
        @JavascriptInterface
        fun getStateJson(): String = buildStateJson()

        @JavascriptInterface
        fun refreshPeers() {
            engine.rescanNow()
            logDiag("手动触发局域网设备扫描")
            runOnUiThread { pushStateToWeb() }
        }

        @JavascriptInterface
        fun addManualPeer(addr: String) {
            engine.addManualPeer(addr) { result ->
                runOnUiThread {
                    result.onSuccess { peer ->
                        logDiag("手动添加设备成功：${peer.deviceName} (${peer.ip}:${peer.port})")
                        pushStateToWeb()
                        emitEvent(
                            "manualAdded",
                            "",
                            mapOf("deviceId" to peer.deviceId, "deviceName" to peer.deviceName),
                        )
                    }.onFailure { err ->
                        emitEvent("toast", "添加失败：${friendly(err)}")
                    }
                }
            }
        }

        @JavascriptInterface
        fun selectPeer(deviceId: String) {
            runOnUiThread {
                val s = engine.uiState()
                val peer = s.peers.firstOrNull { it.deviceId == deviceId }
                if (peer != null) {
                    if (!engine.isTrusted(peer)) {
                        emitEvent("openTrust", "", mapOf("deviceId" to peer.deviceId))
                        return@runOnUiThread
                    }
                    if (engine.selectPeer(peer)) {
                        logDiag("切换互传设备：${peer.deviceName}")
                        pushStateToWeb()
                    } else {
                        emitEvent("toast", "设备状态已变更，请刷新后重试")
                    }
                    return@runOnUiThread
                }
                if (s.trusted.any { it.deviceId == deviceId } && engine.selectPeerById(deviceId)) {
                    pushStateToWeb()
                } else {
                    emitEvent("toast", "设备已离线，请刷新设备列表")
                }
            }
        }

        @JavascriptInterface
        fun inspectPeer(deviceId: String): String {
            val s = engine.uiState()
            val peer = s.peers.firstOrNull { it.deviceId == deviceId }
            val trustedEntry = s.trusted.firstOrNull { it.deviceId == deviceId }
            if (peer == null) {
                if (trustedEntry == null) return JSONObject().put("found", false).toString()
                return JSONObject()
                    .put("found", true)
                    .put("online", false)
                    .put("deviceId", trustedEntry.deviceId)
                    .put("deviceName", trustedEntry.deviceName)
                    .put("ip", "")
                    .put("port", 0)
                    .put("os", "")
                    .put("source", "offline")
                    .put("wanTransport", "")
                    .put("wanRttMs", 0)
                    .put("fingerprint", trustedEntry.fingerprint)
                    .put("ownFingerprint", s.fingerprint)
                    .put("trusted", true)
                    .put("fingerprintMismatch", false)
                    .toString()
            }
            val trusted = trustedEntry != null && trustedEntry.fingerprint == peer.fingerprint
            val mismatch = trustedEntry != null && trustedEntry.fingerprint != peer.fingerprint
            return JSONObject()
                .put("found", true)
                .put("online", true)
                .put("deviceId", peer.deviceId)
                .put("deviceName", peer.deviceName)
                .put("ip", peer.ip)
                .put("port", peer.port)
                .put("os", peer.os)
                .put("source", peer.source)
                .put("wanTransport", peer.wanTransport)
                .put("wanRttMs", peer.wanRttMs)
                .put("fingerprint", peer.fingerprint)
                .put("ownFingerprint", s.fingerprint)
                .put("trusted", trusted)
                .put("fingerprintMismatch", mismatch)
                .toString()
        }

        @JavascriptInterface
        fun setPeerPinned(deviceId: String, pinned: Boolean) {
            engine.setPeerPinned(deviceId, pinned)
            runOnUiThread {
                emitEvent("toast", if (pinned) "已固定到设备列表" else "已取消固定（可在已信任设备管理中重新固定）")
                pushStateToWeb()
            }
        }

        @JavascriptInterface
        fun clearPeerHistory(peerId: String) {
            engine.clearPeerHistory(peerId)
            runOnUiThread {
                emitEvent("toast", "已清空该设备对话记录")
                pushStateToWeb()
            }
        }

        @JavascriptInterface
        fun retryRemoteTrust() {
            runOnUiThread {
                val cb = pendingRemoteTrustRetry
                pendingRemoteTrustRetry = null
                cb?.invoke()
            }
        }

        @JavascriptInterface
        fun cancelRemoteTrust() {
            runOnUiThread { pendingRemoteTrustRetry = null }
        }

        @JavascriptInterface
        fun sendPendingShareTo(deviceId: String) {
            runOnUiThread {
                val peer = engine.uiState().peers.firstOrNull { it.deviceId == deviceId }
                val uris = pendingShareUris
                val text = pendingShareText
                if (peer == null) {
                    emitEvent("toast", "该设备已离线，请刷新后重试")
                    return@runOnUiThread
                }
                pendingShareUris = emptyList()
                pendingShareText = null
                pendingShareSummary = ""
                sendSharedIntent(peer, uris, text)
            }
        }

        @JavascriptInterface
        fun cancelPendingShare() {
            runOnUiThread {
                pendingShareUris = emptyList()
                pendingShareText = null
                pendingShareSummary = ""
            }
        }

        @JavascriptInterface
        fun hasMediaPermission(): Boolean = mediaBrowser.hasMediaPermission()

        @JavascriptInterface
        fun isPartialMediaAccess(): Boolean = mediaBrowser.isPartialMediaAccess()

        @JavascriptInterface
        fun requestMediaPermission() {
            runOnUiThread {
                runCatching { mediaPermissionLauncher.launch(mediaBrowser.requiredMediaPermissions()) }
            }
        }

        @JavascriptInterface
        fun listLocalMedia(category: String, query: String, sort: String, reqId: Int) {
            mediaPool.execute {
                val items = mediaBrowser.listMedia(category, query, limit = 80, sort = sort)
                val arr = JSONArray()
                for (it in items) arr.put(it.toJson())
                val payload = JSONObject()
                    .put("reqId", reqId)
                    .put("category", category)
                    .put("sort", sort)
                    .put("hasPermission", mediaBrowser.hasMediaPermission())
                    .put("partialAccess", mediaBrowser.isPartialMediaAccess())
                    .put("items", arr)
                    .toString()
                runOnUiThread {
                    if (pageLoaded && !isFinishing && !isDestroyed) {
                        webView.evaluateJavascript("window.__onLocalMedia && window.__onLocalMedia(${JSONObject.quote(payload)})", null)
                    }
                }
            }
        }

        @JavascriptInterface
        fun listRecommendedFiles(query: String, reqId: Int) {
            mediaPool.execute {
                val payload = mediaBrowser.listRecommended(query = query, limit = 8)
                payload.put("reqId", reqId)
                val json = payload.toString()
                runOnUiThread {
                    if (pageLoaded && !isFinishing && !isDestroyed) {
                        webView.evaluateJavascript("window.__onRecommendedFiles && window.__onRecommendedFiles(${JSONObject.quote(json)})", null)
                    }
                }
            }
        }

        @JavascriptInterface
        fun setRecentScanDirs(dirsJson: String) {
            mediaPool.execute {
                val raw = ArrayList<String>()
                val arr = runCatching { JSONArray(dirsJson) }.getOrNull()
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val s = arr.optString(i, "").trim()
                        if (s.isNotBlank()) raw.add(s)
                    }
                }
                val saved = mediaBrowser.setRecentScanDirs(raw)
                logDiag("推荐扫描目录已更新：${saved.joinToString(", ")}")
                runOnUiThread {
                    emitEvent("toast", "推荐扫描目录已更新")
                    pushStateToWeb()
                }
            }
        }

        @JavascriptInterface
        fun requestMediaThumb(uri: String, maxPx: Int) {
            if (uri.isBlank()) return
            val clamped = maxPx.coerceIn(96, 360)
            mediaPool.execute {
                val dataUrl = mediaBrowser.getThumbnailDataUrl(uri, clamped) ?: return@execute
                val payload = JSONObject().put("uri", uri).put("dataUrl", dataUrl).toString()
                runOnUiThread {
                    if (pageLoaded && !isFinishing && !isDestroyed) {
                        webView.evaluateJavascript("window.__onMediaThumb && window.__onMediaThumb(${JSONObject.quote(payload)})", null)
                    }
                }
            }
        }

        @JavascriptInterface
        fun requestFullImage(uri: String, savedPath: String, reqId: Int) {
            mediaPool.execute {
                val dataUrl = mediaBrowser.getFullImageDataUrl(uri, savedPath, maxPx = 1280).orEmpty()
                val payload = JSONObject().put("reqId", reqId).put("dataUrl", dataUrl).toString()
                runOnUiThread {
                    if (pageLoaded && !isFinishing && !isDestroyed) {
                        webView.evaluateJavascript("window.__onFullImage && window.__onFullImage(${JSONObject.quote(payload)})", null)
                    }
                }
            }
        }

        @JavascriptInterface
        fun hasAllFilesAccess(): Boolean = engine.fileStore.hasAllFilesAccess()

        @JavascriptInterface
        fun requestAllFilesAccess() {
            runOnUiThread {
                if (engine.fileStore.hasAllFilesAccess()) {
                    emitEvent("allFilesPermissionResult", "", mapOf("granted" to true))
                    pushStateToWeb()
                    return@runOnUiThread
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val launched = runCatching {
                        val intent = Intent(
                            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                            Uri.parse("package:$packageName"),
                        )
                        allFilesAccessLauncher.launch(intent)
                        true
                    }.getOrDefault(false)
                    if (!launched) {
                        runCatching {
                            allFilesAccessLauncher.launch(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
                        }.onFailure {
                            emitEvent("toast", "无法打开系统文件权限页，请使用「系统文件」兜底")
                        }
                    }
                } else {
                    runCatching {
                        legacyStoragePermLauncher.launch(
                            arrayOf(
                                Manifest.permission.READ_EXTERNAL_STORAGE,
                                Manifest.permission.WRITE_EXTERNAL_STORAGE,
                            )
                        )
                    }.onFailure {
                        emitEvent("toast", "无法请求存储权限，请使用「系统文件」兜底")
                    }
                }
            }
        }

        @JavascriptInterface
        fun listStorageDir(relDir: String, query: String, mode: String, sort: String, reqId: Int) {
            mediaPool.execute {
                val dirsOnly = mode == "dir-receive" || mode == "dir-shared" || mode == "dir-scan"
                val imagesOnly = mode == "wallpaper"
                val payload = mediaBrowser.listDirectory(
                    relDir = relDir,
                    query = query,
                    dirsOnly = dirsOnly,
                    imagesOnly = imagesOnly,
                    limit = 200,
                    sort = sort,
                )
                payload.put("reqId", reqId)
                payload.put("sort", sort)
                val json = payload.toString()
                runOnUiThread {
                    if (pageLoaded && !isFinishing && !isDestroyed) {
                        webView.evaluateJavascript("window.__onStorageDir && window.__onStorageDir(${JSONObject.quote(json)})", null)
                    }
                }
            }
        }

        @JavascriptInterface
        fun createStorageFolder(parentRel: String, name: String) {
            mediaPool.execute {
                runCatching { mediaBrowser.createFolder(parentRel, name) }
                    .onSuccess { newRel ->
                        logDiag("已在内部存储新建文件夹：$newRel")
                        emitEvent("storageFolderCreated", "", mapOf("relDir" to newRel))
                    }
                    .onFailure { err ->
                        emitEvent("toast", friendly(err))
                    }
            }
        }

        @JavascriptInterface
        fun setCustomReceivePath(relDir: String) {
            runOnUiThread {
                runCatching { engine.fileStore.setCustomReceivePath(relDir) }
                    .onSuccess { label ->
                        logDiag("接收目录已变更为(应用内)：$label")
                        emitEvent("toast", "接收位置已改为 $label")
                        pushStateToWeb()
                    }
                    .onFailure { err ->
                        emitEvent("toast", friendly(err))
                    }
            }
        }

        @JavascriptInterface
        fun setCustomSharedPath(relDir: String) {
            runOnUiThread {
                runCatching { engine.fileStore.setCustomSharedPath(relDir) }
                    .onSuccess { label ->
                        logDiag("共享箱目录已变更为(应用内)：$label")
                        emitEvent("toast", "共享箱位置已改为 $label")
                        engine.refreshSharedAsync()
                        pushStateToWeb()
                    }
                    .onFailure { err ->
                        emitEvent("toast", friendly(err))
                    }
            }
        }

        @JavascriptInterface
        fun sendPickedItems(itemsJson: String) {
            runOnUiThread {
                val target = engine.selectedPeer()
                if (target == null) {
                    emitEvent("toast", "请先选择在线的目标设备")
                    return@runOnUiThread
                }
                val arr = runCatching { JSONArray(itemsJson) }.getOrNull() ?: return@runOnUiThread
                val sharedPaths = ArrayList<String>()
                val externalEntries = ArrayList<Pair<Uri, String>>()
                val managedFiles = ArrayList<Pair<Uri, String>>()
                val managedDirs = ArrayList<String>()
                data class RecentRecord(val uri: String, val name: String, val relPath: String, val size: Long, val source: String)
                val recentRecords = ArrayList<RecentRecord>()
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val src = o.optString("source", "")
                    val uriStr = o.optString("uri", "")
                    val rel = o.optString("relPath", "")
                    val nameOpt = o.optString("name", "")
                    val sizeOpt = o.optLong("size", 0L).coerceAtLeast(0L)
                    val isDir = o.optBoolean("isDir", false)
                    if (src == "shared" || uriStr.startsWith("shared:")) {
                        val p = rel.ifBlank { uriStr.removePrefix("shared:") }
                        if (p.isNotBlank()) {
                            sharedPaths.add(p)
                            recentRecords.add(RecentRecord("shared:$p", nameOpt.ifBlank { p.substringAfterLast('/') }, p, sizeOpt, "shared"))
                        }
                    } else if (src == "fs" && isDir) {
                        if (rel.isNotBlank()) managedDirs.add(rel)
                    } else if (src == "fs" || uriStr.startsWith("file://")) {
                        val u = runCatching { Uri.parse(uriStr) }.getOrNull() ?: continue
                        val fileName = nameOpt.ifBlank { rel.substringAfterLast('/').ifBlank { engine.fileStore.displayName(u) } }
                        managedFiles.add(u to fileName)
                        recentRecords.add(RecentRecord(uriStr, fileName, rel, sizeOpt, "fs"))
                    } else if (uriStr.isNotBlank()) {
                        val u = runCatching { Uri.parse(uriStr) }.getOrNull() ?: continue
                        externalEntries.add(u to rel)
                        val fileName = nameOpt.ifBlank { rel.substringAfterLast('/').ifBlank { engine.fileStore.displayName(u) } }
                        recentRecords.add(RecentRecord(uriStr, fileName, rel, sizeOpt, src.ifBlank { "media" }))
                    }
                }
                if (sharedPaths.isEmpty() && externalEntries.isEmpty() && managedFiles.isEmpty() && managedDirs.isEmpty()) {
                    return@runOnUiThread
                }
                val dispatch = { expandedDirEntries: List<Pair<Uri, String>> ->
                    val allManaged = ArrayList<Pair<Uri, String>>(managedFiles.size + expandedDirEntries.size)
                    allManaged.addAll(managedFiles)
                    allManaged.addAll(expandedDirEntries)
                    if (sharedPaths.isEmpty() && externalEntries.isEmpty() && allManaged.isEmpty()) {
                        emitEvent("toast", "所选文件夹为空或无法读取")
                    } else {
                        withMutualTrust(target) {
                            var totalSent = 0
                            if (externalEntries.isNotEmpty()) {
                                engine.sendFilesWithRelPaths(target, externalEntries, allowInternalShared = false, allowManagedFs = false)
                                totalSent += externalEntries.size
                            }
                            if (allManaged.isNotEmpty()) {
                                engine.sendFilesWithRelPaths(target, allManaged, allowInternalShared = false, allowManagedFs = true)
                                totalSent += allManaged.size
                            }
                            if (sharedPaths.isNotEmpty()) {
                                totalSent += engine.sendSharedFilesToPeer(target, sharedPaths)
                            }
                            if (totalSent > 0) {
                                if (recentRecords.isNotEmpty()) {
                                    mediaPool.execute {
                                        for (rec in recentRecords) {
                                            mediaBrowser.recordRecentFile(rec.uri, rec.name, rec.relPath, rec.size, rec.source)
                                        }
                                    }
                                }
                                emitEvent("toast", "开始发送 $totalSent 个文件给 ${target.deviceName}")
                                pushStateToWeb()
                            }
                        }
                    }
                }
                if (managedDirs.isEmpty()) {
                    dispatch(emptyList())
                } else {
                    emitEvent("toast", "正在扫描所选文件夹…")
                    mediaPool.execute {
                        val expanded = ArrayList<Pair<Uri, String>>()
                        for (dirRel in managedDirs) {
                            expanded.addAll(mediaBrowser.collectFsFolderEntries(dirRel))
                        }
                        runOnUiThread { dispatch(expanded) }
                    }
                }
            }
        }

        @JavascriptInterface
        fun importPickedToShared(urisJson: String) {
            val arr = runCatching { JSONArray(urisJson) }.getOrNull() ?: return
            val uris = ArrayList<Uri>()
            var hasFileUri = false
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "")
                if (s.isNotBlank() && !s.startsWith("shared:")) {
                    runCatching { Uri.parse(s) }.getOrNull()?.let {
                        if (it.scheme == "file") hasFileUri = true
                        uris.add(it)
                    }
                }
            }
            if (uris.isEmpty()) return
            emitEvent("toast", "正在加入共享箱…")
            engine.importToShared(uris, allowManagedFs = hasFileUri) { count, error ->
                if (count > 0) {
                    mediaPool.execute {
                        for (u in uris) {
                            runCatching {
                                val src = if (u.scheme == "file") "fs" else "media"
                                val rel = if (u.scheme == "file" && !u.path.isNullOrBlank()) {
                                    engine.fileStore.relativeToStorage(File(u.path!!))
                                } else ""
                                val name = engine.fileStore.displayName(u)
                                val sz = engine.fileStore.sizeOf(u)
                                mediaBrowser.recordRecentFile(u.toString(), name, rel, sz, src)
                            }
                        }
                    }
                }
                runOnUiThread {
                    val msg = if (error != null) "已加入 $count 个，部分失败：$error" else "已加入共享箱：$count 个文件"
                    logDiag("共享箱导入：$msg")
                    emitEvent("toast", msg)
                    pushStateToWeb()
                }
            }
        }

        @JavascriptInterface
        fun applyWallpaperFromUri(uriStr: String) {
            if (uriStr.isBlank()) return
            applyWallpaperAsync(uriStr)
        }

        @JavascriptInterface
        fun openSystemFilePicker(mode: String) {
            runOnUiThread {
                when (mode) {
                    "shared" -> sharedImportLauncher.launch(arrayOf("*/*"))
                    "wallpaper" -> wallpaperPickerLauncher.launch("image/*")
                    "send-folder" -> pickFolderToSend()
                    "dir-receive" -> receiveDirPickerLauncher.launch(null)
                    "dir-shared" -> sharedDirPickerLauncher.launch(null)
                    else -> pickFilesToSend()
                }
            }
        }

        @JavascriptInterface
        fun pickFolderToSend() {
            runOnUiThread {
                val peer = engine.selectedPeer()
                if (peer == null) {
                    emitEvent("toast", "请先选择在线的目标设备")
                    return@runOnUiThread
                }
                withMutualTrust(peer) {
                    pendingFileId = peer.deviceId
                    pendingFileUrl = peer.url
                    pendingFileFingerprint = peer.fingerprint
                    sendFolderLauncher.launch(null)
                }
            }
        }

        @JavascriptInterface
        fun trustPeer(deviceId: String, fingerprint: String): Boolean {
            val peer = engine.uiState().peers.firstOrNull { it.deviceId == deviceId && it.fingerprint == fingerprint }
                ?: return false
            val ok = engine.trustPeer(peer)
            if (ok) {
                logDiag("已信任设备：${peer.deviceName}")
                runOnUiThread { pushStateToWeb() }
            }
            return ok
        }

        @JavascriptInterface
        fun revokePeer(deviceId: String) {
            engine.revokeTrust(deviceId)
            logDiag("已撤销设备信任：$deviceId")
            runOnUiThread {
                emitEvent("toast", "已撤销信任")
                pushStateToWeb()
            }
        }

        @JavascriptInterface
        fun sendText(text: String) {
            val clean = text.trim()
            if (clean.isEmpty()) return
            runOnUiThread {
                val peer = engine.selectedPeer()
                if (peer == null) {
                    emitEvent("toast", "请先选择附近的一台设备")
                    return@runOnUiThread
                }
                withMutualTrust(peer) {
                    if (!engine.sendText(peer, clean)) {
                        emitEvent("toast", "文本内容过大，请以文件形式发送")
                    } else {
                        pushStateToWeb()
                    }
                }
            }
        }

        @JavascriptInterface
        fun pickFilesToSend() {
            runOnUiThread {
                val peer = engine.selectedPeer()
                if (peer == null) {
                    emitEvent("toast", "请先选择附近的一台设备")
                    return@runOnUiThread
                }
                withMutualTrust(peer) {
                    pendingFileId = peer.deviceId
                    pendingFileUrl = peer.url
                    pendingFileFingerprint = peer.fingerprint
                    sendFilesLauncher.launch(arrayOf("*/*"))
                }
            }
        }

        @JavascriptInterface
        fun pauseTransfer(id: Long) {
            engine.pauseTransfer(id)
            runOnUiThread { pushStateToWeb() }
        }

        @JavascriptInterface
        fun resumeTransfer(id: Long) {
            engine.resumeTransfer(id)
            runOnUiThread { pushStateToWeb() }
        }

        @JavascriptInterface
        fun cancelTransfer(id: Long) {
            engine.cancelTransfer(id)
            runOnUiThread { pushStateToWeb() }
        }

        @JavascriptInterface
        fun openReceivedFile(id: Long) {
            runOnUiThread {
                val item = engine.uiState().timeline.firstOrNull { it.id == id }
                if (item == null) {
                    emitEvent("toast", "未找到文件记录")
                    return@runOnUiThread
                }
                openSavedTimelineItem(item)
            }
        }

        @JavascriptInterface
        fun listPeerShared() {
            runOnUiThread {
                val peer = engine.selectedPeer()
                if (peer == null) {
                    pushPeerShared("", emptyList(), "请先选择互传设备")
                    return@runOnUiThread
                }
                if (peer.source == "wan") {
                    pushPeerShared(peer.deviceId, emptyList(), "跨公网直连暂不支持浏览对方共享箱，请直接在传输页发送文件")
                    return@runOnUiThread
                }
                if (!engine.isTrusted(peer)) {
                    pushPeerShared(peer.deviceId, emptyList(), "请先核对指纹并信任该设备")
                    emitEvent("openTrust", "", mapOf("deviceId" to peer.deviceId))
                    return@runOnUiThread
                }
                engine.fetchRemoteShared(peer) { result ->
                    runOnUiThread {
                        result.onSuccess { files ->
                            cachedRemotePeerId = peer.deviceId
                            cachedRemoteShared = files.associateBy { it.relPath }
                            pushPeerShared(peer.deviceId, files, "")
                        }.onFailure { err ->
                            val msg = if (err is AuthException) {
                                "对方尚未信任本机，请在对方设备核对并信任本机指纹后重试"
                            } else {
                                "拉取共享箱失败：${friendly(err)}"
                            }
                            pushPeerShared(peer.deviceId, emptyList(), msg)
                        }
                    }
                }
            }
        }

        @JavascriptInterface
        fun pullPeerShared(relPath: String) {
            runOnUiThread {
                val peer = engine.selectedPeer()
                if (peer == null) {
                    emitEvent("toast", "请先选择互传设备")
                    return@runOnUiThread
                }
                val file = if (cachedRemotePeerId == peer.deviceId) cachedRemoteShared[relPath] else null
                if (file == null) {
                    emitEvent("toast", "文件信息已过期，请刷新对方共享箱")
                    return@runOnUiThread
                }
                engine.downloadShared(peer, file)
                emitEvent("toast", "开始拉取：${file.name}")
                pushStateToWeb()
            }
        }

        @JavascriptInterface
        fun pickSharedFiles() {
            runOnUiThread { sharedImportLauncher.launch(arrayOf("*/*")) }
        }

        @JavascriptInterface
        fun deleteSharedFile(relPath: String) {
            val ok = engine.deleteShared(relPath)
            runOnUiThread {
                emitEvent("toast", if (ok) "已从共享箱移除" else "移除失败")
                pushStateToWeb()
            }
        }

        @JavascriptInterface
        fun pickReceiveDir() {
            runOnUiThread { receiveDirPickerLauncher.launch(null) }
        }

        @JavascriptInterface
        fun resetReceiveDir() {
            engine.fileStore.resetCustomReceiveDir()
            logDiag("接收目录已恢复默认 Download/LanDrop")
            runOnUiThread {
                emitEvent("toast", "已恢复默认接收目录")
                pushStateToWeb()
            }
        }

        @JavascriptInterface
        fun pickSharedDir() {
            runOnUiThread { sharedDirPickerLauncher.launch(null) }
        }

        @JavascriptInterface
        fun resetSharedDir() {
            engine.fileStore.resetCustomSharedDir()
            logDiag("共享箱目录已恢复默认应用内目录")
            engine.refreshSharedAsync()
            runOnUiThread {
                emitEvent("toast", "已恢复默认共享箱目录")
                pushStateToWeb()
            }
        }

        @JavascriptInterface
        fun refreshShared() {
            engine.refreshSharedAsync()
        }

        @JavascriptInterface
        fun setConflictPolicy(policy: String) {
            engine.setConflictPolicy(policy)
            logDiag("冲突策略已更新为：$policy")
            runOnUiThread { pushStateToWeb() }
        }

        @JavascriptInterface
        fun setDeviceName(name: String) {
            engine.setDeviceName(name)
            logDiag("本机名称已更新为：${engine.deviceName}")
            runOnUiThread { pushStateToWeb() }
        }

        @JavascriptInterface
        fun copyText(text: String) {
            runOnUiThread {
                runCatching {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("LanDrop", text))
                    emitEvent("toast", "已复制到剪贴板")
                }
            }
        }

        @JavascriptInterface
        fun setSystemBarStyle(isDark: Boolean) {
            runOnUiThread { applySystemBarAppearance(isDark) }
        }

        @JavascriptInterface
        fun probeWan() {
            Thread({
                runCatching { engine.wan.probeNetwork() }
                    .onSuccess { res ->
                        val nat = res.optString("natType", "unknown")
                        logDiag("公网探测完成：NAT=$nat")
                        runOnUiThread {
                            pushStateToWeb()
                            emitEvent("toast", if (res.optBoolean("stunOk") || res.optBoolean("ipv6Ok")) "公网探测完成（$nat）" else "未检测到公网出口或 STUN 不可达")
                        }
                    }
                    .onFailure { err ->
                        emitEvent("toast", "公网探测失败：${friendly(err)}")
                    }
            }, "landrop-wan-probe").start()
        }

        @JavascriptInterface
        fun createP2PInvite() {
            Thread({
                runCatching { engine.wan.createP2PInvite() }
                    .onSuccess { res ->
                        val ticket = res.optString("ticket", "")
                        runOnUiThread {
                            pushStateToWeb()
                            emitEvent("wanInvite", "已生成 LDP2P 直连口令", mapOf("ticket" to ticket))
                        }
                    }
                    .onFailure { err ->
                        emitEvent("toast", "生成直连口令失败：${friendly(err)}")
                    }
            }, "landrop-wan-invite").start()
        }

        @JavascriptInterface
        fun connectP2PTicket(ticket: String) {
            Thread({
                runCatching { engine.wan.connectP2PTicket(ticket) }
                    .onSuccess { res ->
                        val stage = res.optString("stage", "")
                        val replyTicket = res.optString("replyTicket", "")
                        logDiag("已发起 P2P 直连（stage=$stage）")
                        runOnUiThread {
                            pushStateToWeb()
                            if (stage == "already_connected") {
                                emitEvent("toast", "已与对方建立 P2P 直连，无需再粘贴回复口令")
                            } else if (replyTicket.isNotBlank()) {
                                emitEvent("wanReply", "已生成回执口令，请发回给对方完成双向打洞", mapOf("ticket" to replyTicket))
                            } else {
                                emitEvent("toast", "正在尝试 UDP 打洞直连…")
                            }
                        }
                    }
                    .onFailure { err ->
                        emitEvent("toast", "直连失败：${friendly(err)}")
                    }
            }, "landrop-wan-connect").start()
        }

        @JavascriptInterface
        fun connectWanCode(code: String) {
            Thread({
                runCatching { engine.wan.connectCode(code) }
                    .onSuccess {
                        logDiag("已通过短口令发起跨公网连接")
                        runOnUiThread {
                            pushStateToWeb()
                            emitEvent("toast", "正在优先尝试 P2P 直连，超时将自动切换密文中继…")
                        }
                    }
                    .onFailure { err ->
                        emitEvent("toast", "短口令连接失败：${friendly(err)}")
                    }
            }, "landrop-wan-code").start()
        }

        @JavascriptInterface
        fun refreshWanCode() {
            engine.wan.refreshCode()
            runOnUiThread {
                pushStateToWeb()
                emitEvent("toast", "已刷新本机公网短口令")
            }
        }

        @JavascriptInterface
        fun saveWanRelay(url: String, token: String) {
            Thread({
                runCatching { engine.wan.saveRelay(url, token.takeIf { it.isNotEmpty() }) }
                    .onSuccess { res ->
                        val ok = res.optBoolean("relayOk", false)
                        val cleaned = res.optString("relayUrl", "")
                        val msg = when {
                            cleaned.isBlank() -> "已清除中继节点配置"
                            ok -> "中继节点已连通（${res.optInt("latencyMs", 0)}ms）"
                            else -> "中继节点无响应，请检查地址与 TLS"
                        }
                        runOnUiThread {
                            pushStateToWeb()
                            emitEvent("toast", msg)
                        }
                    }
                    .onFailure { err ->
                        runOnUiThread {
                            pushStateToWeb()
                            emitEvent("toast", "中继保存/测速失败：${friendly(err)}")
                        }
                    }
            }, "landrop-wan-relay").start()
        }

        @JavascriptInterface
        fun disconnectWan(deviceId: String) {
            engine.wan.disconnect(deviceId, notify = true)
            logDiag("已断开跨公网会话：$deviceId")
            runOnUiThread {
                pushStateToWeb()
                emitEvent("toast", "已断开跨公网连接")
            }
        }

        @JavascriptInterface
        fun connectTunnel(rawLink: String) {
            connectTunnelFromUi(rawLink)
        }

        @JavascriptInterface
        fun scanTunnelQr() {
            runOnUiThread {
                if (ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                    qrScanLauncher.launch(Intent(this@MainActivity, QrScanActivity::class.java))
                } else {
                    cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                }
            }
        }

        @JavascriptInterface
        fun pasteAndConnectTunnel() {
            runOnUiThread {
                val cm = getSystemService(android.content.ClipboardManager::class.java)
                val text = cm?.primaryClip?.getItemAt(0)?.coerceToText(this@MainActivity)?.toString()?.trim().orEmpty()
                if (text.isBlank()) {
                    emitEvent("toast", "剪贴板为空，请先复制电脑端的 HTTPS 隧道链接")
                    return@runOnUiThread
                }
                connectTunnelFromUi(text)
            }
        }

        @JavascriptInterface
        fun disconnectTunnel(deviceId: String) {
            engine.tunnel.disconnect(deviceId)
            logDiag("已断开 HTTPS 隧道：$deviceId")
            runOnUiThread {
                pushStateToWeb()
                emitEvent("toast", "已断开 HTTPS 隧道连接")
            }
        }

        @JavascriptInterface
        fun removeManualPeer(addr: String) {
            engine.removeManualPeer(addr)
            runOnUiThread {
                pushStateToWeb()
                emitEvent("toast", "已移除地址：$addr")
            }
        }
    }

    private fun connectTunnelFromUi(rawLink: String) {
        emitEvent("tunnelConnecting", "", mapOf("active" to "true"))
        emitEvent("toast", "正在校验设备签名并连接 HTTPS 隧道…")
        Thread({
            runCatching { engine.tunnel.connect(rawLink) }
                .onSuccess { res ->
                    val name = res.optString("deviceName", "远程设备")
                    val pid = res.optString("deviceId", "")
                    logDiag("已通过 HTTPS 隧道连接：$name")
                    runOnUiThread {
                        emitEvent("tunnelConnecting", "", mapOf("active" to "false"))
                        pushStateToWeb()
                        val peer = engine.uiState().peers.firstOrNull { it.deviceId == pid }
                        if (peer != null && !engine.isTrusted(peer)) {
                            emitEvent("openTrust", "", mapOf("deviceId" to pid))
                        } else {
                            if (peer != null && engine.isTrusted(peer)) {
                                engine.selectPeer(peer)
                                pushStateToWeb()
                            }
                            emitEvent("toast", "已连接「$name」（HTTPS 隧道）")
                        }
                    }
                }
                .onFailure { err ->
                    logDiag("HTTPS 隧道连接失败：${friendly(err)}")
                    runOnUiThread {
                        emitEvent("tunnelConnecting", "", mapOf("active" to "false"))
                        emitEvent("toast", "隧道连接失败：${friendly(err)}")
                    }
                }
        }, "landrop-tunnel-connect").start()
    }

    private fun pushPeerShared(peerId: String, files: List<SharedFile>, error: String) {
        if (!pageLoaded || isFinishing || isDestroyed) return
        val arr = JSONArray()
        for (f in files) {
            arr.put(
                JSONObject()
                    .put("name", f.name)
                    .put("relPath", f.relPath)
                    .put("size", f.size)
                    .put("sizeText", f.sizeText)
                    .put("mtime", f.mtime)
            )
        }
        val payload = JSONObject()
            .put("peerId", peerId)
            .put("error", error)
            .put("files", arr)
            .toString()
        webView.evaluateJavascript("window.__onPeerShared && window.__onPeerShared(${JSONObject.quote(payload)})", null)
    }

    // ---------------- Mutual Trust & File Sending ----------------
    private fun withMutualTrust(peer: Peer, onReady: () -> Unit) {
        if (!engine.isTrusted(peer)) {
            emitEvent("openTrust", "", mapOf("deviceId" to peer.deviceId))
            return
        }
        engine.probeTrust(peer) { result ->
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                result.onSuccess {
                    val stillOnline = engine.uiState().peers.any {
                        it.deviceId == peer.deviceId && it.url == peer.url && it.fingerprint == peer.fingerprint
                    }
                    if (stillOnline && engine.isTrusted(peer)) onReady()
                    else emitEvent("toast", "设备已离线或发生变化，请重新选择")
                }.onFailure { error ->
                    if (error is AuthException) {
                        pendingRemoteTrustRetry = { withMutualTrust(peer, onReady) }
                        emitEvent(
                            "remoteUntrusted",
                            "",
                            mapOf(
                                "deviceName" to engine.deviceName,
                                "peerName" to peer.deviceName,
                                "fingerprint" to engine.fingerprint,
                            ),
                        )
                    } else {
                        emitEvent("toast", "验证失败：${friendly(error)}")
                    }
                }
            }
        }
    }

    private fun sendUris(peer: Peer, uris: List<Uri>) {
        withMutualTrust(peer) {
            engine.sendFiles(peer, uris)
            emitEvent("toast", "开始发送 ${uris.size} 个文件给 ${peer.deviceName}")
            pushStateToWeb()
        }
    }

    // ---------------- Open Received Files ----------------
    private fun openSavedTimelineItem(item: TimelineItem) {
        try {
            val uri: Uri = when {
                item.savedUri.isNotBlank() -> Uri.parse(item.savedUri)
                item.savedPath.isNotBlank() -> {
                    val f = File(item.savedPath)
                    if (!f.exists()) throw java.io.FileNotFoundException("文件已不存在")
                    FileProvider.getUriForFile(this, "$packageName.files", f)
                }
                else -> throw java.io.FileNotFoundException("没有保存位置")
            }
            val mime = contentResolver.getType(uri)
                ?: MimeTypeMap.getSingleton().getMimeTypeFromExtension(
                    item.filename.substringAfterLast('.', "").lowercase(Locale.US)
                )
                ?: "*/*"
            val view = Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            startActivity(Intent.createChooser(view, "打开 ${item.filename}"))
        } catch (e: Exception) {
            emitEvent("toast", "无法打开：${friendly(e)}")
        }
    }

    // ---------------- Sharing From Other Apps ----------------
    private fun handleShareIntent(intent: Intent?) {
        if (intent == null) return
        val action = intent.action ?: return
        if (action == Intent.ACTION_VIEW) {
            val data = intent.data
            if (data != null && data.scheme.equals("landrop", ignoreCase = true)) {
                connectTunnelFromUi(data.toString())
            }
            return
        }
        if (action != Intent.ACTION_SEND && action != Intent.ACTION_SEND_MULTIPLE) return
        val uris = ArrayList<Uri>()
        if (action == Intent.ACTION_SEND) {
            @Suppress("DEPRECATION")
            val single: Uri? = if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                intent.getParcelableExtra(Intent.EXTRA_STREAM)
            }
            if (single != null) uris += single
        } else {
            @Suppress("DEPRECATION")
            val many: ArrayList<Uri>? = if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
            }
            if (many != null) uris.addAll(many)
        }
        if (uris.any { it.scheme != "content" || it.authority == "$packageName.files" }) {
            toast("无法读取此分享链接，请在 LanDrop 中选择文件")
            return
        }
        val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
        if (uris.isEmpty() && !text.isNullOrBlank()) {
            val trimmed = text.trim()
            if (trimmed.startsWith("landrop://", ignoreCase = true) ||
                (trimmed.startsWith("https://", ignoreCase = true) && trimmed.contains("#ld=", ignoreCase = true))
            ) {
                connectTunnelFromUi(trimmed)
                return
            }
        }
        if (uris.isEmpty() && text.isNullOrBlank()) return
        window.decorView.post { showShareTargets(uris, text) }
    }

    private fun applyWallpaperAsync(uriStr: String) {
        mediaPool.execute {
            val dataUrl = mediaBrowser.getFullImageDataUrl(uriStr, maxPx = 1080)
            runOnUiThread {
                if (dataUrl.isNullOrBlank()) {
                    emitEvent("toast", "无法读取所选图片")
                } else {
                    emitEvent("wallpaperApplied", "", mapOf("dataUrl" to dataUrl))
                }
            }
        }
    }

    private fun showShareTargets(uris: List<Uri>, text: String?) {
        if (isFinishing || isDestroyed) return
        pendingShareUris = uris
        pendingShareText = text
        val summary = buildString {
            if (uris.isNotEmpty()) append("${uris.size} 个文件")
            if (uris.isNotEmpty() && !text.isNullOrBlank()) append(" + ")
            if (!text.isNullOrBlank()) append("1 段文字")
        }
        pendingShareSummary = summary
        if (pageLoaded) {
            emitEvent("openShareSheet", "", mapOf("summary" to summary))
        }
    }

    private fun sendSharedIntent(peer: Peer, uris: List<Uri>, text: String?) {
        withMutualTrust(peer) {
            if (uris.isNotEmpty()) {
                engine.sendFiles(peer, uris)
                emitEvent("toast", "开始发送 ${uris.size} 个文件给 ${peer.deviceName}")
            }
            if (!text.isNullOrBlank()) {
                if (!engine.sendText(peer, text)) emitEvent("toast", "文本内容过大，请以文件形式发送")
                else if (uris.isEmpty()) emitEvent("toast", "正在发送文字给 ${peer.deviceName}")
            }
            pushStateToWeb()
        }
    }

    // ---------------- Service & Permissions ----------------
    private fun startTransferService() {
        val intent = Intent(this, LanDropService::class.java)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ContextCompat.startForegroundService(this, intent)
            else startService(intent)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            runCatching { notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS) }
        }
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private fun friendly(e: Throwable): String = when (e) {
        is java.net.SocketTimeoutException -> "连接超时，对方可能已离开"
        is java.net.ConnectException -> "无法连接，对方可能已离开"
        is java.net.UnknownHostException -> "找不到对方设备地址"
        else -> e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
    }
}
