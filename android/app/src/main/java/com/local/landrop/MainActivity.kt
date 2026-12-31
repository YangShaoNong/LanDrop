package com.local.landrop

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.webkit.MimeTypeMap
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import java.io.File
import java.util.Locale

private data class Palette(
    val dark: Boolean,
    val bg: Int,
    val surface: Int,
    val surface2: Int,
    val bubbleIn: Int,
    val text: Int,
    val muted: Int,
    val primary: Int,
    val onPrimary: Int,
    val border: Int,
    val input: Int,
    val danger: Int,
    val success: Int,
    val scrim: Int,
)

class MainActivity : AppCompatActivity() {
    private lateinit var engine: LanDropEngine
    private lateinit var prefs: SharedPreferences
    private lateinit var pal: Palette

    private lateinit var root: FrameLayout
    private lateinit var mainColumn: LinearLayout
    private lateinit var topBar: LinearLayout
    private lateinit var timelineScroll: ScrollView
    private lateinit var timelineContainer: LinearLayout
    private lateinit var composerContainer: LinearLayout
    private lateinit var attachButton: TextView
    private lateinit var messageEdit: EditText
    private lateinit var sendButton: TextView
    private lateinit var subtitleText: TextView

    private lateinit var scrim: View
    private lateinit var drawer: LinearLayout
    private lateinit var drawerHeader: LinearLayout
    private lateinit var drawerFooter: LinearLayout
    private lateinit var drawerBody: LinearLayout
    private lateinit var drawerThemeButton: TextView
    private lateinit var selfNameText: TextView
    private lateinit var selfIpText: TextView
    private lateinit var selfStatusText: TextView
    private lateinit var peersContainer: LinearLayout

    private var drawerWidthPx = 0
    private var drawerOpen = false
    private var localSharedDialog: AlertDialog? = null
    private var settingsReceiveValue: TextView? = null
    private var settingsConflictValue: TextView? = null
    private var receiveDirDialog: AlertDialog? = null

    private var lastPeerSig = ""
    private var lastSelfSig = ""
    private var lastTimelineSig = "__initial__"
    private var lastTimelineLastId = -1L

    private val handler = Handler(Looper.getMainLooper())
    private val ticker = object : Runnable {
        override fun run() {
            if (!isFinishing && !isDestroyed) render()
            handler.postDelayed(this, 300)
        }
    }

    private var pendingFileId: String? = null
    private var pendingFileFingerprint: String? = null
    private var pendingFileUrl: String? = null
    private val sendFilesLauncher = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        val id = pendingFileId
        val url = pendingFileUrl
        val fingerprint = pendingFileFingerprint
        pendingFileFingerprint = null
        pendingFileId = null
        pendingFileUrl = null
        if (uris.isNullOrEmpty()) return@registerForActivityResult
        val target = engine.selectedPeer()
        if (target == null || target.deviceId != id || target.url != url || target.fingerprint != fingerprint) {
            toast("原设备已离线或发生变化，未发送文件，请重新选择")
            openDrawer()
            return@registerForActivityResult
        }
        sendUris(target, uris)
    }

    private val sharedImportLauncher = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNullOrEmpty()) return@registerForActivityResult
        val d = localSharedDialog
        toast("正在加入共享箱…")
        engine.importToShared(uris) { count, error ->
            runOnUiThread {
                if (d?.isShowing == true) {
                    d.dismiss()
                    showLocalSharedDialog()
                }
                if (error != null) toast("已加入 $count 个，部分失败：$error") else toast("已加入共享箱：$count 个文件")
            }
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    private val receiveDirPickerLauncher = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val label = engine.fileStore.setCustomReceiveDir(uri)
            toast("接收位置已改为 $label")
            settingsReceiveValue?.text = label
            refreshReceiveDirDialog()
            render()
        } catch (e: Exception) {
            toast("无法使用所选文件夹：${friendly(e)}")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pendingFileId = savedInstanceState?.getString("file_target_id")
        pendingFileFingerprint = savedInstanceState?.getString("file_target_fingerprint")
        pendingFileUrl = savedInstanceState?.getString("file_target_url")
        supportActionBar?.hide()
        engine = LanDropEngine.get(applicationContext)
        prefs = getSharedPreferences(LanDropEngine.PREFS, Context.MODE_PRIVATE)
        pal = makePalette()
        drawerWidthPx = minOf(dp(332), (resources.displayMetrics.widthPixels * 0.86f).toInt())

        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = Color.TRANSPARENT
        val controller = WindowCompat.getInsetsController(window, window.decorView)
        controller.isAppearanceLightStatusBars = !pal.dark
        controller.isAppearanceLightNavigationBars = !pal.dark

        root = FrameLayout(this).apply { setBackgroundColor(pal.bg) }
        setContentView(root)
        val barController = WindowCompat.getInsetsController(window, window.decorView)
        barController.isAppearanceLightStatusBars = !pal.dark
        barController.isAppearanceLightNavigationBars = !pal.dark
        buildUi()
        applyWindowInsets()

        requestNotificationPermissionIfNeeded()
        if (savedInstanceState == null) handleShareIntent(intent)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (drawerOpen) closeDrawer() else finish()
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
        engine.resumeNetworking()
        engine.rescanNow()
        startTransferService()
        handler.removeCallbacks(ticker)
        handler.post(ticker)
    }

    override fun onStop() {
        super.onStop()
        handler.removeCallbacks(ticker)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleShareIntent(intent)
    }

    // ---------------- theme & insets ----------------
    private fun makePalette(): Palette {
        val mode = prefs.getString("theme_mode", "auto") ?: "auto"
        val dark = when (mode) {
            "dark" -> true
            "light" -> false
            else -> (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
        }
        return if (dark) Palette(
            dark = true,
            bg = 0xFF0A1020.toInt(), surface = 0xFF121B2D.toInt(), surface2 = 0xFF1B263B.toInt(),
            bubbleIn = 0xFF1B263B.toInt(), text = 0xFFEAF0FF.toInt(), muted = 0xFF93A0B8.toInt(),
            primary = 0xFF4D7BF3.toInt(), onPrimary = 0xFFFFFFFF.toInt(), border = 0xFF2A3852.toInt(),
            input = 0xFF111A2B.toInt(), danger = 0xFFFF9A9A.toInt(), success = 0xFF58D68D.toInt(),
            scrim = 0xAA000000.toInt(),
        ) else Palette(
            dark = false,
            bg = 0xFFF3F6FC.toInt(), surface = 0xFFFFFFFF.toInt(), surface2 = 0xFFEEF2FA.toInt(),
            bubbleIn = 0xFFFFFFFF.toInt(), text = 0xFF172033.toInt(), muted = 0xFF65728A.toInt(),
            primary = 0xFF3867F4.toInt(), onPrimary = 0xFFFFFFFF.toInt(), border = 0xFFD9E1EF.toInt(),
            input = 0xFFF7F9FD.toInt(), danger = 0xFFD54747.toInt(), success = 0xFF18A05A.toInt(),
            scrim = 0x660C1528.toInt(),
        )
    }

    private fun themeMode(): String = prefs.getString("theme_mode", "auto") ?: "auto"

    private fun applyThemeMode(mode: String) {
        prefs.edit().putString("theme_mode", mode).apply()
        val target = when (mode) {
            "light" -> AppCompatDelegate.MODE_NIGHT_NO
            "dark" -> AppCompatDelegate.MODE_NIGHT_YES
            else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
        }
        if (AppCompatDelegate.getDefaultNightMode() == target) recreate()
        else AppCompatDelegate.setDefaultNightMode(target)
    }

    private fun themeLabel(): String = when (themeMode()) {
        "light" -> "☀️ 浅色"
        "dark" -> "🌙 深色"
        else -> "🌓 自动"
    }

    private fun conflictPolicyLabel(): String = when (engine.conflictPolicy()) {
        "skip" -> "跳过已存在"
        "overwrite" -> "覆盖原文件"
        else -> "自动重命名"
    }

    private fun showConflictPolicyDialog() {
        val policies = arrayOf("rename", "skip", "overwrite")
        val labels = arrayOf("自动重命名（默认）", "跳过已存在文件", "覆盖原文件")
        val current = policies.indexOf(engine.conflictPolicy()).coerceAtLeast(0)
        AlertDialog.Builder(this)
            .setTitle("同名文件冲突策略")
            .setSingleChoiceItems(labels, current) { dialog, which ->
                dialog.dismiss()
                engine.setConflictPolicy(policies[which])
                settingsConflictValue?.text = conflictPolicyLabel() + "  ›"
                toast("冲突策略已设为：${conflictPolicyLabel()}")
                render()
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun applyWindowInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            topBar.setPadding(dp(8), bars.top + dp(6), dp(10), dp(6))
            composerContainer.setPadding(dp(10), dp(6), dp(8), dp(8) + maxOf(bars.bottom, ime.bottom))
            drawerHeader.setPadding(dp(16), bars.top + dp(14), dp(12), dp(8))
            drawerFooter.setPadding(dp(16), dp(8), dp(16), bars.bottom + dp(12))
            insets
        }
        ViewCompat.requestApplyInsets(root)
    }

    // ---------------- build UI ----------------
    private fun buildUi() {
        mainColumn = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
        }
        buildTopBar()
        timelineScroll = ScrollView(this).apply {
            isFillViewport = true
            clipToPadding = false
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
        }
        timelineContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(8), dp(12), dp(12))
            layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
        timelineScroll.addView(timelineContainer)
        mainColumn.addView(timelineScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        buildComposer()
        root.addView(mainColumn)

        scrim = View(this).apply {
            setBackgroundColor(pal.scrim)
            visibility = View.GONE
            contentDescription = "关闭侧边栏"
            setOnClickListener { closeDrawer() }
            layoutParams = FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
        }
        root.addView(scrim)
        buildDrawer()
    }

    private fun buildTopBar() {
        topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(pal.bg)
        }
        val menu = TextView(this).apply {
            text = "☰"
            textSize = 23f
            setTextColor(pal.text)
            gravity = Gravity.CENTER
            contentDescription = "打开设备列表"
            setOnClickListener { if (drawerOpen) closeDrawer() else openDrawer() }
        }
        topBar.addView(menu, LinearLayout.LayoutParams(dp(42), dp(44)))
        val avatar = TextView(this).apply {
            text = "⇄"
            textSize = 19f
            setTextColor(pal.onPrimary)
            gravity = Gravity.CENTER
            background = rounded(pal.primary, 12)
        }
        val avatarParams = LinearLayout.LayoutParams(dp(38), dp(38)).apply { marginEnd = dp(10) }
        topBar.addView(avatar, avatarParams)
        val titleWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val title = TextView(this).apply {
            text = "LanDrop"
            textSize = 19f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(pal.text)
        }
        subtitleText = TextView(this).apply {
            text = "正在寻找附近设备…"
            textSize = 11.5f
            setTextColor(pal.muted)
            maxLines = 1
        }
        titleWrap.addView(title)
        titleWrap.addView(subtitleText)
        topBar.addView(titleWrap)
        val shared = TextView(this).apply {
            text = "共享箱"
            textSize = 12.5f
            setTextColor(pal.text)
            gravity = Gravity.CENTER
            setPadding(dp(13), dp(8), dp(13), dp(8))
            background = rounded(pal.surface2, 15, pal.border)
            setOnClickListener { showLocalSharedDialog() }
        }
        topBar.addView(shared, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = dp(6) })
        mainColumn.addView(topBar, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    }

    private fun buildComposer() {
        composerContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(pal.bg)
        }
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.BOTTOM
        }
        attachButton = TextView(this).apply {
            text = "📎"
            textSize = 19f
            gravity = Gravity.CENTER
            contentDescription = "发送文件"
            background = rounded(pal.surface, 18, pal.border)
            setOnClickListener { pickFilesForSending() }
        }
        row.addView(attachButton, LinearLayout.LayoutParams(dp(44), dp(44)).apply { marginEnd = dp(7) })

        val inputWrap = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(pal.input, 20, pal.border)
            setPadding(dp(14), 0, dp(8), 0)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        messageEdit = EditText(this).apply {
            hint = "发消息或添加文件…"
            setHintTextColor(pal.muted)
            setTextColor(pal.text)
            textSize = 15f
            background = null
            setPadding(0, dp(10), 0, dp(10))
            minHeight = dp(44)
            maxLines = 5
            isSingleLine = false
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
            imeOptions = EditorInfo.IME_ACTION_SEND
            setOnEditorActionListener { _, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_SEND) {
                    sendCurrentText(); true
                } else false
            }
        }
        inputWrap.addView(messageEdit, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        row.addView(inputWrap)

        sendButton = TextView(this).apply {
            text = "发送"
            textSize = 14f
            setTextColor(pal.onPrimary)
            gravity = Gravity.CENTER
            background = rounded(pal.primary, 20)
            setOnClickListener { sendCurrentText() }
        }
        row.addView(sendButton, LinearLayout.LayoutParams(dp(62), dp(44)).apply { marginStart = dp(7) })
        composerContainer.addView(row, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        mainColumn.addView(composerContainer, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    }

    private fun buildDrawer() {
        drawer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(pal.surface)
            elevation = dp(14).toFloat()
            isClickable = true
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(drawerWidthPx, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.START)
        }
        drawerHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val logo = TextView(this).apply {
            text = "⇄"
            textSize = 20f
            setTextColor(pal.onPrimary)
            gravity = Gravity.CENTER
            background = rounded(pal.primary, 13)
        }
        drawerHeader.addView(logo, LinearLayout.LayoutParams(dp(40), dp(40)).apply { marginEnd = dp(9) })
        val brandWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        brandWrap.addView(TextView(this).apply {
            text = "LanDrop"
            textSize = 18f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(pal.text)
        })
        brandWrap.addView(TextView(this).apply {
            text = "像聊天一样传文件"
            textSize = 11f
            setTextColor(pal.muted)
        })
        drawerHeader.addView(brandWrap)
        drawerThemeButton = TextView(this).apply {
            text = themeLabel()
            textSize = 11f
            setTextColor(pal.text)
            gravity = Gravity.CENTER
            setPadding(dp(9), dp(6), dp(9), dp(6))
            background = rounded(pal.surface2, 13, pal.border)
            setOnClickListener { showThemeDialog() }
        }
        drawerHeader.addView(drawerThemeButton)
        val settings = TextView(this).apply {
            text = "⚙️"
            textSize = 18f
            gravity = Gravity.CENTER
            contentDescription = "设置"
            setOnClickListener { showSettingsDialog() }
        }
        drawerHeader.addView(settings, LinearLayout.LayoutParams(dp(34), dp(36)).apply { marginStart = dp(3) })
        drawer.addView(drawerHeader, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        drawerBody = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(4), dp(14), dp(16))
            layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
        scroll.addView(drawerBody)
        drawer.addView(scroll)

        // Self strip: shows that this phone itself is the transfer endpoint.
        val selfCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(13), dp(11), dp(13), dp(11))
            background = rounded(pal.surface2, 16, pal.border)
            setOnClickListener { copySelfAddress() }
        }
        val selfTop = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val dot = TextView(this).apply { text = "●"; textSize = 11f; setTextColor(pal.success) }
        selfTop.addView(dot)
        selfNameText = TextView(this).apply {
            text = "本机"
            textSize = 15f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(pal.text)
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(5) }
            setOnClickListener { copySelfAddress() }
        }
        selfTop.addView(selfNameText)
        val badge = TextView(this).apply {
            text = "本机"
            textSize = 10f
            setTextColor(pal.onPrimary)
            gravity = Gravity.CENTER
            setPadding(dp(7), dp(3), dp(7), dp(3))
            background = rounded(pal.primary, 9)
        }
        selfTop.addView(badge)
        selfCard.addView(selfTop)
        selfIpText = TextView(this).apply {
            textSize = 12.5f
            setTextColor(pal.primary)
            setPadding(0, dp(4), 0, 0)
            text = "正在获取本机地址…"
        }
        selfCard.addView(selfIpText)
        selfStatusText = TextView(this).apply {
            textSize = 11f
            setTextColor(pal.muted)
            setPadding(0, dp(2), 0, 0)
        }
        selfCard.addView(selfStatusText)
        drawerBody.addView(selfCard, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(15) })

        val peersHeader = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        peersHeader.addView(TextView(this).apply {
            text = "附近设备"
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(pal.text)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        peersHeader.addView(TextView(this).apply {
            text = "刷新"
            textSize = 12f
            setTextColor(pal.primary)
            setPadding(dp(8), dp(4), 0, dp(4))
            setOnClickListener { engine.rescanNow(); toast("正在重新寻找设备…") }
        })
        drawerBody.addView(peersHeader, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(4) })

        peersContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        drawerBody.addView(peersContainer, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        val manualBtn = TextView(this).apply {
            text = "＋ 手动连接设备"
            textSize = 13f
            setTextColor(pal.text)
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(11), dp(12), dp(11))
            background = rounded(pal.surface2, 14, pal.border)
            setOnClickListener { showManualDialog() }
        }
        drawerBody.addView(manualBtn, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        val remoteShared = TextView(this).apply {
            text = "🖥️  浏览其他设备的共享箱"
            textSize = 13f
            setTextColor(pal.text)
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(11), dp(12), dp(11))
            background = rounded(pal.surface2, 14, pal.border)
            setOnClickListener { showRemoteSharedFlow() }
        }
        drawerBody.addView(remoteShared, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })

        drawerFooter = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val shareBtn = TextView(this).apply {
            text = "📤  共享我的文件"
            textSize = 15f
            setTextColor(pal.onPrimary)
            setTypeface(typeface, Typeface.BOLD)
            gravity = Gravity.CENTER
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = rounded(pal.primary, 17)
            setOnClickListener { sharedImportLauncher.launch(arrayOf("*/*")) }
        }
        drawerFooter.addView(shareBtn, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        drawerFooter.addView(TextView(this).apply {
            text = "只有已获本机信任的设备可查看并下载"
            textSize = 10.5f
            setTextColor(pal.muted)
            gravity = Gravity.CENTER
            setPadding(0, dp(7), 0, 0)
        })
        drawer.addView(drawerFooter, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        root.addView(drawer)
    }

    // ---------------- drawer & dialogs ----------------
    private fun openDrawer() {
        if (drawerOpen) return
        hideKeyboard()
        drawerOpen = true
        scrim.visibility = View.VISIBLE
        scrim.alpha = 0f
        scrim.animate().alpha(1f).setDuration(180).start()
        drawer.visibility = View.VISIBLE
        drawer.translationX = -drawerWidthPx.toFloat()
        drawer.animate().translationX(0f).setDuration(190).start()
        render()
    }

    private fun closeDrawer() {
        if (!drawerOpen) return
        drawerOpen = false
        hideKeyboard()
        scrim.animate().alpha(0f).setDuration(150).withEndAction {
            if (!drawerOpen) scrim.visibility = View.GONE
        }.start()
        drawer.animate().translationX(-drawerWidthPx.toFloat()).setDuration(180).withEndAction {
            if (!drawerOpen) drawer.visibility = View.GONE
        }.start()
    }

    private fun showThemeDialog() {
        val modes = arrayOf("auto", "light", "dark")
        val labels = arrayOf("自动（跟随系统）", "浅色", "深色")
        val current = modes.indexOf(themeMode()).coerceAtLeast(0)
        AlertDialog.Builder(this)
            .setTitle("外观主题")
            .setSingleChoiceItems(labels, current) { dialog, which ->
                dialog.dismiss()
                applyThemeMode(modes[which])
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun showSettingsDialog() {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(8), dp(22), 0)
        }
        val themeRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(8), 0, dp(10))
            setOnClickListener { showThemeDialog() }
        }
        themeRow.addView(TextView(this).apply {
            text = "外观主题"
            textSize = 14f
            setTextColor(pal.text)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        themeRow.addView(TextView(this).apply {
            text = themeLabel() + "  ›"
            textSize = 13f
            setTextColor(pal.primary)
        })
        container.addView(themeRow)
        val conflictRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(8), 0, dp(10))
            setOnClickListener { showConflictPolicyDialog() }
        }
        conflictRow.addView(TextView(this).apply {
            text = "同名文件冲突策略"
            textSize = 14f
            setTextColor(pal.text)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        val conflictVal = TextView(this).apply {
            text = conflictPolicyLabel() + "  ›"
            textSize = 13f
            setTextColor(pal.primary)
        }
        settingsConflictValue = conflictVal
        conflictRow.addView(conflictVal)
        container.addView(conflictRow)
        container.addView(label("接收文件保存位置"))
        val receiveRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(10), dp(10), dp(10))
            background = rounded(pal.input, 12, pal.border)
            setOnClickListener { showReceiveDirDialog() }
        }
        val receiveValue = TextView(this).apply {
            text = engine.fileStore.receiveDirLabel()
            textSize = 13.5f
            setTextColor(pal.primary)
            maxLines = 2
            ellipsize = android.text.TextUtils.TruncateAt.END
            setOnClickListener { showReceiveDirDialog() }
        }
        settingsReceiveValue = receiveValue
        receiveRow.addView(receiveValue, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        receiveRow.addView(TextView(this).apply {
            text = "修改 ›"
            textSize = 12.5f
            setTextColor(pal.primary)
            setPadding(dp(8), 0, 0, 0)
            setOnClickListener { showReceiveDirDialog() }
        })
        container.addView(receiveRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        container.addView(TextView(this).apply {
            text = "点击可选择手机里的其他文件夹，新接收的文件会保存到那里。"
            textSize = 11.5f
            setTextColor(pal.muted)
            setPadding(0, dp(3), 0, dp(2))
            setLineSpacing(0f, 1.15f)
        })
        container.addView(label("设备名称（对方看到的名称）"))
        val nameEdit = EditText(this).apply {
            setText(engine.deviceName)
            hint = "例如 小明的手机"
            textSize = 15f
            filters = arrayOf(InputFilter.LengthFilter(40))
            setSingleLine(true)
        }
        container.addView(nameEdit, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        addOwnFingerprint(container)
        container.addView(label("本机已信任的设备"))
        val trustedList = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        container.addView(trustedList)
        renderTrustedList(trustedList)
        container.addView(label("本机访问地址"))
        container.addView(TextView(this).apply {
            text = "https://${engine.uiState().ip}:${engine.port}"
            textSize = 13.5f
            setTextColor(pal.primary)
            setTextIsSelectable(true)
            setPadding(0, dp(2), 0, dp(8))
        })
        container.addView(TextView(this).apply {
            text = "手机自己运行传输服务。手机和电脑在同一 Wi-Fi 下时，可自动互相发现；电脑端也可用上面的地址手动连接手机。"
            textSize = 11.5f
            setTextColor(pal.muted)
            setLineSpacing(0f, 1.15f)
        })

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            addView(container)
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("设置")
            .setView(scroll)
            .setPositiveButton("保存", null)
            .setNegativeButton("取消", null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                engine.setDeviceName(nameEdit.text.toString())
                toast("设置已保存")
                dialog.dismiss()
                render()
            }
        }
        dialog.setOnDismissListener {
            settingsReceiveValue = null
            settingsConflictValue = null
        }
        dialog.show()
    }

    private fun fingerprintView(value: String) = TextView(this).apply {
        text = value.chunked(16).joinToString("\n") { it.chunked(4).joinToString(" ") }
        typeface = Typeface.MONOSPACE
        textDirection = View.TEXT_DIRECTION_LTR
        textSize = 15f
        setTextColor(pal.text)
        setTextIsSelectable(true)
        setPadding(dp(10), dp(8), dp(10), dp(8))
        background = rounded(pal.input, 12, pal.border)
    }

    private fun addOwnFingerprint(container: LinearLayout) {
        val value = engine.fingerprint
        container.addView(label("本机 TLS 证书指纹 · SHA-256"))
        container.addView(fingerprintView(value))
        container.addView(label("复制本机指纹").apply {
            setTextColor(pal.primary)
            setPadding(0, dp(10), 0, dp(10))
            setOnClickListener {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("LanDrop SHA-256", value))
                toast("已复制本机指纹")
            }
        })
    }

    private fun renderTrustedList(list: LinearLayout) {
        list.removeAllViews()
        val trusted = engine.uiState().trusted
        if (trusted.isEmpty()) list.addView(label("暂无。请在附近设备中选择对方，双方分别核对指纹并信任。"))
        for (device in trusted) {
            list.addView(label(device.deviceName).apply {
                setTextColor(pal.text)
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
            })
            list.addView(fingerprintView(device.fingerprint))
            list.addView(label("撤销信任").apply {
                setTextColor(pal.danger)
                setPadding(0, dp(10), 0, dp(10))
                setOnClickListener {
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle("撤销对此设备的信任？")
                        .setMessage("撤销后，对方将无法再发起传输或读取本机共享箱。再次使用前请重新核对指纹。\n\n${device.fingerprint}")
                        .setPositiveButton("撤销信任") { _, _ ->
                            engine.revokeTrust(device.deviceId)
                            renderTrustedList(list)
                            render()
                        }
                        .setNegativeButton("取消", null)
                        .show()
                }
            })
        }
    }

    private fun receiveDirMessage(): String = buildString {
        append("当前保存位置\n")
        append(engine.fileStore.receiveDirLabel())
        append("\n\n新接收的文件会保存到这里。\n点击“选择文件夹”可以随时修改。")
    }

    private fun showReceiveDirDialog() {
        val dialog = AlertDialog.Builder(this)
            .setTitle("接收文件保存位置")
            .setMessage(receiveDirMessage())
            .setPositiveButton("选择文件夹", null)
            .setNeutralButton("恢复默认", null)
            .setNegativeButton("关闭", null)
            .create()
        receiveDirDialog = dialog
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                receiveDirPickerLauncher.launch(null)
            }
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
                engine.fileStore.resetCustomReceiveDir()
                toast("已恢复默认接收位置：${FileStore.RECEIVE_DIR}")
                settingsReceiveValue?.text = engine.fileStore.receiveDirLabel()
                refreshReceiveDirDialog()
                render()
            }
            refreshReceiveDirDialog()
        }
        dialog.setOnDismissListener {
            if (receiveDirDialog === dialog) receiveDirDialog = null
        }
        dialog.show()
    }

    private fun refreshReceiveDirDialog() {
        val dialog = receiveDirDialog ?: return
        if (!dialog.isShowing) return
        dialog.setMessage(receiveDirMessage())
        val custom = engine.fileStore.hasCustomReceiveDir()
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL)?.apply {
            isEnabled = custom
            alpha = if (custom) 1f else 0.4f
        }
    }

    private fun label(text: String): TextView = TextView(this).apply {
        this.text = text
        textSize = 12f
        setTextColor(pal.muted)
        setPadding(0, dp(8), 0, dp(3))
    }

    private fun showManualDialog() {
        val input = EditText(this).apply {
            hint = "例如 192.168.1.20:8765"
            textSize = 15f
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine(true)
        }
        val wrap = FrameLayout(this).apply {
            setPadding(dp(22), dp(4), dp(22), 0)
            addView(input, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("手动连接设备")
            .setMessage("输入另一台设备上 LanDrop 显示的地址（同一 Wi-Fi 下也可以等待自动发现）。")
            .setView(wrap)
            .setPositiveButton("连接", null)
            .setNegativeButton("取消", null)
            .create()
        dialog.setOnShowListener {
            val positive = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            positive.setOnClickListener {
                val raw = input.text.toString().trim()
                if (raw.isEmpty()) { toast("请输入 IP:端口"); return@setOnClickListener }
                positive.isEnabled = false
                positive.text = "连接中…"
                engine.addManualPeer(raw) { result ->
                    runOnUiThread {
                        if (isDestroyed || isFinishing || !dialog.isShowing) return@runOnUiThread
                        result.onSuccess { peer ->
                            dialog.dismiss()
                            choosePeer(peer)
                        }.onFailure { e ->
                            positive.isEnabled = true
                            positive.text = "连接"
                            toast("连接失败：${friendly(e)}")
                        }
                    }
                }
            }
        }
        dialog.show()
        dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
    }

    private fun showLocalSharedDialog() {
        engine.refreshShared()
        val files = engine.uiState().shared
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(2), dp(18), 0)
        }
        val intro = TextView(this).apply {
            text = "本机信任的设备可以浏览并下载这里的所有文件。可在设置中撤销信任。"
            textSize = 12.5f
            setTextColor(pal.muted)
            setPadding(0, dp(4), 0, dp(8))
        }
        container.addView(intro)
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        if (files.isEmpty()) {
            list.addView(TextView(this).apply {
                text = "共享箱还是空的\n点下方按钮把文件放进来"
                textSize = 13f
                setTextColor(pal.muted)
                gravity = Gravity.CENTER
                setLineSpacing(0f, 1.3f)
                setPadding(0, dp(22), 0, dp(22))
            })
        } else {
            for (f in files) list.addView(sharedFileRow(f, isRemote = false, onDownload = null) {
                openSharedLocal(f)
            })
        }
        container.addView(list)
        val add = TextView(this).apply {
            text = "＋ 添加文件到共享箱"
            textSize = 14f
            setTextColor(pal.onPrimary)
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(11), dp(12), dp(11))
            background = rounded(pal.primary, 14)
        }
        container.addView(add, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        val dialog = AlertDialog.Builder(this)
            .setTitle("我的共享箱")
            .setView(ScrollView(this).apply { addView(container) })
            .setPositiveButton("关闭", null)
            .create()
        add.setOnClickListener {
            dialog.dismiss()
            sharedImportLauncher.launch(arrayOf("*/*"))
        }
        localSharedDialog = dialog
        dialog.show()
    }

    private fun sharedFileRow(
        file: SharedFile,
        isRemote: Boolean,
        onDownload: (() -> Unit)?,
        onOpen: () -> Unit,
    ): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(4), dp(9), dp(4), dp(9))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            setOnClickListener { onOpen() }
        }
        val icon = TextView(this).apply {
            text = fileIconFor(file.name)
            textSize = 20f
            gravity = Gravity.CENTER
            background = rounded(pal.surface2, 11)
        }
        row.addView(icon, LinearLayout.LayoutParams(dp(38), dp(38)).apply { marginEnd = dp(9) })
        val nameWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        nameWrap.addView(TextView(this).apply {
            text = file.name
            textSize = 13.5f
            setTextColor(pal.text)
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        })
        nameWrap.addView(TextView(this).apply {
            text = file.sizeText
            textSize = 11f
            setTextColor(pal.muted)
        })
        row.addView(nameWrap)
        if (isRemote && onDownload != null) {
            val dl = TextView(this).apply {
                text = "下载"
                textSize = 12.5f
                setTextColor(pal.onPrimary)
                gravity = Gravity.CENTER
                setPadding(dp(11), dp(6), dp(11), dp(6))
                background = rounded(pal.primary, 12)
                setOnClickListener { onDownload() }
            }
            row.addView(dl, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = dp(6) })
        } else {
            val delete = TextView(this).apply {
                text = "删除"
                textSize = 12f
                setTextColor(pal.danger)
                setPadding(dp(9), dp(6), dp(4), dp(6))
                setOnClickListener { confirmDeleteShared(file, row) }
            }
            row.addView(delete)
        }
        return row
    }

    private fun confirmDeleteShared(file: SharedFile, anchor: View) {
        AlertDialog.Builder(this)
            .setTitle("从共享箱删除")
            .setMessage(file.name)
            .setPositiveButton("删除") { _, _ ->
                val ok = engine.deleteShared(file.relPath)
                toast(if (ok) "已删除" else "删除失败")
                val d = localSharedDialog
                if (d?.isShowing == true) {
                    d.dismiss()
                    showLocalSharedDialog()
                } else if (anchor.isAttachedToWindow) {
                    showLocalSharedDialog()
                }
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun openSharedLocal(file: SharedFile) {
        try {
            val f = engine.fileStore.findShared(file.relPath) ?: throw java.io.FileNotFoundException("文件不存在")
            val uri = FileProvider.getUriForFile(this, "$packageName.files", f)
            openUri(uri, file.name)
        } catch (e: Exception) {
            toast("无法打开：${friendly(e)}")
        }
    }

    private fun showRemoteSharedFlow() {
        val peer = engine.selectedPeer()
        if (peer == null) {
            toast("请先选择一台在线设备")
            return
        }
        closeDrawer()
        withMutualTrust(peer) {
            toast("正在读取 ${peer.deviceName} 的共享箱…")
            engine.fetchRemoteShared(peer) { result ->
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    result.onSuccess { files -> showRemoteFilesDialog(peer, files) }
                        .onFailure { e -> toast("读取共享箱失败：${friendly(e)}") }
                }
            }
        }
    }

    private fun showRemoteFilesDialog(peer: Peer, files: List<SharedFile>) {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(2), dp(18), 0)
        }
        container.addView(TextView(this).apply {
            text = "${peer.deviceName} · ${peer.ip}"
            textSize = 12f
            setTextColor(pal.muted)
            setPadding(0, 0, 0, dp(8))
        })
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        if (files.isEmpty()) {
            list.addView(TextView(this).apply {
                text = "这个共享箱是空的\n对方把文件放进“共享我的文件”后，这里就能看到。"
                textSize = 13f
                setTextColor(pal.muted)
                gravity = Gravity.CENTER
                setLineSpacing(0f, 1.3f)
                setPadding(0, dp(24), 0, dp(24))
            })
        } else {
            for (f in files) list.addView(sharedFileRow(f, isRemote = true, onDownload = {
                // Dismiss via the dialog reference captured below using a tag on the container.
                (container.tag as? AlertDialog)?.dismiss()
                withMutualTrust(peer) {
                    engine.downloadShared(peer, f)
                    toast("开始下载 ${f.name}")
                }
            }) {
                toast("点击右侧“下载”保存到手机")
            })
        }
        container.addView(list)
        val dialog = AlertDialog.Builder(this)
            .setTitle("${peer.deviceName} 的共享箱")
            .setView(ScrollView(this).apply { addView(container) })
            .setPositiveButton("关闭", null)
            .create()
        container.tag = dialog
        dialog.show()
    }

    // ---------------- peer rows ----------------
    private fun renderPeers(peers: List<Peer>, selectedId: String?, trusted: List<TrustedPeer>) {
        val fingerprints = trusted.associate { it.deviceId to it.fingerprint }
        val sig = peers.joinToString("|") { "${it.deviceId}:${it.deviceName}:${it.ip}:${it.port}:${it.fingerprint}:${fingerprints[it.deviceId]}:${it.os}" } +
            "||" + selectedId
        if (sig == lastPeerSig) return
        lastPeerSig = sig
        peersContainer.removeAllViews()
        if (peers.isEmpty()) {
            val empty = TextView(this).apply {
                text = "暂未发现附近设备\n请在同一 Wi-Fi 下打开另一台设备的 LanDrop\n或点下方「＋ 手动连接设备」"
                textSize = 12.5f
                setTextColor(pal.muted)
                gravity = Gravity.CENTER
                setLineSpacing(0f, 1.35f)
                setPadding(dp(6), dp(22), dp(6), dp(22))
            }
            peersContainer.addView(empty, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            return
        }
        for (peer in peers) {
            val selected = peer.deviceId == selectedId
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(9), dp(8), dp(9), dp(8))
                background = if (selected) rounded(mix(pal.primary, pal.surface, 0.14f), 15, pal.primary) else rounded(pal.surface, 15)
                setOnClickListener { choosePeer(peer) }
            }
            val icon = TextView(this).apply {
                text = osIconFor(peer.os)
                textSize = 22f
                gravity = Gravity.CENTER
                background = rounded(if (selected) pal.surface else pal.surface2, 12)
            }
            row.addView(icon, LinearLayout.LayoutParams(dp(43), dp(43)).apply { marginEnd = dp(9) })
            val col = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            col.addView(TextView(this).apply {
                text = peer.deviceName
                textSize = 14.5f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(pal.text)
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
            })
            val known = fingerprints[peer.deviceId]
            col.addView(TextView(this).apply {
                text = "${peer.ip}:${peer.port}"
                textSize = 11.5f
                setTextColor(if (selected) pal.primary else pal.muted)
                maxLines = 1
            })
            col.addView(TextView(this).apply {
                text = when (known) {
                    null -> "点按核对指纹"
                    peer.fingerprint -> "本机已信任"
                    else -> "指纹已变更 · 已阻止"
                }
                textSize = 12f
                setTextColor(when (known) {
                    null -> pal.primary
                    peer.fingerprint -> pal.success
                    else -> pal.danger
                })
            })
            row.addView(col)
            if (selected) {
                row.addView(TextView(this).apply {
                    text = "✓"
                    textSize = 16f
                    setTextColor(pal.primary)
                })
            }
            peersContainer.addView(row, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(4); bottomMargin = dp(4)
            })
        }
    }

    // ---------------- rendering ----------------
    private fun render() {
        val state = engine.uiState()
        val selected = state.peers.firstOrNull { it.deviceId == state.selectedPeerId }

        subtitleText.text = when {
            state.peers.isEmpty() -> "正在寻找附近设备…"
            selected != null && engine.isTrusted(selected) -> "已选择 · ${selected.deviceName} · 点左上切换"
            selected != null -> "请点左上核对设备指纹"
            else -> "发现 ${state.peers.size} 台设备 · 点左上选择"
        }

        val receiveDir = engine.fileStore.receiveDirLabel()
        val selfSig = "${state.deviceName}|${state.ip}:${state.port}|${state.fingerprint}|$receiveDir"
        if (selfSig != lastSelfSig) {
            lastSelfSig = selfSig
            selfNameText.text = state.deviceName
            selfIpText.text = "${state.ip}:${state.port}  ·  点按复制"
            selfStatusText.text = "TLS 加密 · 设置中查看本机指纹\n接收保存到 $receiveDir"
            drawerThemeButton.text = themeLabel()
        }
        renderPeers(state.peers, state.selectedPeerId, state.trusted)
        renderTimelineIfNeeded(state)
    }

    private fun renderTimelineIfNeeded(state: UiState) {
        val sig = state.timeline.joinToString("|") {
            "${it.id}:${it.type}:${it.direction}:${it.peer}:${it.status}:${it.bytes}:${it.total}:${it.speedBps}:${it.etaSec}:${it.resumable}:${it.skipped}:${it.error}:${it.savedUri}:${it.savedPath}"
        }
        if (sig == lastTimelineSig) return
        lastTimelineSig = sig
        val atBottom = isNearBottom()
        timelineContainer.removeAllViews()
        if (state.timeline.isEmpty()) {
            timelineContainer.addView(buildEmptyTimeline())
            lastTimelineLastId = -1
            return
        }
        for (item in state.timeline) addTimelineItem(item)
        val newest = state.timeline.last().id
        if (atBottom || newest != lastTimelineLastId) scrollTimelineToBottom()
        lastTimelineLastId = newest
    }

    private fun buildEmptyTimeline(): View {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(22), dp(84), dp(22), dp(24))
        }
        box.addView(TextView(this).apply {
            text = "⇄"
            textSize = 34f
            setTextColor(pal.primary)
            gravity = Gravity.CENTER
            background = rounded(pal.surface2, 24, pal.border)
        }, LinearLayout.LayoutParams(dp(78), dp(78)))
        box.addView(TextView(this).apply {
            text = "像聊天一样，把文件送到另一台设备"
            textSize = 17f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(pal.text)
            gravity = Gravity.CENTER
            setPadding(0, dp(18), 0, dp(6))
        })
        box.addView(TextView(this).apply {
            text = "点左上角选择同一 Wi-Fi 下的设备\n双方分别核对设置中的指纹并信任\n\n点左下角 📎 选文件，或直接输入文字发送"
            textSize = 13f
            setTextColor(pal.muted)
            gravity = Gravity.CENTER
            setLineSpacing(0f, 1.35f)
        })
        return box
    }

    private fun addTimelineItem(item: TimelineItem) {
        val sent = item.direction == "sent"
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = if (sent) Gravity.END else Gravity.START
        }
        val maxBubble = minOf(dp(330), resources.displayMetrics.widthPixels - dp(46))
        val bubble = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(13), dp(10), dp(13), dp(8))
            background = rounded(if (sent) pal.primary else pal.bubbleIn, 19, if (sent) 0 else pal.border)
        }
        val bubbleLp = LinearLayout.LayoutParams(
            if (item.type == "text") ViewGroup.LayoutParams.WRAP_CONTENT else maxBubble,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        )
        bubble.layoutParams = bubbleLp

        if (item.type == "text") {
            val text = TextView(this).apply {
                text = item.text
                textSize = 15.5f
                setTextColor(if (sent) pal.onPrimary else pal.text)
                setLineSpacing(0f, 1.2f)
                maxWidth = maxBubble - dp(26)
                setTextIsSelectable(false)
                setPadding(0, 0, 0, dp(2))
            }
            bubble.addView(text)
            val status = when (item.status) {
                "active" -> "发送中…"
                "error" -> "✗ " + item.error.ifBlank { "发送失败" }
                else -> ""
            }
            val direction = (if (sent) "发给 " else "来自 ") + item.peer.ifBlank { "未知设备" }
            val meta = TextView(this).apply {
                this.text = listOf(direction, status, formatClock(item.timestamp)).filter { it.isNotEmpty() }.joinToString(" · ")
                maxWidth = maxBubble - dp(26)
                textSize = 10.5f
                setTextColor(
                    if (sent) {
                        if (item.status == "error") 0xFFFFD6D6.toInt() else 0xFFDDE8FF.toInt()
                    } else {
                        if (item.status == "error") pal.danger else pal.muted
                    }
                )
                gravity = Gravity.END
                setPadding(dp(12), dp(2), 0, 0)
            }
            bubble.addView(meta)
        } else {
            addFileBubbleContent(bubble, item, sent, maxBubble)
            if (item.status == "done" && !sent && (item.savedUri.isNotBlank() || item.savedPath.isNotBlank())) {
                bubble.setOnClickListener { openSavedTimelineItem(item) }
            }
        }
        row.addView(bubble)
        timelineContainer.addView(row, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(4); bottomMargin = dp(4)
        })
    }

    private fun addFileBubbleContent(bubble: LinearLayout, item: TimelineItem, sent: Boolean, maxBubble: Int) {
        val mainColor = if (sent) pal.onPrimary else pal.text
        val subColor = if (sent) 0xFFDDE8FF.toInt() else pal.muted
        val errorColor = if (sent) 0xFFFFD6D6.toInt() else pal.danger
        val header = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val icon = TextView(this).apply {
            text = fileIconFor(item.filename)
            textSize = 22f
            gravity = Gravity.CENTER
            background = rounded(if (sent) 0x33FFFFFF else pal.surface2, 12)
        }
        header.addView(icon, LinearLayout.LayoutParams(dp(42), dp(42)).apply { marginEnd = dp(9) })
        val name = TextView(this).apply {
            text = item.filename.ifBlank { "文件" }
            textSize = 14f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(mainColor)
            maxLines = 2
            ellipsize = android.text.TextUtils.TruncateAt.END
            maxWidth = maxBubble - dp(90)
        }
        header.addView(name)
        bubble.addView(header)

        if (item.status == "active" || item.status == "paused") {
            val progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
                max = 1000
                setPadding(0, 0, 0, 0)
                minimumHeight = dp(4)
                if (item.total > 0) {
                    isIndeterminate = false
                    progress = ((item.bytes * 1000L) / item.total).coerceIn(0L, 1000L).toInt()
                } else {
                    isIndeterminate = item.status == "active"
                }
                progressTintList = ColorStateList.valueOf(
                    if (item.status == "paused") {
                        if (sent) 0xAAFFFFFF.toInt() else pal.muted
                    } else {
                        if (sent) Color.WHITE else pal.primary
                    }
                )
                progressBackgroundTintList = ColorStateList.valueOf(if (sent) 0x55FFFFFF else pal.border)
            }
            bubble.addView(progress, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(5)).apply {
                topMargin = dp(9); bottomMargin = dp(4)
            })
        }

        val elapsed = maxOf(1L, System.currentTimeMillis() - item.timestamp)
        val effectiveBps = when {
            item.speedBps > 0L -> item.speedBps
            item.status == "active" && item.total > 0 && elapsed > 350 -> (item.bytes * 1000L) / elapsed
            else -> 0L
        }
        val effectiveEta = when {
            item.etaSec >= 0L -> item.etaSec
            effectiveBps > 0L && item.total > item.bytes -> (item.total - item.bytes + effectiveBps - 1L) / effectiveBps
            else -> -1L
        }
        val amount = if (item.total > 0) "${formatSize(item.bytes)} / ${formatSize(item.total)}" else formatSize(item.bytes)
        val statusText = when (item.status) {
            "active" -> {
                val action = if (sent) "发送中" else "接收中"
                val speedPart = formatSpeed(effectiveBps).takeIf { it.isNotEmpty() }?.let { " · $it" } ?: ""
                val etaPart = formatEta(effectiveEta).takeIf { it.isNotEmpty() }?.let { " · 剩余 $it" } ?: ""
                "$action · $amount$speedPart$etaPart"
            }
            "paused" -> "已暂停 · $amount"
            "cancelled" -> "已取消"
            "done" -> {
                if (item.skipped) {
                    "✓ 已跳过（同名文件已存在）"
                } else {
                    val action = if (sent) "✓ 已发送" else "✓ 已接收"
                    val sizeText = if (item.total > 0) " · ${formatSize(item.total)}" else ""
                    val openText = if (!sent && (item.savedUri.isNotBlank() || item.savedPath.isNotBlank())) " · 点击打开" else ""
                    "$action$sizeText$openText"
                }
            }
            else -> "✗ " + item.error.ifBlank { "传输失败" }
        }
        val directionText = (if (sent) "发给 " else "来自 ") + item.peer.ifBlank { "未知设备" }
        val meta = TextView(this).apply {
            text = "$directionText · ${formatClock(item.timestamp)}"
            textSize = 10.5f
            setTextColor(subColor)
            setPadding(0, dp(7), 0, 0)
            maxWidth = maxBubble - dp(26)
        }
        bubble.addView(meta)
        val status = TextView(this).apply {
            text = statusText
            textSize = 11.5f
            setTextColor(if (item.status == "error") errorColor else subColor)
            setPadding(0, dp(2), 0, 0)
            maxWidth = maxBubble - dp(26)
            setLineSpacing(0f, 1.15f)
        }
        bubble.addView(status)

        if (sent && (item.status == "active" || item.status == "paused")) {
            val actions = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.END
                setPadding(0, dp(6), 0, 0)
            }
            val pillBg = if (sent) 0x33FFFFFF else pal.surface2
            val pillText = if (sent) Color.WHITE else pal.text
            if (item.resumable) {
                val toggleBtn = TextView(this).apply {
                    text = if (item.status == "paused") "▶ 继续" else "⏸ 暂停"
                    textSize = 11.5f
                    setTextColor(pillText)
                    setPadding(dp(10), dp(4), dp(10), dp(4))
                    background = rounded(pillBg, 10)
                    setOnClickListener {
                        if (item.status == "paused") engine.resumeTransfer(item.id)
                        else engine.pauseTransfer(item.id)
                        render()
                    }
                }
                actions.addView(toggleBtn, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { marginEnd = dp(6) })
            }
            val cancelBtn = TextView(this).apply {
                text = "✕ 取消"
                textSize = 11.5f
                setTextColor(if (sent) 0xFFFFD6D6.toInt() else pal.danger)
                setPadding(dp(10), dp(4), dp(10), dp(4))
                background = rounded(pillBg, 10)
                setOnClickListener {
                    engine.cancelTransfer(item.id)
                    render()
                }
            }
            actions.addView(cancelBtn)
            bubble.addView(actions, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
    }

    private fun isNearBottom(): Boolean {
        val child = timelineScroll.getChildAt(0) ?: return true
        val max = child.height - timelineScroll.height + timelineScroll.paddingBottom
        return max <= dp(60) || timelineScroll.scrollY >= max - dp(90)
    }

    private fun scrollTimelineToBottom() {
        timelineScroll.post {
            val child = timelineScroll.getChildAt(0) ?: return@post
            timelineScroll.scrollTo(0, child.height)
        }
    }

    // ---------------- sending helpers ----------------
    private fun pickFilesForSending() {
        val peer = engine.selectedPeer()
        if (peer == null) {
            toast("请先连接附近的一台设备")
            openDrawer()
            return
        }
        withMutualTrust(peer) {
            pendingFileId = peer.deviceId
            pendingFileUrl = peer.url
            pendingFileFingerprint = peer.fingerprint
            sendFilesLauncher.launch(arrayOf("*/*"))
        }
    }

    private fun sendUris(peer: Peer, uris: List<Uri>) {
        withMutualTrust(peer) {
            engine.sendFiles(peer, uris)
            toast("开始发送 ${uris.size} 个文件给 ${peer.deviceName}")
        }
    }

    private fun sendCurrentText() {
        val text = messageEdit.text?.toString()?.trim().orEmpty()
        if (text.isEmpty()) return
        val peer = engine.selectedPeer()
        if (peer == null) {
            toast("请先连接附近的一台设备")
            openDrawer()
            return
        }
        withMutualTrust(peer) {
            if (!engine.sendText(peer, text)) {
                toast("文本内容过大，请以文件形式发送")
                return@withMutualTrust
            }
            messageEdit.setText("")
            render()
        }
    }

    private fun choosePeer(peer: Peer) {
        verifyIdentity(peer) {
            if (engine.selectPeer(peer)) {
                closeDrawer()
                render()
            } else toast("设备已离线或发生变化，请刷新后重试")
        }
    }

    // Discovery has checked the advertised fingerprint against the TLS certificate.
    // Only an out-of-band comparison can establish who owns that certificate.
    private fun verifyIdentity(peer: Peer, onTrusted: () -> Unit) {
        if (engine.isTrusted(peer)) {
            onTrusted()
            return
        }
        if (engine.uiState().trusted.any { it.deviceId == peer.deviceId }) {
            AlertDialog.Builder(this)
                .setTitle("设备指纹已变更")
                .setMessage("已阻止连接。请当面确认设备是否重装或更换了证书。仅在确认安全后，在设置中撤销旧信任，再重新核对。")
                .setPositiveButton("知道了", null)
                .show()
            return
        }
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(4), dp(22), dp(8))
            addView(label(peer.deviceName).apply { maxLines = 1; setTextColor(pal.text) })
            addView(label("${peer.ip}:${peer.port} · 对方 TLS 证书指纹 · SHA-256"))
            addView(fingerprintView(peer.fingerprint))
            addView(label("请对照对方设备设置中的本机指纹，逐组核对全部 64 位。若有任何差异，请取消。信任后，对方可以向你发送内容并下载本机共享箱中的文件。"))
            addOwnFingerprint(this)
            addView(label("对方也要在附近设备中选择本机，核对上方本机指纹并信任，才能互传。"))
        }
        val checked = CheckBox(this).apply { text = "我已核对对方的完整指纹，完全一致" }
        body.addView(checked)
        val dialog = AlertDialog.Builder(this)
            .setTitle("核对设备指纹")
            .setView(ScrollView(this).apply { addView(body) })
            .setPositiveButton("信任并继续") { _, _ ->
                if (checked.isChecked && engine.trustPeer(peer)) {
                    render()
                    onTrusted()
                } else toast("无法信任此设备，请刷新并重新核对指纹")
            }
            .setNegativeButton("取消", null)
            .show()
        val confirm = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
        confirm.isEnabled = false
        checked.setOnCheckedChangeListener { _, enabled -> confirm.isEnabled = enabled }
    }

    private fun withMutualTrust(peer: Peer, onReady: () -> Unit) {
        verifyIdentity(peer) {
            val progress = AlertDialog.Builder(this)
                .setMessage("正在确认对方是否信任本机…")
                .setNegativeButton("取消", null)
                .show()
            engine.probeTrust(peer) { result ->
                runOnUiThread {
                    if (isFinishing || isDestroyed || !progress.isShowing) return@runOnUiThread
                    progress.dismiss()
                    result.onSuccess {
                        val stillOnline = engine.uiState().peers.any {
                            it.deviceId == peer.deviceId && it.url == peer.url && it.fingerprint == peer.fingerprint
                        }
                        if (stillOnline && engine.isTrusted(peer)) onReady()
                        else toast("设备已离线或发生变化，请重新选择")
                    }.onFailure { error ->
                        if (error is AuthException) {
                            AlertDialog.Builder(this)
                                .setTitle("对方尚未信任本机")
                                .setMessage("请在对方设备的附近设备中选择本机「${engine.deviceName}」，核对以下本机指纹并信任，再重试。\n\n${engine.fingerprint.chunked(4).joinToString(" ")}")
                                .setPositiveButton("重试") { _, _ -> withMutualTrust(peer, onReady) }
                                .setNegativeButton("取消", null)
                                .show()
                        } else toast("验证失败：${friendly(error)}")
                    }
                }
            }
        }
    }

    private fun copySelfAddress() {
        val s = engine.uiState()
        val text = "https://${s.ip}:${s.port}"
        runCatching {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("LanDrop 本机地址", text))
            toast("已复制：$text")
        }
    }

    // ---------------- open received/shared files ----------------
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
            openUri(uri, item.filename)
        } catch (e: Exception) {
            toast("无法打开：${friendly(e)}")
        }
    }

    private fun openUri(uri: Uri, name: String) {
        val mime = contentResolver.getType(uri)
            ?: MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substringAfterLast('.', "").lowercase(Locale.US))
            ?: "*/*"
        val view = Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        try {
            startActivity(Intent.createChooser(view, "打开 ${name}"))
        } catch (_: Exception) {
            toast("手机上没有能打开此文件的应用")
        }
    }

    // ---------------- sharing from other apps ----------------
    private fun handleShareIntent(intent: Intent?) {
        if (intent == null) return
        val action = intent.action ?: return
        if (action != Intent.ACTION_SEND && action != Intent.ACTION_SEND_MULTIPLE) return
        val uris = ArrayList<Uri>()
        if (action == Intent.ACTION_SEND) {
            @Suppress("DEPRECATION")
            val single: Uri? = if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            else intent.getParcelableExtra(Intent.EXTRA_STREAM)
            if (single != null) uris += single
        } else {
            @Suppress("DEPRECATION")
            val many: ArrayList<Uri>? = if (Build.VERSION.SDK_INT >= 33)
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
            else intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
            if (many != null) uris.addAll(many)
        }
        if (uris.any { it.scheme != "content" || it.authority == "$packageName.files" }) {
            toast("无法读取此分享链接，请在 LanDrop 中选择文件")
            return
        }
        val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
        if (uris.isEmpty() && text.isNullOrBlank()) return
        window.decorView.post { showShareTargets(uris, text) }
    }

    private fun showShareTargets(uris: List<Uri>, text: String?) {
        if (isFinishing || isDestroyed) return
        val peers = engine.uiState().peers
        val dialog = AlertDialog.Builder(this)
            .setTitle("发送到附近设备")
            .setNeutralButton("刷新") { _, _ ->
                engine.rescanNow()
                showShareTargets(uris, text)
            }
            .setNegativeButton("取消", null)
        if (peers.isEmpty()) {
            // Cold starts usually precede the first discovery response. Keep the share pending.
            val waiting = dialog.setMessage("正在寻找设备…请在同一 Wi-Fi 下打开另一台设备的 LanDrop。").show()
            val checkPeers = object : Runnable {
                override fun run() {
                    if (isFinishing || isDestroyed || !waiting.isShowing) return
                    if (engine.uiState().peers.isEmpty()) handler.postDelayed(this, 500)
                    else {
                        waiting.dismiss()
                        showShareTargets(uris, text)
                    }
                }
            }
            waiting.setOnDismissListener { handler.removeCallbacks(checkPeers) }
            handler.postDelayed(checkPeers, 500)
            return
        }
        val labels = peers.map {
            val status = if (engine.isTrusted(it)) "本机已信任" else "需核对指纹"
            "${osIconFor(it.os)}  ${it.deviceName}\n${it.ip}:${it.port} · $status"
        }.toTypedArray()
        dialog.setItems(labels) { _, which -> sendSharedIntent(peers[which], uris, text) }.show()
    }

    private fun sendSharedIntent(peer: Peer, uris: List<Uri>, text: String?) {
        withMutualTrust(peer) {
            if (uris.isNotEmpty()) {
                engine.sendFiles(peer, uris)
                toast("开始发送 ${uris.size} 个文件给 ${peer.deviceName}")
            }
            if (!text.isNullOrBlank()) {
                if (!engine.sendText(peer, text)) toast("文本内容过大，请以文件形式发送")
                else if (uris.isEmpty()) toast("正在发送文字给 ${peer.deviceName}")
            }
        }
    }

    // ---------------- misc ----------------
    private fun startTransferService() {
        val intent = Intent(this, LanDropService::class.java)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ContextCompat.startForegroundService(this, intent)
            else startService(intent)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            runCatching { notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS) }
        }
    }

    private fun hideKeyboard() {
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        imm.hideSoftInputFromWindow(messageEdit.windowToken, 0)
        messageEdit.clearFocus()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density + 0.5f).toInt()

    private fun rounded(color: Int, radiusDp: Int, strokeColor: Int = 0): GradientDrawable {
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(radiusDp).toFloat()
            setColor(color)
            if (strokeColor != 0) setStroke(dp(1), strokeColor)
        }
    }

    private fun mix(a: Int, b: Int, amount: Float): Int {
        val af = amount.coerceIn(0f, 1f)
        fun ch(shift: Int) = (((a shr shift) and 0xff) * af + ((b shr shift) and 0xff) * (1f - af)).toInt().coerceIn(0, 255)
        return Color.argb(255, ch(16), ch(8), ch(0))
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
