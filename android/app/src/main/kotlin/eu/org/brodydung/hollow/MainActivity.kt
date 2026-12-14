package eu.org.brodydung.hollow

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.BitmapFactory
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import hollowcore.Hollowcore
import org.json.JSONObject

/**
 * Main screen (NP-1118-03, the Windows v0.3.0 structure carried over):
 * a status hero fed by a 1-second poll of the Go facade's state JSON
 * (the service owns the session; this screen only presents), layered
 * settings with the protocol internals in an advanced fold, a
 * first-run single-step import when nothing is configured, humanized
 * error cards, and a collapsible diagnostics drawer. The mode
 * presentation stays honest — Android has no system-proxy mode, only
 * VPN on/off.
 */
class MainActivity : Activity() {

    private lateinit var stateView: TextView
    private lateinit var carrierDotsView: TextView
    private lateinit var detailView: TextView
    private lateinit var readingsView: TextView
    private lateinit var noticesView: TextView
    private lateinit var mainButton: Button
    private lateinit var retryButton: Button
    private lateinit var errorCard: LinearLayout
    private lateinit var errorBody: TextView
    private lateinit var errorDetail: TextView
    private lateinit var firstRunSection: LinearLayout
    private lateinit var settingsSection: LinearLayout
    private lateinit var ioSection: LinearLayout
    private lateinit var pairingSummary: TextView
    private lateinit var advancedBody: LinearLayout
    private lateinit var advancedText: TextView
    private lateinit var autoConnectSwitch: Switch
    private lateinit var autoConnectNote: TextView
    private lateinit var log: TextView
    // NP-1210-07 diagnostic export + degrade banner.
    private lateinit var diagBanner: LinearLayout
    private lateinit var diagBannerText: TextView
    private lateinit var diagHideSwitch: Switch
    // NP-1214-17 four-page navigation (mock parity).
    private lateinit var homePage: LinearLayout
    private lateinit var settingsPage: LinearLayout
    private lateinit var logPage: LinearLayout
    private lateinit var aboutPage: LinearLayout
    private val navButtons = mutableListOf<Button>()
    private var bannerEpisodeStartMs = 0L
    private var bannerEpisodeId = 0
    private var bannerShownEpisodeId = 0
    private var bannerDismissedEpisodeId = 0
    private var bannerCooldownUntilMs = 0L

    // Deployment wizard (NP-1118-62, the Windows NP-1118-42 card
    // carried over): one-tap deploy of the user's own Worker.
    private lateinit var wizardSection: LinearLayout
    private lateinit var wizardTokenState: TextView
    private lateinit var wizardTokenInput: EditText
    private lateinit var wizardAccountNote: TextView
    private lateinit var wizardSteps: TextView
    private lateinit var wizardFail: TextView
    private lateinit var wizardDone: TextView
    private lateinit var wizardStartButton: Button
    private lateinit var wizardDelTokenButton: Button
    private lateinit var wizardDelWorkerButton: Button
    private var wizardAccountId = ""
    private var wizardRunning = false
    private var wizardTokenDirty = true
    private val wizardPoll = object : Runnable {
        override fun run() {
            renderWizardRun()
            if (wizardRunning) handler.postDelayed(this, 500)
        }
    }

    private val handler = Handler(Looper.getMainLooper())
    private val poll = object : Runnable {
        override fun run() {
            renderState()
            // The advanced panel used to render only at expand time,
            // so its counters froze at whatever the session looked
            // like in its first seconds — field readings quoted
            // stale zeros as live values (NP-1118-11 evidence note).
            if (advancedBody.visibility == View.VISIBLE) renderAdvanced()
            handler.postDelayed(this, 1000)
        }
    }

    // Rate sampling from the facade's cumulative wire counters.
    private var prevUp = -1L
    private var prevDown = -1L
    private var prevAt = 0L
    private var rateUp = 0L
    private var rateDown = 0L
    // Landing identification, cached per connection (sinceMs).
    private var landingForSince = 0L
    private var landingText = ""
    // /meta retry state (NP-1118-07 F2): within one connection the
    // landing fetch retries with backoff instead of latching shut
    // after a single transient failure; every failure is logged.
    private var landingNextRetryAtMs = 0L
    private var landingRetryDelaySec = 5
    @Volatile private var landingInFlight = false

    private var autoConnectTried = false
    private var lastState = "disconnected"
    private var lastConfigured = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        HollowInit.ensure(this)

        // NP-1210-01 token wiring (design v3.0.0): semantic colours
        // from res/values/colors.xml (+ values-night), no literals.
        stateView = TextView(this).apply {
            textSize = 24f; text = "未连接"; setTextColor(getColor(R.color.ink))
        }
        carrierDotsView = TextView(this).apply { textSize = 18f }
        detailView = TextView(this).apply { setTextColor(getColor(R.color.ink_2)) }
        readingsView = TextView(this).apply {
            textSize = 15f; setTextColor(getColor(R.color.ink))
        }
        noticesView = TextView(this).apply { setTextColor(getColor(R.color.ink_2)) }

        fun btn(label: String, onClick: () -> Unit) = Button(this).apply {
            text = label
            // S3 touch target floor: 48dp. Secondary = outline
            // (surface + line stroke + ink), never a grey block.
            val d = resources.displayMetrics.density
            minHeight = (48 * d).toInt()
            setTextColor(getColor(R.color.ink))
            background = android.graphics.drawable.GradientDrawable().apply {
                setColor(getColor(R.color.surface))
                setStroke((1 * d).toInt(), getColor(R.color.border_strong))
                cornerRadius = 8 * d
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = (8 * d).toInt()
            }
            setOnClickListener { onClick() }
        }
        mainButton = btn("连接") { onMainButton() }
        // NP-1214-17 core button: 96dp circle, ring = state colour,
        // the button itself is the on/off switch (mock parity).
        run {
            val d = resources.displayMetrics.density
            mainButton.layoutParams = LinearLayout.LayoutParams((96 * d).toInt(), (96 * d).toInt())
            mainButton.textSize = 17f
            mainButton.setTextColor(getColor(R.color.ink))
            mainButton.background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.OVAL
                setColor(getColor(R.color.surface))
                setStroke((3 * d).toInt(), getColor(R.color.ink_3))
            }
        }
        retryButton = btn("一键重试") { retryConnection() }
        retryButton.visibility = View.GONE

        diagBannerText = TextView(this).apply { setTextColor(getColor(R.color.warning)) }
        diagBanner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            addView(diagBannerText)
            addView(btn("复制诊断") { copyDiagSummary(); diagBanner.visibility = View.GONE })
            addView(btn("忽略") {
                bannerDismissedEpisodeId = bannerEpisodeId
                diagBanner.visibility = View.GONE
            })
        }

        errorBody = TextView(this)
        errorDetail = TextView(this).apply { textSize = 12f; visibility = View.GONE }
        errorCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            addView(TextView(this@MainActivity).apply {
                text = "连接失败"; textSize = 17f; setTextColor(getColor(R.color.danger))
            })
            addView(errorBody)
            addView(btn("查看原始详情") {
                errorDetail.visibility = if (errorDetail.visibility == View.GONE) View.VISIBLE else View.GONE
            })
            addView(errorDetail)
            addView(btn("立即重试") { retryConnection() })
        }

        wizardSection = buildWizardSection()

        // (j) First run: one import action, nothing else.
        firstRunSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            addView(TextView(this@MainActivity).apply { text = "\n— 开始使用 —"; textSize = 17f })
            addView(TextView(this@MainActivity).apply {
                text = "还没有配置。导入一份配置（hollow:// 链接、.hollow.json 文件或二维码）即可连接，不需要先填任何设置。"
            })
            addView(btn("粘贴导入（链接或 JSON 文本）") { showPasteImport() })
            addView(btn("从文件导入（.hollow.json）") { openDocument("*/*", REQ_OPEN_FILE) })
            addView(btn("从二维码图片导入") { openDocument("image/*", REQ_OPEN_IMAGE) })
            addView(btn("从剪贴板读二维码图导入") { importFromClipboardImage() })
            addView(btn("相机扫码导入") {
                startActivityForResult(Intent(this@MainActivity, ScanActivity::class.java), REQ_SCAN)
            })
        }

        autoConnectSwitch = Switch(this).apply { text = "启动时自动连接（仅限上次成功连接过的配置）" }
        autoConnectNote = TextView(this).apply { textSize = 12f }
        pairingSummary = TextView(this)
        advancedText = TextView(this).apply { textSize = 13f }
        advancedBody = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            addView(advancedText)
        }
        settingsSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(TextView(this@MainActivity).apply { text = "\n— 设置 —"; textSize = 17f })
            addView(autoConnectSwitch)
            addView(autoConnectNote)
            diagHideSwitch = Switch(this@MainActivity).apply {
                text = "诊断隐藏目标域名（默认关，防随手读不防反推）"
                minHeight = (48 * resources.displayMetrics.density).toInt()
                isChecked = getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(KEY_DIAG_HIDE_HOSTS, false)
                setOnCheckedChangeListener { _, checked ->
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                        .putBoolean(KEY_DIAG_HIDE_HOSTS, checked).apply()
                }
            }
            addView(diagHideSwitch)
            // NP-1214-08 region picker (大区级、国家不保证；切换需重连)
            addView(TextView(this@MainActivity).apply {
                text = "入口优选池由你的 Worker 服务端拉取公开列表（wetest.vip）后下发，客户端不直连第三方；列表仅含 IP 地址，连接仍经加密握手鉴权。"
                textSize = 12f
                setTextColor(getColor(R.color.ink_2))
            })
            addView(btn("出口大区（区域模式）") {
                val labels = arrayOf("自动（默认形态）", "北美西部", "北美东部", "欧洲西部",
                    "欧洲东部", "亚太", "亚太东北", "亚太东南", "大洋洲")
                val tokens = arrayOf("", "wnam", "enam", "weur", "eeur",
                    "apac", "apac-ne", "apac-se", "oc")
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("出口大区（大区级、国家不保证，实际落地以实测为准；双设备共享同一免费额度；切换需重连）")
                    .setItems(labels) { _, which ->
                        try {
                            Hollowcore.setExitRegion(tokens[which])
                            android.widget.Toast.makeText(this@MainActivity, "已保存，断开重连后生效", android.widget.Toast.LENGTH_SHORT).show()
                        } catch (e: Exception) {
                            android.widget.Toast.makeText(this@MainActivity, "保存失败：${e.message}", android.widget.Toast.LENGTH_SHORT).show()
                        }
                    }
                    .show()
            })
            addView(btn("复制诊断（摘要）") { copyDiagSummary() })
            addView(btn("分享完整诊断") { shareDiagFull() })
            addView(pairingSummary)
            addView(btn("高级设置（协议内部）") {
                advancedBody.visibility = if (advancedBody.visibility == View.GONE) View.VISIBLE else View.GONE
                if (advancedBody.visibility == View.VISIBLE) renderAdvanced()
            })
            addView(advancedBody)
        }
        autoConnectSwitch.setOnCheckedChangeListener { _, checked ->
            // Apply-on-change: the preference is the whole mechanism.
            // (Programmatic syncs from renderPairingSummary carry the
            // already-stored value and are not user changes.)
            val prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
            if (prefs.getBoolean(KEY_AUTO_CONNECT, true) == checked) return@setOnCheckedChangeListener
            val ok = prefs.edit().putBoolean(KEY_AUTO_CONNECT, checked).commit()
            autoConnectNote.text = if (ok) "已生效" else "保存失败"
        }

        ioSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(TextView(this@MainActivity).apply { text = "\n— 导入 / 导出 —"; textSize = 17f })
            addView(btn("粘贴导入（链接或 JSON 文本）") { showPasteImport() })
            addView(btn("从文件导入（.hollow.json）") { openDocument("*/*", REQ_OPEN_FILE) })
            addView(btn("从二维码图片导入") { openDocument("image/*", REQ_OPEN_IMAGE) })
            addView(btn("从剪贴板读二维码图导入") { importFromClipboardImage() })
            addView(btn("相机扫码导入") {
                startActivityForResult(Intent(this@MainActivity, ScanActivity::class.java), REQ_SCAN)
            })
            addView(btn("导出 hollow:// 链接") { pendingExportIsLink = true; askExportPsk { link -> showLinkDialog(link) } })
            addView(btn("导出 .hollow.json 文件") {
                pendingExportIsLink = false
                askExportPsk { json ->
                    pendingExportJson = json
                    startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "application/json"
                        putExtra(Intent.EXTRA_TITLE, "hollow-config.json")
                    }, REQ_CREATE_FILE)
                }
            })
        }

        log = TextView(this).apply { textSize = 13f }
        // NP-1214-09 mock cards: surface + line stroke + 12dp radius.
        fun card(): LinearLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val d = resources.displayMetrics.density
            background = android.graphics.drawable.GradientDrawable().apply {
                setColor(getColor(R.color.surface))
                setStroke((1 * d).toInt(), getColor(R.color.line))
                cornerRadius = 12 * d
            }
            setPadding((16 * d).toInt(), (16 * d).toInt(), (16 * d).toInt(), (16 * d).toInt())
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = (16 * d).toInt()
            }
        }
        fun navBtn(label: String, page: Int) = Button(this).apply {
            text = label
            val d = resources.displayMetrics.density
            minHeight = (48 * d).toInt()
            setBackgroundColor(android.graphics.Color.TRANSPARENT)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener { showPage(page) }
        }
        homePage = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(diagBanner)
            addView(errorCard)
            addView(card().apply {
                gravity = android.view.Gravity.CENTER_HORIZONTAL
                addView(mainButton)
                addView(stateView)
                addView(detailView)
                addView(retryButton)
            })
            addView(card().apply {
                addView(TextView(this@MainActivity).apply {
                    text = "承载健康"; textSize = 13f
                    setTextColor(getColor(R.color.ink_2))
                })
                addView(carrierDotsView)
            })
            addView(card().apply {
                addView(readingsView)
                addView(noticesView)
            })
            addView(card().apply {
                addView(btn("复制诊断") { copyDiagSummary() })
            })
            addView(firstRunSection)
        }
        settingsPage = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            addView(settingsSection)
            addView(ioSection)
            addView(wizardSection)
        }
        logPage = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            addView(card().apply {
                addView(btn("复制日志") {
                    getSystemService(ClipboardManager::class.java)
                        .setPrimaryClip(ClipData.newPlainText("hollow log", log.text.toString()))
                    log.append("\n日志已复制到剪贴板")
                })
                addView(log)
            })
        }
        aboutPage = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            addView(card().apply {
                addView(TextView(this@MainActivity).apply {
                    text = "Hollow\n自研代理协议客户端（Cloudflare 免费版出口）。\n核心版本 ${Hollowcore.version()}"
                    setTextColor(getColor(R.color.ink))
                })
            })
        }
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val d = resources.displayMetrics.density
            setPadding((16 * d).toInt(), (16 * d).toInt(), (16 * d).toInt(), (16 * d).toInt())
            // NP-1214-07 logo A header mark.
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                addView(android.widget.ImageView(this@MainActivity).apply {
                    setImageResource(R.drawable.ic_logo)
                    layoutParams = LinearLayout.LayoutParams(
                        (28 * d).toInt(), (28 * d).toInt())
                })
                addView(TextView(this@MainActivity).apply {
                    text = " Hollow"; textSize = 20f
                    setTextColor(getColor(R.color.ink))
                })
            })
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                listOf("首页", "设置", "日志", "关于").forEachIndexed { i, label ->
                    val b = navBtn(label, i)
                    navButtons.add(b)
                    addView(b)
                }
            })
            addView(homePage)
            addView(settingsPage)
            addView(logPage)
            addView(aboutPage)
        }
        showPage(0)
        setContentView(ScrollView(this).apply {
            setBackgroundColor(getColor(R.color.paper))
            addView(layout)
        })
        // Crash surfacing (M3-5): a marker from a previous run's
        // uncaught exception is shown once, then cleared.
        try {
            val marker = java.io.File(filesDir, HollowApplication.CRASH_MARKER)
            if (marker.exists()) {
                val text = marker.readText()
                marker.delete()
                log.append("\n上次运行异常退出（$text）——如反复出现请反馈此行")
            }
        } catch (_: Exception) {
        }
        renderState()
        maybeAutoConnect()
        handleDeepLink(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLink(intent)
    }

    override fun onResume() {
        super.onResume()
        handler.post(poll)
    }

    override fun onPause() {
        handler.removeCallbacks(poll)
        super.onPause()
    }

    private fun openDocument(type: String, req: Int) {
        startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            this.type = type
        }, req)
    }

    /** (j) hollow:// deep links land in the same import funnel. */
    private fun handleDeepLink(intent: Intent?) {
        val data = intent?.dataString ?: return
        if (data.startsWith("hollow://")) funnel(data)
    }

    // ---- (h) startup auto-connect ----
    private fun maybeAutoConnect() {
        if (autoConnectTried) return
        autoConnectTried = true
        val prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_AUTO_CONNECT, true)) return
        if (!prefs.getBoolean(KEY_USER_ENABLED, false)) return
        // After a takeover, retaking the single VPN slot is a
        // human decision — auto-connect must not start a slot
        // fight with the user's other VPN app (NP-1118-16).
        if (prefs.getBoolean(HollowVpnService.KEY_TAKEN_OVER, false)) return
        if (!lastConfigured || lastState != "disconnected") return
        // Consent already granted -> start directly; not granted ->
        // the system consent flow decides (never bypassed).
        if (VpnService.prepare(this) == null) {
            log.append("\n启动自动连接：恢复上次配置")
            startVpnService()
        }
    }

    private fun onMainButton() {
        if (lastState == "connected" || lastState == "connecting") {
            startService(Intent(this, HollowVpnService::class.java).setAction(HollowVpnService.ACTION_STOP))
            log.append("\n已停止（状态位已清除，不会被系统拉活）")
        } else {
            requestConsentOrStart()
        }
    }

    /** (i) one-click retry from any failure / degraded state. */
    private fun retryConnection() {
        startService(Intent(this, HollowVpnService::class.java).setAction(HollowVpnService.ACTION_STOP))
        handler.postDelayed({ requestConsentOrStart() }, 400)
    }

    /** Renders the facade state into the hero + sections. */
    // NP-1210-07: summary to clipboard, full via share sheet. The
    // text is HOLLOW-DIAG/1 from the Go core (sanitized there).
    private fun diagHideHosts(): Boolean =
        getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(KEY_DIAG_HIDE_HOSTS, false)

    private fun copyDiagSummary() {
        val text = Hollowcore.diagText(false, diagHideHosts())
        getSystemService(ClipboardManager::class.java)
            .setPrimaryClip(ClipData.newPlainText("hollow diag", text))
        log.append("\n诊断摘要已复制到剪贴板（${text.length} 字符）")
    }

    private fun shareDiagFull() {
        val text = Hollowcore.diagText(true, diagHideHosts())
        startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Hollow 诊断")
            putExtra(Intent.EXTRA_TEXT, text)
        }, "分享完整诊断"))
    }

    // Banner decision mirrors diag.BannerDecision (design §6).
    private fun showPage(page: Int) {
        val pages = listOf(homePage, settingsPage, logPage, aboutPage)
        pages.forEachIndexed { i, p -> p.visibility = if (i == page) View.VISIBLE else View.GONE }
        navButtons.forEachIndexed { i, b ->
            b.setTextColor(getColor(if (i == page) R.color.accent else R.color.ink_2))
            b.typeface = if (i == page) android.graphics.Typeface.DEFAULT_BOLD
                else android.graphics.Typeface.DEFAULT
        }
    }

    private fun diagBannerTick(st: JSONObject) {
        val live = st.optInt("liveCarriers")
        val pool = st.optInt("poolSize")
        val now = System.currentTimeMillis()
        val degraded = pool > 0 && (live == 0 || live * 4 <= pool)
        if (!degraded) {
            if (bannerEpisodeStartMs != 0L) {
                bannerEpisodeStartMs = 0L
                bannerCooldownUntilMs = now + 15 * 60 * 1000
            }
            return
        }
        if (bannerEpisodeStartMs == 0L) {
            bannerEpisodeStartMs = now
            bannerEpisodeId++
        }
        val held = now - bannerEpisodeStartMs
        val threshold = if (live == 0) held >= 10_000
            else held >= 30_000 && st.optBoolean("diagReprobed")
        val show = threshold && st.optBoolean("diagRecentFlowFail") &&
            now >= bannerCooldownUntilMs &&
            bannerShownEpisodeId != bannerEpisodeId &&
            bannerDismissedEpisodeId != bannerEpisodeId
        if (show) {
            bannerShownEpisodeId = bannerEpisodeId
            diagBannerText.text =
                "连接异常：承载 $live/$pool，已自动重测。点「复制诊断」发给维护者，可定位是入口、承载还是 DNS 问题，不含密码与令牌。"
            diagBanner.visibility = View.VISIBLE
            handler.postDelayed({ diagBanner.visibility = View.GONE }, 12_000)
        }
    }

    private fun renderState() {
        val st = try {
            JSONObject(Hollowcore.vpnStateJSON())
        } catch (e: Exception) {
            stateView.text = "状态读取失败"
            stateView.setTextColor(getColor(R.color.danger))
            detailView.text = e.message ?: ""
            return
        }
        val state = st.optString("state")
        diagBannerTick(st)
        val configured = st.optBoolean("configured")
        lastState = state
        lastConfigured = configured
        val firstRun = !configured

        // Takeover cross-check (NP-1118-16): if the core claims
        // "connected" but the system's default network is not a
        // VPN at all, the slot is not ours — never present a
        // carrier state as a working VPN.
        val slotLost = state == "connected" && !defaultNetworkIsVpn()
        stateView.text = when {
            st.optBoolean("reprobing") -> "● 复探中…"
            state == "revoked" || slotLost -> "● VPN 已被其他应用接管"
            state == "connected" -> "● 已连接"
            state == "connecting" -> "● 连接中…"
            state == "error" -> "● 连接失败"
            else -> "● 未连接"
        }
        // Status colour rides the semantic state tokens; the brand
        // accent is never used for an error state.
        stateView.setTextColor(getColor(when {
            state == "revoked" || slotLost || state == "error" -> R.color.danger
            state == "connected" -> R.color.success
            state == "connecting" -> R.color.warning
            else -> R.color.ink
        }))
        if (slotLost && !slotLostLogged) {
            slotLostLogged = true
            log.append("\n核心自报已连接，但系统默认网络不是 VPN——槽位已不在 Hollow，按被接管呈现")
        } else if (!slotLost) {
            slotLostLogged = false
        }
        val rawDetail = st.optString("detail")
        detailView.text = when {
            firstRun && state == "disconnected" -> "还没有配置——导入一份配置即可开始。"
            state == "revoked" || slotLost -> "系统 VPN 槽位现由其他应用占用。点「连接」可由 Hollow 重新接管。"
            state == "connecting" && rawDetail.isNotEmpty() -> rawDetail
            else -> ""
        }

        // Rates from cumulative wire counters (display only).
        val up = st.optLong("trafficUp")
        val down = st.optLong("trafficDown")
        val now = System.currentTimeMillis()
        if (prevAt > 0 && now > prevAt) {
            val dt = (now - prevAt) / 1000.0
            rateUp = ((up - prevUp) / dt).toLong()
            rateDown = ((down - prevDown) / dt).toLong()
        }
        prevUp = up; prevDown = down; prevAt = now

        if (state == "connected") {
            val since = st.optLong("sinceMs")
            if (since > 0 && landingForSince != since && !landingInFlight &&
                System.currentTimeMillis() >= landingNextRetryAtMs
            ) {
                landingInFlight = true
                Thread {
                    try {
                        val m = JSONObject(Hollowcore.fetchMetaJSON())
                        landingText = "${m.optString("colo")} / ${m.optString("country")}"
                        landingForSince = since
                        landingRetryDelaySec = 5
                    } catch (e: Exception) {
                        val delay = landingRetryDelaySec
                        landingNextRetryAtMs = System.currentTimeMillis() + delay * 1000L
                        landingRetryDelaySec = minOf(delay * 3, 60)
                        runOnUiThread {
                            log.append("\n落地信息（/meta）拉取失败：${e.message ?: "未知错误"}；${delay} 秒后重试")
                        }
                    } finally {
                        landingInFlight = false
                    }
                }.start()
            }
            val secs = if (since > 0) (now - since) / 1000 else 0
            val host = try {
                android.net.Uri.parse(st.optString("wsUrl")).host ?: st.optString("wsUrl")
            } catch (_: Exception) {
                st.optString("wsUrl")
            }
            run {
                val total = st.optInt("poolSize")
                val liveN = st.optInt("liveCarriers")
                val sb = android.text.SpannableStringBuilder()
                for (i in 0 until total) {
                    val start = sb.length
                    sb.append("\u25CF ")
                    sb.setSpan(android.text.style.ForegroundColorSpan(
                        getColor(if (i < liveN) R.color.success else R.color.ink_3)),
                        start, start + 1, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
                carrierDotsView.text = sb
            }
            readingsView.text =
                "下载速率 ${fmtBytes(rateDown)}/s · 上传速率 ${fmtBytes(rateUp)}/s\n" +
                "承载健康 ${st.optInt("liveCarriers")}/${st.optInt("poolSize")} · 入口 $host · RTT ${st.optLong("carrierRttMs")} ms\n" +
                "落地（经 /meta 实测）${if (landingForSince == since && landingText.isNotEmpty()) landingText else "—"}\n" +
                "本次流量 ↓ ${fmtBytes(down)} · ↑ ${fmtBytes(up)} · 已连接 ${fmtDuration(secs)}" +
                (if (st.optString("exitRegion").isNotEmpty())
                    "\n区域出口 ${st.optString("exitRegion")} · 日预算已用 ${st.optInt("regionBudgetPct")}%" +
                    (if (st.optBoolean("regionFallback")) "（已用完，回落默认形态，明日恢复）"
                     else if (st.optInt("regionBudgetPct") >= 80) "（接近上限）" else "")
                 else "")
        } else {
            readingsView.text = ""
            if (state == "disconnected") {
                landingText = ""; landingForSince = 0
                landingNextRetryAtMs = 0; landingRetryDelaySec = 5
            }
        }
        // The two fixed notices, verbatim (plan §6).
        noticesView.text = if (state == "connected") "IPv6 已阻断 · UDP 流量不经过 Hollow 加密通道" else ""

        // Error card with a humanized reason; raw text in the fold.
        if (state == "error") {
            val (title, advice) = humanizeError(rawDetail)
            errorBody.text = "$title\n$advice"
            errorDetail.text = rawDetail
            errorCard.visibility = View.VISIBLE
        } else {
            errorCard.visibility = View.GONE
        }
        val degraded = state == "error" || (state == "connecting" && rawDetail.isNotEmpty())
        retryButton.visibility = if (degraded && !firstRun) View.VISIBLE else View.GONE

        mainButton.visibility = if (firstRun) View.GONE else View.VISIBLE
        mainButton.text = when (state) {
            "connected", "connecting" -> "断开"
            else -> "连接"
        }
        if (wizardTokenDirty) refreshWizardToken()
        firstRunSection.visibility = if (firstRun) View.VISIBLE else View.GONE
        // NP-1214-17: settings/io/wizard live on the settings page;
        // page visibility is nav-controlled, not state-controlled.
        run {
            val d = resources.displayMetrics.density
            val ring = when {
                state == "connected" -> R.color.success
                state == "connecting" || st.optBoolean("reprobing") -> R.color.warning
                state == "error" -> R.color.danger
                else -> R.color.ink_3
            }
            mainButton.background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.OVAL
                setColor(getColor(R.color.surface))
                setStroke((3 * d).toInt(), getColor(ring))
            }
        }
        if (!firstRun) renderPairingSummary(st)
    }

    private fun renderPairingSummary(st: JSONObject) {
        if (autoConnectSwitch.isChecked != getSharedPreferences(PREFS, MODE_PRIVATE)
                .getBoolean(KEY_AUTO_CONNECT, true)
        ) {
            autoConnectSwitch.isChecked = getSharedPreferences(PREFS, MODE_PRIVATE)
                .getBoolean(KEY_AUTO_CONNECT, true)
        }
        pairingSummary.text = "目标：${st.optString("wsUrl")} · keyId ${st.optInt("keyId")}"
    }

    private var slotLostLogged = false

    private fun defaultNetworkIsVpn(): Boolean {
        return try {
            val cm = getSystemService(android.net.ConnectivityManager::class.java)
            val caps = cm.getNetworkCapabilities(cm.activeNetwork)
            // No capability info: give the core the benefit of the
            // doubt (only a positive non-VPN reading overrides).
            caps == null || caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)
        } catch (e: Exception) {
            true
        }
    }

    private fun renderAdvanced() {
        val p = try { JSONObject(Hollowcore.storedPairingJSON()) } catch (_: Exception) { JSONObject() }
        val st = try { JSONObject(Hollowcore.vpnStateJSON()) } catch (_: Exception) { JSONObject() }
        val stats = st.optJSONObject("stats")
        val sb = StringBuilder()
        sb.append("配对 V：${p.optString("pskVerifier")}\n")
        sb.append("metaPath：${p.optString("metaPath")}\nedgesPath：${p.optString("edgesPath")}\n")
        sb.append("核心版本：${Hollowcore.version()}\n")
        if (stats != null) {
            sb.append(
                "载体 ${st.optInt("carriers")} · 流 ${st.optInt("streams")}（活跃 ${stats.optLong("activeFlows")}）\n" +
                    "DNS 查询 ${stats.optLong("dnsQueries")} · 解析 ${stats.optLong("dnsResolved")} · SERVFAIL ${stats.optLong("dnsServfail")} · 成本 ${(stats.optLong("dnsCostMs") / 100).toDouble() / 10}s · 预算 单${stats.optLong("dnsBudgetAttemptMs") / 1000}s/总${stats.optLong("dnsBudgetTotalMs") / 1000}s\n" +
                    "Phoenix 重开 ${st.optLong("phoenixReopens")} · 救活 ${st.optLong("phoenixSaved")}\n" +
                    "UDP 未承载 ${stats.optLong("droppedUdp")}（快速拒绝 ${stats.optLong("icmpRejects")}）\n" +
                    "IPv6 丢弃 ${stats.optLong("droppedV6")}（其中 UDP 未承载 ${stats.optLong("droppedUdp6")} · 快速拒绝 ${stats.optLong("icmpRejects6")}）"
            )
        }
        // Entry dispersion (NP-1118-09): per-carrier pinned entry IPs
        // and the ranked candidate list, when a measurement exists.
        val slotEdges = st.optJSONArray("slotEdges")
        val candidates = st.optJSONArray("edgeCandidates")
        if (slotEdges != null && slotEdges.length() > 0) {
            val pins = (0 until slotEdges.length()).joinToString(" · ") { i ->
                val ip = slotEdges.optString(i)
                "#${i + 1} ${if (ip.isEmpty()) "域名" else ip}"
            }
            sb.append("\n入口钉位：$pins")
        }
        if (candidates != null && candidates.length() > 0) {
            val ranked = (0 until candidates.length()).joinToString(" · ") { i ->
                val c = candidates.optJSONObject(i)
                "${c?.optString("ip")} ${c?.optLong("rttMs")}ms"
            }
            sb.append("\n候选入口（按 RTT)：$ranked")
        }
        advancedText.text = sb.toString()
    }

    /** Known failure surfaces in plain Chinese + the next step. */
    private fun humanizeError(raw: String): Pair<String, String> {
        val s = raw.lowercase()
        return when {
            s.contains("psk") || s.contains("unwrap") || s.contains("keystore") || s.contains("decrypt") ->
                "密钥材料不可用" to "本机密钥损坏或与服务端不匹配。下一步：重新导入一份完整配置。"
            s.contains("handshake") || s.contains("finished") || s.contains("verifier") ->
                "握手失败，密钥不匹配" to "本机密钥与 Worker 端不一致。下一步：核对配对 V，或重新导入配置。"
            s.contains("protect") ->
                "系统拒绝了套接字保护" to "VPN 授权可能已被系统撤销。下一步：点「立即重试」，在系统弹窗中允许。"
            s.contains("timeout") || s.contains("timed out") || s.contains("deadline") ->
                "连接超时" to "网络迟迟没有回应。下一步：换个网络环境后重试。"
            s.contains("refused") || s.contains("unreachable") || s.contains("unknown host") || s.contains("dns") || s.contains("no route") ->
                "无法连通 Worker" to "地址不可达或域名解析失败。下一步：检查网络，或核对配置中的地址。"
            s.contains("not configured") || s.contains("incomplete") ->
                "配置不完整" to "缺少地址或密钥。下一步：重新导入一份完整配置。"
            else -> "连接失败" to "下一步：点「立即重试」；反复失败请展开诊断日志查看原始详情。"
        }
    }

    private fun fmtDuration(totalSecs: Long): String {
        val s = maxOf(0, totalSecs)
        return String.format("%02d:%02d:%02d", s / 3600, (s % 3600) / 60, s % 60)
    }

    private fun fmtBytes(n: Long): String = when {
        n < 1024 -> "$n B"
        n < 1024 * 1024 -> String.format("%.1f KB", n / 1024.0)
        n < 1024 * 1024 * 1024 -> String.format("%.1f MB", n / 1024.0 / 1024.0)
        else -> String.format("%.2f GB", n / 1024.0 / 1024.0 / 1024.0)
    }

    // ---- deployment wizard (NP-1118-62) ----
    private fun buildWizardSection(): LinearLayout {
        wizardTokenState = TextView(this).apply { textSize = 12f }
        wizardTokenInput = EditText(this).apply {
            hint = "粘贴令牌（已存令牌可留空）"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        wizardAccountNote = TextView(this).apply { visibility = View.GONE }
        wizardSteps = TextView(this).apply { textSize = 13f }
        wizardFail = TextView(this).apply { visibility = View.GONE }
        wizardDone = TextView(this).apply { visibility = View.GONE }
        fun btn(label: String, onClick: () -> Unit) = Button(this).apply {
            text = label
            // S3 touch target floor: 48dp (NP-1210-03).
            minHeight = (48 * resources.displayMetrics.density).toInt()
            setOnClickListener { onClick() }
        }
        wizardStartButton = btn("开始部署") { startWizard() }
        wizardDelTokenButton = btn("删除已存令牌") {
            Thread {
                try { Hollowcore.wizardDeleteToken() } catch (_: Exception) {}
                runOnUiThread { wizardTokenDirty = true; refreshWizardToken() }
            }.start()
        }
        wizardDelWorkerButton = btn("删除已部署的 Worker（可选）") { deleteWizardWorker() }
        wizardDelWorkerButton.visibility = View.GONE
        renderWizardSteps(null, null)
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(TextView(this@MainActivity).apply { text = "\n— 一键部署到我的 Cloudflare —"; textSize = 17f })
            addView(TextView(this@MainActivity).apply {
                text = "把 Hollow 服务端部署到你自己的 Cloudflare 账号，全程不用打开控制台。需要一个 API 令牌（在 dash.cloudflare.com/profile/api-tokens 创建，权限只勾两项：Workers Scripts: Edit 与 Account Settings: Read）。令牌只存本机、只显示尾四位，部署完成后可删除，不影响已部署的 Worker。"
            })
            addView(wizardTokenState)
            addView(TextView(this@MainActivity).apply { text = "Cloudflare API 令牌" })
            addView(wizardTokenInput)
            addView(wizardAccountNote)
            addView(wizardStartButton)
            addView(wizardDelTokenButton)
            addView(wizardSteps)
            addView(wizardFail)
            addView(wizardDelWorkerButton)
            addView(wizardDone)
        }
    }

    private fun refreshWizardToken() {
        wizardTokenDirty = false
        Thread {
            val st = try { JSONObject(Hollowcore.wizardTokenStatusJSON()) } catch (_: Exception) { JSONObject() }
            runOnUiThread {
                if (st.optBoolean("hasToken")) {
                    wizardTokenState.text = "已存令牌（尾号 ${st.optString("tail")}）——留空输入框即用已存令牌"
                    wizardDelTokenButton.visibility = View.VISIBLE
                } else {
                    wizardTokenState.text = "尚无已存令牌"
                    wizardDelTokenButton.visibility = View.GONE
                }
            }
        }.start()
    }

    private fun renderWizardSteps(current: String?, failed: String?) {
        val order = WIZARD_STEPS.map { it.first }
        val curIdx = if (current != null) order.indexOf(current) else -1
        wizardSteps.text = WIZARD_STEPS.mapIndexed { i, (_, label) ->
            val mark = when {
                failed != null && order.indexOf(failed) == i -> " ✗"
                failed != null && order.indexOf(failed) > i -> ""
                current == null && failed == null -> ""
                curIdx < 0 -> " ✓"
                i < curIdx -> " ✓"
                i == curIdx -> " …"
                else -> ""
            }
            "${i + 1}. $label$mark"
        }.joinToString("\n")
    }

    private fun startWizard() {
        if (wizardRunning) return
        wizardFail.visibility = View.GONE
        wizardDone.visibility = View.GONE
        wizardDelWorkerButton.visibility = View.GONE
        renderWizardSteps(WIZARD_STEPS.first().first, null)
        val token = wizardTokenInput.text.toString().trim()
        val input = JSONObject().put("token", token).put("accountId", wizardAccountId).toString()
        Thread {
            val err = try {
                Hollowcore.wizardStartJSON(input)
                null
            } catch (e: Exception) {
                e.message ?: "启动失败"
            }
            runOnUiThread {
                if (err != null) {
                    wizardFail.text = "向导未能启动：$err"
                    wizardFail.visibility = View.VISIBLE
                    renderWizardSteps(null, null)
                } else {
                    wizardTokenInput.text.clear()
                    wizardRunning = true
                    handler.post(wizardPoll)
                }
            }
        }.start()
    }

    /** One 500 ms poll beat while a run is in flight. */
    private fun renderWizardRun() {
        val st = try { JSONObject(Hollowcore.wizardStateJSON()) } catch (_: Exception) { return }
        if (st.optBoolean("running")) {
            renderWizardSteps(st.optString("step").takeIf { it.isNotEmpty() }, null)
            return
        }
        if (!wizardRunning) return
        wizardRunning = false
        val result = st.optJSONObject("result") ?: return
        onWizardResult(result)
    }

    private fun onWizardResult(r: JSONObject) {
        wizardTokenDirty = true
        if (r.optBoolean("ok")) {
            renderWizardSteps(null, null)
            wizardSteps.text = WIZARD_STEPS.mapIndexed { i, (_, label) -> "${i + 1}. $label ✓" }.joinToString("\n")
            val url = r.optString("workerUrl")
            wizardDone.text = if (lastState == "connected" || lastState == "connecting") {
                "部署完成：$url——已保存为当前配置，重新连接后生效。令牌仍存在本机（便于以后一键更新），不需要时可点「删除已存令牌」。"
            } else {
                "部署完成：$url——已保存为当前配置并开始连接。令牌仍存在本机（便于以后一键更新），不需要时可点「删除已存令牌」。"
            }
            wizardDone.visibility = View.VISIBLE
            log.append("\n向导部署完成：$url")
            renderState()
            if (lastState != "connected" && lastState != "connecting") requestConsentOrStart()
            return
        }
        val code = r.optString("code")
        if (code == "MULTI_ACCOUNT") {
            val accounts = r.optJSONArray("accounts")
            if (accounts != null && accounts.length() > 0) {
                val names = (0 until accounts.length()).map { accounts.optJSONObject(it)?.optString("name") ?: "" }
                AlertDialog.Builder(this)
                    .setTitle("部署到哪个账号")
                    .setItems(names.toTypedArray()) { _, which ->
                        val a = accounts.optJSONObject(which)
                        wizardAccountId = a?.optString("id") ?: ""
                        wizardAccountNote.text = "将部署到：${a?.optString("name")}——点「开始部署」继续"
                        wizardAccountNote.visibility = View.VISIBLE
                    }
                    .show()
            }
            wizardFail.text = "令牌下有多个账号——选好后再次点「开始部署」。"
            wizardFail.visibility = View.VISIBLE
            renderWizardSteps("verify", null)
            return
        }
        val stepKey = r.optString("step")
        val stepLabel = WIZARD_STEPS.firstOrNull { it.first == stepKey }?.second ?: stepKey.ifEmpty { "未知" }
        val sb = StringBuilder("停在「$stepLabel」：${r.optString("detail").ifEmpty { code.ifEmpty { "未知错误" } }}")
        if (r.optBoolean("workersNotEnabled")) {
            sb.append("——该账号可能尚未开通 Workers：请先到 Cloudflare 控制台的 Workers 页面点一次开通（免费层），再重试向导。")
        }
        sb.append(" 修改后可直接再次点「开始部署」，已完成的步骤会自动跳过/覆盖。")
        wizardFail.text = sb.toString()
        wizardFail.visibility = View.VISIBLE
        if (stepKey == "liveness" || stepKey == "finalize" || stepKey == "subdomain") {
            wizardDelWorkerButton.visibility = View.VISIBLE
        }
        renderWizardSteps(null, stepKey)
    }

    private fun deleteWizardWorker() {
        Thread {
            val out = try {
                JSONObject(Hollowcore.wizardDeleteWorkerJSON())
            } catch (e: Exception) {
                JSONObject().put("ok", false).put("detail", e.message ?: "")
            }
            runOnUiThread {
                if (out.optBoolean("ok")) {
                    wizardFail.text = "已删除账号里的 hollow Worker。"
                    wizardDelWorkerButton.visibility = View.GONE
                } else {
                    val d = out.optString("detail")
                    wizardFail.text = "删除未成功：${if (d.isNotEmpty()) d else "HTTP " + out.optInt("status")}——也可以在 Cloudflare 控制台手动删除同名脚本。"
                }
                wizardFail.visibility = View.VISIBLE
            }
        }.start()
    }

    // ---- the one import funnel (M3-3, unchanged semantics) ----
    private fun funnel(text: String) {
        val wasFirstRun = !lastConfigured
        val previewJson = try {
            Hollowcore.stageImport(text)
        } catch (e: Exception) {
            log.append("\n导入被拒绝：${e.message}")
            return
        }
        val pv = JSONObject(previewJson)
        val msg = StringBuilder("目标 Worker：${pv.optString("workerUrl")}\nkeyId：${pv.optInt("keyId")}")
        if (pv.optBoolean("hasPsk")) {
            msg.append("\n含 PSK（配对 V：${pv.optString("pskVerifier").take(12)}…）")
            if (pv.optBoolean("overwritesPsk")) {
                msg.append("\n⚠ 本机已有 PSK，确认后将被覆盖，现配对随即失效。")
            }
        } else {
            msg.append("\n不含 PSK（只改地址）")
        }
        if (pv.optBoolean("hasEndpointPaths")) msg.append("\n含部署端点路径（一并应用）")
        AlertDialog.Builder(this)
            .setTitle("确认导入")
            .setMessage(msg.toString())
            .setPositiveButton("确认导入并覆盖") { _, _ ->
                try {
                    Hollowcore.confirmImport()
                    log.append("\n导入已应用。")
                    renderState()
                    // (j) after a first-run import, the first
                    // connection starts itself.
                    if (wasFirstRun) {
                        log.append("\n首次配置完成，自动发起连接")
                        requestConsentOrStart()
                    }
                } catch (e: Exception) {
                    log.append("\n导入失败：${e.message}")
                }
            }
            .setNegativeButton("取消") { _, _ ->
                Hollowcore.cancelImport()
                log.append("\n已取消导入。")
            }
            .setOnCancelListener { Hollowcore.cancelImport() }
            .show()
    }

    private fun showPasteImport() {
        val input = EditText(this).apply { hint = "粘贴 hollow:// 链接或 .hollow.json 内容" }
        AlertDialog.Builder(this)
            .setTitle("粘贴导入")
            .setView(input)
            .setPositiveButton("预览") { _, _ -> funnel(input.text.toString()) }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun importFromClipboardImage() {
        try {
            val cm = getSystemService(ClipboardManager::class.java)
            val uri = cm.primaryClip?.getItemAt(0)?.uri
                ?: throw IllegalStateException("剪贴板里没有图片")
            val bmp = contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it) }
                ?: throw IllegalStateException("剪贴板图片读取失败")
            funnel(QrDecode.decodeBitmap(bmp))
        } catch (e: Exception) {
            log.append("\n剪贴板导入失败：${e.message}")
        }
    }

    // ---- export (M3-3, unchanged semantics) ----
    private var pendingExportJson: String? = null
    private var pendingExportIsLink = true

    private fun askExportPsk(build: (String) -> Unit) {
        AlertDialog.Builder(this)
            .setTitle("导出范围")
            .setMessage("是否在导出中包含 PSK 本体？")
            .setPositiveButton("不含 PSK") { _, _ -> runExport(false, build) }
            .setNeutralButton("含 PSK") { _, _ ->
                AlertDialog.Builder(this)
                    .setTitle("⚠ 含 PSK 导出")
                    .setMessage("任何拿到导出内容的人都能冒充本机配对。只给自己的设备，确认？")
                    .setPositiveButton("确认含 PSK 导出") { _, _ -> runExport(true, build) }
                    .setNegativeButton("取消", null)
                    .show()
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun runExport(includePsk: Boolean, build: (String) -> Unit) {
        try {
            build(if (pendingExportIsLink) Hollowcore.exportLink(includePsk) else Hollowcore.exportConfigJSON(includePsk))
        } catch (e: Exception) {
            log.append("\n导出失败：${e.message}")
        }
    }

    private fun showLinkDialog(link: String) {
        AlertDialog.Builder(this)
            .setTitle("hollow:// 链接")
            .setMessage(link)
            .setPositiveButton("复制") { _, _ ->
                getSystemService(ClipboardManager::class.java)
                    .setPrimaryClip(ClipData.newPlainText("hollow link", link))
                log.append("\n链接已复制到剪贴板")
            }
            .setNegativeButton("关闭", null)
            .show()
    }

    // ---- VPN consent / start ----
    private fun requestConsentOrStart() {
        val consent = VpnService.prepare(this)
        if (consent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(consent, REQUEST_VPN_CONSENT)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        startForegroundService(
            Intent(this, HollowVpnService::class.java).setAction(HollowVpnService.ACTION_START)
        )
        handler.postDelayed({ renderState() }, 600)
    }

    @Deprecated("Skeleton-era result flow; kept simple")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQUEST_VPN_CONSENT -> {
                if (resultCode == RESULT_OK) startVpnService()
                else log.append("\nVPN 授权被拒绝——不启动")
            }
            REQ_OPEN_FILE -> {
                if (resultCode != RESULT_OK) return
                val uri = data?.data ?: return
                try {
                    val text = contentResolver.openInputStream(uri)?.bufferedReader()?.readText()
                        ?: throw IllegalStateException("文件读取失败")
                    funnel(text)
                } catch (e: Exception) {
                    log.append("\n文件导入失败：${e.message}")
                }
            }
            REQ_OPEN_IMAGE -> {
                if (resultCode != RESULT_OK) return
                val uri = data?.data ?: return
                try {
                    val bmp = contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it) }
                        ?: throw IllegalStateException("图片读取失败")
                    funnel(QrDecode.decodeBitmap(bmp))
                } catch (e: Exception) {
                    log.append("\n图片扫码失败：${e.message}")
                }
            }
            REQ_SCAN -> {
                if (resultCode == RESULT_OK) {
                    data?.getStringExtra(ScanActivity.EXTRA_QR_TEXT)?.let { funnel(it) }
                }
            }
            REQ_CREATE_FILE -> {
                val json = pendingExportJson
                pendingExportJson = null
                if (resultCode != RESULT_OK || json == null) return
                val uri = data?.data ?: return
                try {
                    contentResolver.openOutputStream(uri)?.use { it.write(json.toByteArray(Charsets.UTF_8)) }
                    log.append("\n已导出 .hollow.json")
                } catch (e: Exception) {
                    log.append("\n导出写入失败：${e.message}")
                }
            }
        }
    }

    companion object {
        // Wizard step keys mirror the Go/JS orchestration verbatim.
        private val WIZARD_STEPS = listOf(
            "verify" to "验证令牌与账号",
            "generate" to "本地生成配对密钥",
            "deploy" to "部署 Worker",
            "subdomain" to "启用访问子域",
            "liveness" to "验活（握手与落地）",
            "finalize" to "保存配置并连接",
        )
        private const val REQUEST_VPN_CONSENT = 1
        private const val REQ_OPEN_FILE = 2
        private const val REQ_OPEN_IMAGE = 3
        private const val REQ_SCAN = 4
        private const val REQ_CREATE_FILE = 5
        // Shared with HollowVpnService's restart gate (same file).
        private const val PREFS = "hollow-vpn"
        private const val KEY_USER_ENABLED = "user_enabled"
        private const val KEY_AUTO_CONNECT = "auto_connect"
        private const val KEY_DIAG_HIDE_HOSTS = "diag_hide_hosts"
    }
}
