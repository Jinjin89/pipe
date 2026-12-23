// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import mobile.Mobile
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * Dedicated secure Activity for viewing and copying a profile's device link,
 * QR code, and HTTPS proxy credentials.
 *
 * Intent extras carry only stable profile identity and expected revision—never raw secrets.
 * FLAG_SECURE is applied before setContentView() and kept for the entire Activity lifetime.
 */
class DeviceLinkActivity : Activity() {
    private val ui = Handler(Looper.getMainLooper())
    private val loader = Executors.newSingleThreadExecutor { task ->
        Thread(task, "Pipe device link").apply { isDaemon = true }
    }
    private lateinit var repository: ProfileRepository
    private var profileId = ""
    private var expectedRevision = -1L
    private var lastSelectedId: String? = null
    private var lastAppliedProfileId: String? = null
    private var lastAppliedProfileRevision: Long? = null
    private var lastAppliedSessionId: Long? = null
    private var revealGen = 0L
    private var revealDeadline = 0L
    private var topVisible = false

    private var qrBitmap: Bitmap? = null
    private var revealedLink = ""
    private var revealedProxy = ""
    private var revealedCmd = ""

    private lateinit var subtitleText: TextView
    private lateinit var secretHidden: LinearLayout
    private lateinit var secretLoading: LinearLayout
    private lateinit var secretShown: LinearLayout
    private lateinit var qrFrame: FrameLayout
    private lateinit var qrImage: ImageView
    private lateinit var linkText: TextView
    private lateinit var proxyBox: LinearLayout
    private lateinit var proxyText: TextView
    private lateinit var exportText: TextView
    private lateinit var noProxyNote: TextView

    private val autoHide = Runnable { hideSecret() }

    private val profileListener: (ProfileLoadState) -> Unit = { state ->
        if (!isFinishing && !isDestroyed) {
            handleProfileState(state, hideOnSelectionChange = true)
        }
    }

    private val statusListener: (JSONObject) -> Unit = { status ->
        ui.post {
            if (isFinishing || isDestroyed) return@post
            if (!VpnCoordinator.hasAuthoritativeStatus || status.optString("phase") == VpnControl.PHASE_UNKNOWN) {
                hideSecret()
                lastAppliedProfileId = null
                lastAppliedProfileRevision = null
                lastAppliedSessionId = null
                return@post
            }
            val appliedId = status.optString("appliedProfileId")
            val appliedRev = status.optLong("appliedProfileRevision", -1L)
            val appliedSid = status.optLong("appliedSessionId", 0L)
            val prevId = lastAppliedProfileId
            val prevRev = lastAppliedProfileRevision
            val prevSid = lastAppliedSessionId
            val changed = (prevId != null && appliedId != prevId) ||
                (prevRev != null && appliedRev != prevRev) ||
                (prevSid != null && appliedSid != prevSid)
            if (changed) hideSecret()
            lastAppliedProfileId = appliedId
            lastAppliedProfileRevision = appliedRev
            lastAppliedSessionId = appliedSid
        }
    }

    private var backCallback: OnBackInvokedCallback? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Must be set before setContentView and retained for the entire Activity lifetime.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdgeBars()

        profileId = intent.getStringExtra(EXTRA_PROFILE_ID).orEmpty()
        expectedRevision = intent.getLongExtra(EXTRA_EXPECTED_REVISION, -1L)
        if (profileId.isEmpty() || expectedRevision < 0L) {
            finish()
            return
        }

        repository = ProfileRepository.get(this)
        setContentView(buildContent())
        if (Build.VERSION.SDK_INT >= 33) {
            val callback = OnBackInvokedCallback {
                hideSecret()
                finish()
            }
            backCallback = callback
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                callback,
            )
        }
        val initialStatus = VpnCoordinator.latestStatus
        if (initialStatus.optString("phase") != VpnControl.PHASE_UNKNOWN) {
            lastAppliedProfileId = initialStatus.optString("appliedProfileId")
            lastAppliedProfileRevision = initialStatus.optLong("appliedProfileRevision", -1L)
            lastAppliedSessionId = initialStatus.optLong("appliedSessionId", 0L)
        }
        repository.addListener(profileListener)
        VpnCoordinator.addStatusListener(statusListener)
        revalidateTarget(hideOnSelectionChange = false)
    }

    private fun buildContent(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(c(R.color.bg))
        }

        // Crisp 56dp toolbar with Back vector and title.
        val toolbar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(56)
            setPadding(dp(8), 0, dp(20), 0)
        }
        val backButton = ImageButton(this).apply {
            setImageResource(R.drawable.ic_back)
            imageTintList = ColorStateList.valueOf(c(R.color.text))
            background = pressable(0, 24)
            contentDescription = "Back"
            scaleType = ImageView.ScaleType.CENTER_INSIDE
            setOnClickListener {
                hideSecret()
                finish()
            }
        }
        toolbar.addView(backButton, LinearLayout.LayoutParams(dp(48), dp(48)))
        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(8), 0, 0, 0)
        }
        titleCol.add(mediumText("Device link", 20f, c(R.color.text)).apply {
            if (Build.VERSION.SDK_INT >= 28) isAccessibilityHeading = true
        })
        subtitleText = text("", 13f, c(R.color.muted)).oneLine()
        subtitleText.isSaveEnabled = false
        titleCol.add(subtitleText)
        toolbar.add(titleCol, 0, WRAP, weight = 1f)
        root.add(toolbar, MATCH, WRAP)

        val scroll = ScrollView(this).apply { isFillViewport = true }
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(12), dp(20), dp(24))
        }
        scroll.addView(col, MATCH, WRAP)

        val card = groupedCard()

        // Hidden initial state.
        secretHidden = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            isSaveEnabled = false
        }
        secretHidden.add(mediumText("Credentials hidden", 16f, c(R.color.text)))
        secretHidden.add(
            monoBox().apply {
                text = "pipe://••••••••••••••••••••••••••••••••"
                setTextColor(c(R.color.muted))
                isSaveEnabled = false
            },
            top = 12,
        )
        secretHidden.add(
            text(
                "Your Pipe link, QR code, and HTTPS proxy credentials stay hidden until you tap Show. Screenshots and screen recordings are blocked on this screen.",
                13f,
                c(R.color.muted),
            ),
            top = 12,
        )
        secretHidden.add(
            button("Show", primary = true).apply {
                id = View.generateViewId()
                setOnClickListener { revealSecret() }
            },
            MATCH,
            WRAP,
            top = 16,
        )
        card.add(secretHidden)

        // Loading state while generating QR asynchronously.
        secretLoading = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            visibility = View.GONE
            isSaveEnabled = false
            setPadding(0, dp(24), 0, dp(24))
        }
        secretLoading.add(ProgressBar(this), WRAP, WRAP)
        secretLoading.add(text("Preparing device link…", 13f, c(R.color.muted)), WRAP, WRAP, top = 12)
        card.add(secretLoading)

        // Revealed state (all credential views disable saved state so rotation always restores hidden).
        secretShown = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            isSaveEnabled = false
        }
        qrImage = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            setBackgroundColor(Color.WHITE)
            contentDescription = "Device link QR code"
            isSaveEnabled = false
        }
        qrFrame = FrameLayout(this).apply {
            background = hairlineShape(Color.WHITE, 16)
            setPadding(dp(16), dp(16), dp(16), dp(16))
            isSaveEnabled = false
            addView(qrImage, FrameLayout.LayoutParams(MATCH, MATCH))
        }
        secretShown.add(qrFrame, dp(224), dp(224), top = 4).also {
            (it.layoutParams as LinearLayout.LayoutParams).gravity = Gravity.CENTER_HORIZONTAL
        }

        secretShown.add(mediumText("Pipe link", 13f, c(R.color.muted)), top = 20)
        linkText = monoBox().apply { isSaveEnabled = false }
        secretShown.add(linkText, top = 6)
        secretShown.add(
            button("Copy link").apply {
                visibility = if (SecretClipboard.supported) View.VISIBLE else View.GONE
                setOnClickListener { copySensitive("Pipe link", { revealedLink }, "Device link copied") }
            },
            MATCH,
            WRAP,
            top = 8,
        )
        if (!SecretClipboard.supported) {
            secretShown.add(
                text("Use the QR code to share on this Android version.", 13f, c(R.color.muted)),
                top = 8,
            )
        }

        proxyBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            isSaveEnabled = false
        }
        proxyBox.add(mediumText("HTTPS proxy URL", 13f, c(R.color.muted)), top = 16)
        proxyText = monoBox().apply { isSaveEnabled = false }
        proxyBox.add(proxyText, top = 6)
        proxyBox.add(
            button("Copy proxy URL").apply {
                visibility = if (SecretClipboard.supported) View.VISIBLE else View.GONE
                setOnClickListener { copySensitive("Pipe HTTPS proxy", { revealedProxy }, "HTTPS proxy URL copied") }
            },
            MATCH,
            WRAP,
            top = 8,
        )
        proxyBox.add(mediumText("Export shell command", 13f, c(R.color.muted)), top = 16)
        exportText = monoBox().apply { isSaveEnabled = false }
        proxyBox.add(exportText, top = 6)
        proxyBox.add(
            button("Copy export command").apply {
                visibility = if (SecretClipboard.supported) View.VISIBLE else View.GONE
                setOnClickListener { copySensitive("Pipe proxy command", { revealedCmd }, "Terminal command copied") }
            },
            MATCH,
            WRAP,
            top = 8,
        )
        secretShown.add(proxyBox)

        noProxyNote = text("This link has no HTTPS proxy.", 13f, c(R.color.muted))
        secretShown.add(noProxyNote, top = 12)

        secretShown.add(
            text(
                "Hides automatically after 30 s. Copied text is cleared after 30 s when Pipe is active.",
                13f,
                c(R.color.muted),
            ),
            top = 16,
        )
        secretShown.add(
            button("Hide").apply { setOnClickListener { hideSecret() } },
            MATCH,
            WRAP,
            top = 12,
        )
        card.add(secretShown)

        col.add(card)
        root.add(scroll, MATCH, 0, weight = 1f)
        root.padForSystemBars()
        return root
    }

    private fun groupedCard(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(20), dp(20), dp(20), dp(20))
        background = hairlineShape(c(R.color.surface), 20)
    }

    private fun hairlineShape(fill: Int, radiusDp: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(radiusDp).toFloat()
            setStroke(1, c(R.color.hairline))
        }

    private fun mediumText(value: CharSequence, size: Float, color: Int): TextView =
        QuietText(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        }

    private fun monoBox(): TextView = text("", 12f, c(R.color.text)).apply {
        typeface = Typeface.MONOSPACE
        setPadding(dp(12), dp(12), dp(12), dp(12))
        background = shape(c(R.color.surface2), 14)
        isSaveEnabled = false
    }

    private fun revealSecret() {
        if (!topVisible) return
        if (!VpnCoordinator.hasAuthoritativeStatus ||
            VpnCoordinator.latestStatus.optString("phase") == VpnControl.PHASE_UNKNOWN
        ) {
            toast("Checking VPN status…")
            return
        }
        val target = revalidateTarget(hideOnSelectionChange = true) ?: return
        val raw = target.link.trim()
        if (raw.isEmpty()) return

        val gen = ++revealGen
        ui.removeCallbacks(autoHide)
        revealDeadline = 0L
        secretHidden.visibility = View.GONE
        secretShown.visibility = View.GONE
        secretLoading.visibility = View.VISIBLE

        loader.execute {
            val loaded = runCatching {
                val details = JSONObject(Mobile.linkDetails(raw))
                val proxy = details.optString("proxy")
                val export = details.optString("export")
                val qrBytes = runCatching { Base64.decode(details.optString("qr"), Base64.DEFAULT) }.getOrNull()
                val bitmap = qrBytes?.let { BitmapFactory.decodeByteArray(it, 0, it.size) }
                Triple(bitmap, proxy, export)
            }.getOrNull()

            ui.post {
                val newBitmap = loaded?.first
                if (isFinishing || isDestroyed || !topVisible || gen != revealGen) {
                    // Drop reference without calling recycle() so hardware rendering cannot crash.
                    return@post
                }
                if (!VpnCoordinator.hasAuthoritativeStatus ||
                    VpnCoordinator.latestStatus.optString("phase") == VpnControl.PHASE_UNKNOWN
                ) {
                    hideSecret()
                    return@post
                }
                val stillValid = revalidateTarget(hideOnSelectionChange = true)
                if (stillValid == null || gen != revealGen || stillValid.link.trim() != raw) {
                    return@post
                }
                if (loaded == null) {
                    hideSecret()
                    toast("Could not load device link")
                    return@post
                }

                // Clear drawable reference and let GC reclaim the previous bitmap safely.
                qrImage.setImageDrawable(null)
                qrBitmap = newBitmap
                if (newBitmap != null) {
                    qrImage.setImageDrawable(BitmapDrawable(resources, newBitmap).apply {
                        setFilterBitmap(false)
                        setAntiAlias(false)
                    })
                    qrFrame.visibility = View.VISIBLE
                } else {
                    qrFrame.visibility = View.GONE
                }

                revealedLink = raw
                revealedProxy = loaded.second
                revealedCmd = loaded.third
                linkText.text = revealedLink
                if (revealedProxy.isNotEmpty()) {
                    proxyText.text = revealedProxy
                    exportText.text = revealedCmd
                    proxyBox.visibility = View.VISIBLE
                    noProxyNote.visibility = View.GONE
                } else {
                    proxyText.text = ""
                    exportText.text = ""
                    proxyBox.visibility = View.GONE
                    noProxyNote.visibility = View.VISIBLE
                }

                secretLoading.visibility = View.GONE
                secretHidden.visibility = View.GONE
                secretShown.visibility = View.VISIBLE
                revealDeadline = SystemClock.elapsedRealtime() + SECRET_TTL_MS
                ui.removeCallbacks(autoHide)
                ui.postDelayed(autoHide, SECRET_TTL_MS)
            }
        }
    }

    private fun hideSecret() {
        revealGen++
        ui.removeCallbacks(autoHide)
        revealDeadline = 0L
        revealedLink = ""
        revealedProxy = ""
        revealedCmd = ""
        if (::linkText.isInitialized) {
            linkText.text = ""
            proxyText.text = ""
            exportText.text = ""
            qrImage.setImageDrawable(null)
            secretShown.visibility = View.GONE
            secretLoading.visibility = View.GONE
            secretHidden.visibility = View.VISIBLE
        }
        // Drop bitmap reference without recycle() to avoid hardware-renderer use-after-recycle.
        qrBitmap = null
    }

    private fun copySensitive(label: String, valueProvider: () -> String, successMessage: String) {
        val gen = revealGen
        // Revalidate store first (which may block briefly), then recheck visibility, gen, and deadline.
        if (revalidateTarget(hideOnSelectionChange = true) == null) return
        if (!topVisible || revealGen != gen || revealDeadline <= 0L ||
            SystemClock.elapsedRealtime() >= revealDeadline
        ) {
            hideSecret()
            return
        }
        val value = valueProvider()
        if (value.isEmpty()) {
            hideSecret()
            return
        }
        if (SecretClipboard.copy(this, label, value)) toast(successMessage)
        else toast("Could not copy to clipboard.")
    }

    private fun revalidateTarget(hideOnSelectionChange: Boolean): SavedProfile? =
        handleProfileState(repository.readState(), hideOnSelectionChange)

    private fun handleProfileState(state: ProfileLoadState, hideOnSelectionChange: Boolean): SavedProfile? {
        val profiles = when (state) {
            is ProfileLoadState.Ok -> state.profiles
            is ProfileLoadState.Unreadable -> {
                hideSecret()
                finish()
                return null
            }
        }
        val target = profiles.findById(profileId)
        if (target == null || target.revision != expectedRevision) {
            hideSecret()
            finish()
            return null
        }
        val selectedId = profiles.selectedId
        if (lastSelectedId != null && selectedId != lastSelectedId) {
            lastSelectedId = selectedId
            if (hideOnSelectionChange) hideSecret()
        } else if (lastSelectedId == null) {
            lastSelectedId = selectedId
        }
        val summaryName = runCatching {
            JSONObject(Mobile.parseLink(target.link)).optString("name")
        }.getOrDefault("")
        subtitleText.text = target.displayName(summaryName).ifEmpty { "Profile" }
        return target
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    override fun onStart() {
        super.onStart()
        VpnCoordinator.attachClient(this)
    }

    override fun onResume() {
        super.onResume()
        // On API 29+, wait for onTopResumedActivityChanged(true) before treating the Activity as top-resumed.
        if (Build.VERSION.SDK_INT < 29) {
            topVisible = true
        }
        if (revealDeadline > 0L && SystemClock.elapsedRealtime() >= revealDeadline) {
            hideSecret()
        }
        revalidateTarget(hideOnSelectionChange = true)
    }

    override fun onTopResumedActivityChanged(isTopResumedActivity: Boolean) {
        super.onTopResumedActivityChanged(isTopResumedActivity)
        if (!isTopResumedActivity) {
            topVisible = false
            hideSecret()
        } else {
            topVisible = true
            if (revealDeadline > 0L && SystemClock.elapsedRealtime() >= revealDeadline) {
                hideSecret()
            }
            revalidateTarget(hideOnSelectionChange = true)
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) SecretClipboard.clearExpired(this)
    }

    override fun onPause() {
        topVisible = false
        hideSecret()
        super.onPause()
    }

    override fun onStop() {
        topVisible = false
        hideSecret()
        VpnCoordinator.detachClient()
        super.onStop()
    }

    @SuppressLint("GestureBackNavigation")
    @Deprecated("Legacy back handler for API 26-32; API 33+ uses OnBackInvokedCallback.")
    override fun onBackPressed() {
        hideSecret()
        super.onBackPressed()
    }

    override fun onDestroy() {
        if (::repository.isInitialized) repository.removeListener(profileListener)
        VpnCoordinator.removeStatusListener(statusListener)
        if (Build.VERSION.SDK_INT >= 33) {
            backCallback?.let { onBackInvokedDispatcher.unregisterOnBackInvokedCallback(it) }
            backCallback = null
        }
        hideSecret()
        ui.removeCallbacksAndMessages(null)
        loader.shutdownNow()
        super.onDestroy()
    }

    companion object {
        const val EXTRA_PROFILE_ID = "io.pipe.app.extra.PROFILE_ID"
        const val EXTRA_EXPECTED_REVISION = "io.pipe.app.extra.EXPECTED_REVISION"
        private const val SECRET_TTL_MS = 30_000L

        fun start(context: Context, profileId: String, expectedRevision: Long) {
            require(profileId.isNotEmpty() && expectedRevision >= 0L)
            context.startActivity(
                Intent(context, DeviceLinkActivity::class.java)
                    .putExtra(EXTRA_PROFILE_ID, profileId)
                    .putExtra(EXTRA_EXPECTED_REVISION, expectedRevision),
            )
        }
    }
}
