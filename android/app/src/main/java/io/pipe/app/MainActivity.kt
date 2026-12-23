// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.Manifest
import android.annotation.SuppressLint
import android.animation.ValueAnimator
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.view.inputmethod.InputMethodManager
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import mobile.Mobile
import org.json.JSONObject
import java.util.concurrent.Executors

class MainActivity : Activity(), Actions {
    private enum class SubScreen { NONE, PROFILE_DETAIL, LOGS }

    private class NavItem(val container: LinearLayout, val pill: View, val icon: ImageView, val label: TextView)

    private lateinit var repository: ProfileRepository
    private lateinit var home: HomeView
    private lateinit var profilesView: ProfilesView
    private lateinit var routing: RoutingView
    private lateinit var settings: SettingsView
    private lateinit var profileDetail: ProfileDetailView
    private lateinit var logs: LogsView

    private lateinit var navDivider: View
    private lateinit var navBar: LinearLayout
    private val tabViews = ArrayList<View>()
    private val navItems = ArrayList<NavItem>()

    private var tab = HOME_TAB
    private var subScreen = SubScreen.NONE
    private var detailProfileId = ""
    private var pendingRestoreDetailId = ""
    private var logsOriginTab = HOME_TAB

    private val model = Model()
    private val ui = Handler(Looper.getMainLooper())
    private var started = false
    private var resumed = false
    private var confirmGen = 0L

    private data class ProfileSnapshot(
        val state: ProfileLoadState,
        val summaries: List<JSONObject?>,
        val linkNames: List<String>,
        val names: List<String>,
        val domains: List<String>,
        val selectedName: String,
        val selectedDomain: String,
        val stagedNames: Map<String, String>,
        val stagedDomains: Map<String, String>,
        val fallbackHasCdn: Boolean,
    )

    private var importDialog: AlertDialog? = null
    private var repromptDialog: AlertDialog? = null
    private var importSheet: BottomSheet? = null
    private var pendingLink: String? = null
    private class PendingImport(var link: String?)
    private val imageLoader = Executors.newSingleThreadExecutor()

    private var logsRequestGen = -1L
    private var logsRequestCursor = 0L
    private var logsInFlight = false
    private var logsClearGen = -1L
    private var pendingUpdateResume = false

    private var backCallback: OnBackInvokedCallback? = null
    private var backCallbackRegistered = false

    private val profileListener: (ProfileLoadState) -> Unit = { state ->
        if (!isFinishing && !isDestroyed) {
            VpnCoordinator.postIo {
                val snapshot = buildProfileSnapshot(state)
                ui.post {
                    if (!isFinishing && !isDestroyed) {
                        applyProfileSnapshot(snapshot)
                        if (subScreen == SubScreen.PROFILE_DETAIL && model.profiles.findById(detailProfileId) == null) {
                            closeSubScreen(PROFILES_TAB)
                        } else {
                            render()
                        }
                    }
                }
            }
        }
    }

    private val coordinatorStateListener: () -> Unit = {
        if (!isFinishing && !isDestroyed) {
            VpnCoordinator.syncModel(model)
            val restarted = logs.onServiceInstanceChanged(VpnCoordinator.serviceInstanceId)
            if (restarted) {
                logsInFlight = false
                logsRequestGen = -1L
                if (started && resumed && subScreen == SubScreen.LOGS && !logs.paused) {
                    fetchLogs(0L)
                }
            }
            if (model.phase != VpnControl.PHASE_CONNECTING) model.connecting = false
            if (model.connected && model.status.has("rescueAvailable")) {
                model.hasCdn = model.status.optBoolean("rescueAvailable")
            }
            render()
        }
    }

    private val poll = object : Runnable {
        override fun run() {
            if (started && resumed && subScreen == SubScreen.LOGS && !logs.paused) {
                if (!logsInFlight) fetchLogs(logs.currentCursor)
                ui.postDelayed(this, 1000L)
            }
        }
    }
    private val minuteTick = object : Runnable {
        override fun run() {
            if (started && resumed && subScreen == SubScreen.NONE && tab in setOf(HOME_TAB, PROFILES_TAB, ROUTING_TAB)) {
                render()
                ui.postDelayed(this, 60_000L)
            }
        }
    }

    private var updateStatus = JSONObject()
    private val updatePoll = Runnable(::pollUpdates)
    private val installPrepTimeout = Runnable {
        UpdateInstallResult.cancelPreparation("Pipe updater timed out. Try again.")
    }

    private val coordinatorLogsListener: (Int, String?, String, Long, Boolean) -> Unit = { what, payload, serviceId, gen, ok ->
        if (!isFinishing && !isDestroyed) {
            when (what) {
                VpnControl.LOGS -> {
                    val reqCursor = if (gen == logsRequestGen) logsRequestCursor else -1L
                    if (gen == logsRequestGen) logsInFlight = false
                    if (ok && payload != null && started && resumed && subScreen == SubScreen.LOGS &&
                        !logs.paused && gen == logsRequestGen
                    ) {
                        val needsRefetch = logs.onLogs(payload, serviceId, reqCursor)
                        if (needsRefetch) fetchLogs(0L)
                    }
                }
                VpnControl.CLEAR_LOGS_DONE -> {
                    if (gen == logsClearGen && gen >= 0L) {
                        logsClearGen = -1L
                        if (ok) logs.onClearDone()
                        else toast("Could not clear logs")
                    }
                }
            }
        }
    }

    private val coordinatorUpdateListener: (Int, String) -> Unit = { what, payload ->
        if (!isFinishing && !isDestroyed) {
            when (what) {
                VpnControl.UPDATE_STATUS -> {
                    updateStatus = JSONObject(payload)
                    settings.renderUpdates(updateStatus)
                    ui.removeCallbacks(updatePoll)
                    if (resumed && updateStatus.optString("state") in setOf("checking", "downloading")) {
                        ui.postDelayed(updatePoll, 750L)
                    }
                }
                VpnControl.UPDATE_INSTALL_ERROR -> {
                    ui.removeCallbacks(installPrepTimeout)
                    UpdateInstallResult.finish(payload)
                    pollUpdates()
                }
            }
        }
    }

    private val coordinatorBindingReadyListener: () -> Unit = {
        if (!isFinishing && !isDestroyed && resumed && pendingUpdateResume) {
            resumeUpdateChecks()
        }
    }

    private val coordinatorBinderLostListener: () -> Unit = {
        if (!isFinishing && !isDestroyed) {
            model.connecting = false
            logsInFlight = false
            logsRequestGen = -1L
            logsClearGen = -1L
            if (resumed) pendingUpdateResume = true
            updateStatus = JSONObject()
            UpdateInstallResult.cancelPreparation("Pipe updater disconnected. Try again.")
            settings.renderUpdates(updateStatus)
            VpnCoordinator.syncModel(model)
            render()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdgeBars()

        repository = ProfileRepository.get(this)
        home = HomeView(this, this)
        profilesView = ProfilesView(this, this)
        routing = RoutingView(this, this)
        settings = SettingsView(this, this)
        profileDetail = ProfileDetailView(this, this)
        logs = LogsView(this, this)

        val content = FrameLayout(this)
        listOf(home.root, profilesView.root, routing.root, settings.root).forEach {
            tabViews.add(it)
            content.addView(it, MATCH, MATCH)
        }
        content.addView(profileDetail.root, MATCH, MATCH)
        content.addView(logs.root, MATCH, MATCH)

        navDivider = View(this).apply { setBackgroundColor(c(R.color.hairline)) }
        navBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(c(R.color.surface))
            minimumHeight = dp(64)
        }
        listOf(
            Triple("Home", R.drawable.ic_tab_home, R.id.tab_home),
            Triple("Profiles", R.drawable.ic_tab_profiles, R.id.tab_profiles),
            Triple("Routing", R.drawable.ic_tab_routing, R.id.tab_routing),
            Triple("Settings", R.drawable.ic_tab_settings, R.id.tab_settings),
        ).forEachIndexed { index, (label, iconRes, id) ->
            val item = LinearLayout(this).apply {
                this.id = id
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                minimumHeight = dp(64)
                isClickable = true
                isFocusable = true
                contentDescription = label
                background = pressableBorderless(0, neutralRipple = true)
                setOnClickListener { showTab(index, animate = true) }
            }
            val pillWrap = FrameLayout(this).apply {
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            val pill = View(this).apply {
                background = pillShape(c(R.color.nav_pill))
                alpha = 0f
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            val icon = vectorIcon(iconRes, c(R.color.muted))
            pillWrap.addView(pill, FrameLayout.LayoutParams(MATCH, MATCH))
            pillWrap.addView(icon, FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER))

            val name = text(label, 12f, c(R.color.muted), medium = false).apply {
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            item.add(pillWrap, dp(56), dp(30))
            item.add(name, WRAP, WRAP, top = 4)
            navItems.add(NavItem(item, pill, icon, name))
            navBar.add(item, 0, dp(64), weight = 1f)
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(c(R.color.bg))
        }
        root.add(content, MATCH, 0, weight = 1f)
        root.add(navDivider, MATCH, 1)
        root.add(navBar, MATCH, WRAP)
        setContentView(root)
        root.padForSystemBars()

        if (Build.VERSION.SDK_INT >= 33) {
            backCallback = OnBackInvokedCallback { handleBack() }
        }

        repository.addListener(profileListener)
        reloadLocalState()

        if (savedInstanceState != null) {
            tab = savedInstanceState.getInt(STATE_TAB, HOME_TAB).coerceIn(HOME_TAB, SETTINGS_TAB)
            logsOriginTab = savedInstanceState.getInt(STATE_LOGS_ORIGIN, HOME_TAB).coerceIn(HOME_TAB, SETTINGS_TAB)
            val savedSub = runCatching {
                SubScreen.valueOf(savedInstanceState.getString(STATE_SUB_SCREEN, SubScreen.NONE.name))
            }.getOrDefault(SubScreen.NONE)
            val savedDetailId = savedInstanceState.getString(STATE_DETAIL_PROFILE_ID).orEmpty()
            if (savedSub == SubScreen.PROFILE_DETAIL && savedDetailId.isNotEmpty()) {
                pendingRestoreDetailId = savedDetailId
                subScreen = SubScreen.NONE
                detailProfileId = ""
            } else if (savedSub == SubScreen.LOGS) {
                subScreen = SubScreen.LOGS
                logs.prepareForOpen(model.prefs.logLevel == "info")
            } else {
                subScreen = SubScreen.NONE
                detailProfileId = ""
            }
        }
        applyNavigationVisibility(animate = false)

        @Suppress("DEPRECATION")
        (lastNonConfigurationInstance as? PendingImport)?.let { retained ->
            val raw = retained.link
            retained.link = null
            raw?.let(::confirmImport)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(STATE_TAB, tab)
        outState.putString(STATE_SUB_SCREEN, subScreen.name)
        outState.putString(STATE_DETAIL_PROFILE_ID, detailProfileId)
        outState.putInt(STATE_LOGS_ORIGIN, logsOriginTab)
    }

    @Suppress("DEPRECATION")
    override fun onRetainNonConfigurationInstance(): Any? = pendingLink?.let { PendingImport(it) }

    @SuppressLint("GestureBackNavigation")
    @Deprecated("Legacy back handler for API 26-32; API 33+ uses OnBackInvokedCallback.")
    override fun onBackPressed() {
        if (!handleBack()) super.onBackPressed()
    }

    private fun handleBack(): Boolean {
        if (subScreen != SubScreen.NONE) {
            navigateBack()
            return true
        }
        if (tab != HOME_TAB) {
            showTab(HOME_TAB, animate = true)
            return true
        }
        return false
    }

    private fun syncBackCallback() {
        if (Build.VERSION.SDK_INT < 33) return
        val cb = backCallback ?: return
        val needed = subScreen != SubScreen.NONE || tab != HOME_TAB
        if (needed && !backCallbackRegistered) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, cb)
            backCallbackRegistered = true
        } else if (!needed && backCallbackRegistered) {
            onBackInvokedDispatcher.unregisterOnBackInvokedCallback(cb)
            backCallbackRegistered = false
        }
    }

    private fun showTab(index: Int, animate: Boolean = false) {
        val target = index.coerceIn(HOME_TAB, SETTINGS_TAB)
        val changed = tab != target || subScreen != SubScreen.NONE
        if (subScreen == SubScreen.PROFILE_DETAIL) profileDetail.resetDrafts()
        tab = target
        subScreen = SubScreen.NONE
        detailProfileId = ""
        applyNavigationVisibility(animate && changed)
        if (changed) hideKeyboard()
        startPolling()
        startMinuteTicker()
        render()
    }

    private fun closeSubScreen(targetTab: Int) {
        if (subScreen == SubScreen.PROFILE_DETAIL) profileDetail.resetDrafts()
        tab = targetTab.coerceIn(HOME_TAB, SETTINGS_TAB)
        subScreen = SubScreen.NONE
        detailProfileId = ""
        applyNavigationVisibility(animate = true)
        hideKeyboard()
        startPolling()
        startMinuteTicker()
        render()
    }

    private fun applyNavigationVisibility(animate: Boolean) {
        val activeView: View = when (subScreen) {
            SubScreen.PROFILE_DETAIL -> profileDetail.root
            SubScreen.LOGS -> logs.root
            SubScreen.NONE -> tabViews[tab]
        }
        val allViews = tabViews + listOf(profileDetail.root, logs.root)
        allViews.forEach { v ->
            val show = v === activeView
            if (show) {
                v.visibility = View.VISIBLE
                if (animate && ValueAnimator.areAnimatorsEnabled()) {
                    v.alpha = 0f
                    v.animate().alpha(1f).setDuration(160L).setInterpolator(DecelerateInterpolator()).start()
                } else {
                    v.animate().cancel()
                    v.alpha = 1f
                }
            } else {
                v.animate().cancel()
                v.visibility = View.GONE
            }
        }

        val showNav = subScreen == SubScreen.NONE
        navDivider.visibility = if (showNav) View.VISIBLE else View.GONE
        navBar.visibility = if (showNav) View.VISIBLE else View.GONE

        navItems.forEachIndexed { i, item ->
            val selected = i == tab
            item.container.isSelected = selected
            item.icon.imageTintList = ColorStateList.valueOf(c(if (selected) R.color.primary else R.color.muted))
            item.label.setTextColor(c(if (selected) R.color.text else R.color.muted))
            item.label.typeface = if (selected) {
                Typeface.create("sans-serif-medium", Typeface.NORMAL)
            } else {
                Typeface.DEFAULT
            }
            val targetAlpha = if (selected) 1f else 0f
            if (animate && ValueAnimator.areAnimatorsEnabled()) {
                item.pill.animate().alpha(targetAlpha).setDuration(160L).start()
            } else {
                item.pill.animate().cancel()
                item.pill.alpha = targetAlpha
            }
        }

        syncBackCallback()
    }

    private fun hideKeyboard() {
        val token = currentFocus?.windowToken ?: tabViews.getOrNull(tab)?.windowToken ?: return
        getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(token, 0)
    }

    override fun onStart() {
        super.onStart()
        started = true
        VpnCoordinator.addStateListener(coordinatorStateListener)
        VpnCoordinator.logsListener = coordinatorLogsListener
        VpnCoordinator.updateListener = coordinatorUpdateListener
        VpnCoordinator.onBindingReady = coordinatorBindingReadyListener
        VpnCoordinator.onBinderLost = coordinatorBinderLostListener
        VpnCoordinator.attachClient(this)
        reloadLocalState()
        startPolling()
        startMinuteTicker()
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        UpdateInstallResult.changed = ::renderInstallation
        renderInstallation()
        resumeUpdateChecks()
        startPolling()
        startMinuteTicker()
    }

    override fun onPause() {
        resumed = false
        UpdateInstallResult.changed = null
        ui.removeCallbacks(updatePoll)
        ui.removeCallbacks(poll)
        ui.removeCallbacks(minuteTick)
        super.onPause()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) SecretClipboard.clearExpired(this)
    }

    override fun onStop() {
        started = false
        ui.removeCallbacks(poll)
        ui.removeCallbacks(minuteTick)
        logsInFlight = false
        logsRequestGen = -1L
        VpnCoordinator.removeStateListener(coordinatorStateListener)
        if (VpnCoordinator.logsListener === coordinatorLogsListener) VpnCoordinator.logsListener = null
        if (VpnCoordinator.updateListener === coordinatorUpdateListener) VpnCoordinator.updateListener = null
        if (VpnCoordinator.onBindingReady === coordinatorBindingReadyListener) VpnCoordinator.onBindingReady = null
        if (VpnCoordinator.onBinderLost === coordinatorBinderLostListener) VpnCoordinator.onBinderLost = null
        VpnCoordinator.detachClient()
        super.onStop()
    }

    override fun onDestroy() {
        repository.removeListener(profileListener)
        VpnCoordinator.removeStateListener(coordinatorStateListener)
        if (VpnCoordinator.logsListener === coordinatorLogsListener) VpnCoordinator.logsListener = null
        if (VpnCoordinator.updateListener === coordinatorUpdateListener) VpnCoordinator.updateListener = null
        if (VpnCoordinator.onBindingReady === coordinatorBindingReadyListener) VpnCoordinator.onBindingReady = null
        if (VpnCoordinator.onBinderLost === coordinatorBinderLostListener) VpnCoordinator.onBinderLost = null
        if (Build.VERSION.SDK_INT >= 33 && backCallbackRegistered) {
            backCallback?.let { onBackInvokedDispatcher.unregisterOnBackInvokedCallback(it) }
            backCallbackRegistered = false
        }
        importSheet?.dismiss()
        importSheet = null
        importDialog?.dismiss()
        importDialog = null
        repromptDialog?.dismiss()
        repromptDialog = null
        pendingLink = null
        routing.dismiss()
        profileDetail.dismiss()
        imageLoader.shutdownNow()
        ui.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    private fun startPolling() {
        ui.removeCallbacks(poll)
        if (started && resumed && subScreen == SubScreen.LOGS && !logs.paused) {
            poll.run()
        }
    }

    private fun startMinuteTicker() {
        ui.removeCallbacks(minuteTick)
        if (started && resumed && subScreen == SubScreen.NONE && tab in setOf(HOME_TAB, PROFILES_TAB, ROUTING_TAB)) {
            ui.postDelayed(minuteTick, 60_000L)
        }
    }

    @Deprecated("Platform activity results are used without AndroidX.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            CONSENT -> if (resultCode == RESULT_OK) connectVPN()
            APPS -> if (resultCode == RESULT_OK) {
                reloadLocalState()
            }
            SCAN_QR -> when (resultCode) {
                RESULT_OK -> data?.getStringExtra(ScanActivity.EXTRA_LINK)?.takeIf { it.isNotEmpty() }?.let(::confirmImport)
                ScanActivity.RESULT_FROM_IMAGE -> importFromImage()
            }
            PICK_IMAGE -> if (resultCode == RESULT_OK) {
                data?.data?.let(::decodePickedImage)
            }
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == CAMERA_PERM) {
            if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
                launchScanner()
            } else {
                showImportDialog(
                    AlertDialog.Builder(this)
                        .setTitle("Camera permission needed")
                        .setMessage("Pipe needs camera access to scan a QR code. You can import a QR code from an image instead.")
                        .setPositiveButton("Choose image") { _, _ -> importFromImage() }
                        .setNegativeButton("Cancel", null)
                )
            }
        }
    }

    // Navigation Actions

    override fun openProfilesTab() = showTab(PROFILES_TAB, animate = true)
    override fun openRoutingTab() = showTab(ROUTING_TAB, animate = true)

    override fun openLogs() {
        if (subScreen != SubScreen.LOGS) {
            logsOriginTab = if (subScreen == SubScreen.NONE) tab else logsOriginTab
            subScreen = SubScreen.LOGS
            logs.prepareForOpen(model.prefs.logLevel == "info")
            applyNavigationVisibility(animate = true)
            hideKeyboard()
            startPolling()
            render()
        }
    }

    override fun openProfileDetail(profileId: String) {
        if (model.profiles.findById(profileId) == null) return
        if (detailProfileId != profileId) profileDetail.resetDrafts()
        detailProfileId = profileId
        subScreen = SubScreen.PROFILE_DETAIL
        applyNavigationVisibility(animate = true)
        hideKeyboard()
        render()
    }

    override fun navigateBack() {
        when (subScreen) {
            SubScreen.PROFILE_DETAIL -> closeSubScreen(PROFILES_TAB)
            SubScreen.LOGS -> closeSubScreen(logsOriginTab)
            SubScreen.NONE -> if (tab != HOME_TAB) showTab(HOME_TAB, animate = true)
        }
    }

    // Connection Actions

    override fun toggleConnect() {
        when (model.phase) {
            VpnControl.PHASE_UNKNOWN -> toast("Checking VPN status. Try again in a moment.")
            VpnControl.PHASE_CONNECTED, VpnControl.PHASE_DIRECT, VpnControl.PHASE_BLOCKED,
            VpnControl.PHASE_CONNECTING, VpnControl.PHASE_SWITCHING, -> disconnectVpn()
            else -> {
                if (model.profiles.current == null) {
                    showImport()
                } else {
                    val consent = VpnService.prepare(this)
                    if (consent == null) connectVPN() else startActivityForResult(consent, CONSENT)
                }
            }
        }
    }

    override fun retryConnection() {
        VpnCoordinator.retryConnection(applicationContext) { msg ->
            if (!isFinishing && !isDestroyed) toast(msg)
        }
    }

    override fun disconnectVpn() {
        VpnCoordinator.disconnectVpn(applicationContext)
    }

    private fun connectVPN() {
        val ok = VpnCoordinator.connectVpn(applicationContext)
        if (ok && Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATIONS)
        }
    }

    // Preferences & Routing Actions

    override fun setMode(mode: String) = changePref { it.copy(mode = mode) }
    override fun setTier(tier: String) = changePref { it.copy(tier = tier) }
    override fun setLogLevel(level: String) = changePref { it.copy(logLevel = level) }

    override fun setIpv6(enabled: Boolean) {
        VpnCoordinator.setIpv6(applicationContext, enabled) { msg ->
            if (!isFinishing && !isDestroyed) toast(msg)
        }
    }

    override fun retryPrefs() {
        VpnCoordinator.retryPrefs(applicationContext) { msg ->
            if (!isFinishing && !isDestroyed) toast(msg)
        }
    }

    override fun addRule(rule: Rule, expectedRulesRevision: Long, onResult: (String?) -> Unit) {
        VpnCoordinator.addRule(applicationContext, rule, expectedRulesRevision) { err ->
            if (!isFinishing && !isDestroyed) onResult(err)
        }
    }

    override fun editRule(
        index: Int,
        expectedRule: Rule,
        expectedRulesRevision: Long,
        replacement: Rule,
        onResult: (String?) -> Unit,
    ) {
        VpnCoordinator.editRule(applicationContext, index, expectedRule, expectedRulesRevision, replacement) { err ->
            if (!isFinishing && !isDestroyed) onResult(err)
        }
    }

    override fun moveRule(index: Int, delta: Int, expectedRule: Rule, expectedRulesRevision: Long) {
        VpnCoordinator.moveRule(applicationContext, index, delta, expectedRule, expectedRulesRevision) { msg ->
            if (!isFinishing && !isDestroyed) toast(msg)
        }
    }

    override fun deleteRule(index: Int, expectedRule: Rule, expectedRulesRevision: Long) {
        VpnCoordinator.deleteRule(applicationContext, index, expectedRule, expectedRulesRevision) { msg ->
            if (!isFinishing && !isDestroyed) toast(msg)
        }
    }

    private fun changePref(debounce: Boolean = false, edit: (VpnPreferences) -> VpnPreferences) {
        VpnCoordinator.updatePrefs(applicationContext, debounce, edit) { ok ->
            if (!ok && !isFinishing && !isDestroyed) toast("Could not save your change")
        }
    }

    override fun testRoutes() {
        VpnCoordinator.testRoutes(applicationContext)
    }

    override fun fetchLogs(after: Long) {
        if (logsInFlight) return
        val gen = VpnCoordinator.nextLogsGen()
        logsRequestGen = gen
        logsRequestCursor = after
        logsInFlight = true
        if (!VpnCoordinator.sendLogsRequest(after, gen)) {
            logsInFlight = false
            logsRequestGen = -1L
        }
    }

    override fun onLogsPauseChanged(paused: Boolean) {
        logsInFlight = false
        logsRequestGen = -1L
        if (paused) ui.removeCallbacks(poll)
        else startPolling()
    }

    override fun clearLogs() {
        logsInFlight = false
        logsRequestGen = -1L
        val gen = VpnCoordinator.nextLogsGen()
        logsClearGen = gen
        if (!VpnCoordinator.sendClearLogs(gen)) {
            logsClearGen = -1L
            toast("Could not clear logs")
        }
    }

    override fun openApps() {
        startActivityForResult(Intent(this, SettingsActivity::class.java), APPS)
    }

    // Updates

    private fun resumeUpdateChecks() {
        pendingUpdateResume = if (UpdatesView.automatic(this)) {
            !checkUpdatesInternal(automatic = true)
        } else {
            !pollUpdates()
        }
    }

    private fun pollUpdates(): Boolean = VpnCoordinator.sendUpdateMessage(VpnControl.UPDATE_POLL)

    private fun updateFlags(): Int =
        if (model.phase in ACTIVE_OR_BUSY_PHASES) VpnControl.UPDATE_VIA_TUNNEL else 0

    private fun checkUpdatesInternal(automatic: Boolean): Boolean {
        if (!automatic) UpdateInstallResult.finish("")
        val flag = if (automatic) VpnControl.UPDATE_AUTOMATIC else 0
        return VpnCoordinator.sendUpdateMessage(VpnControl.UPDATE_CHECK, flags = updateFlags() or flag)
    }

    override fun checkUpdates(automatic: Boolean) {
        val sent = checkUpdatesInternal(automatic)
        if (sent) {
            pendingUpdateResume = false
        } else if (automatic) {
            pendingUpdateResume = true
        } else {
            toast("Pipe updater is unavailable. Try again.")
        }
    }

    override fun downloadUpdate() {
        UpdateInstallResult.finish("")
        if (!VpnCoordinator.sendUpdateMessage(VpnControl.UPDATE_DOWNLOAD, flags = updateFlags())) {
            toast("Pipe updater is unavailable. Try again.")
        }
    }

    override fun installUpdate() {
        val artifact = updateStatus.optString("artifact")
        if (artifact.isEmpty() || UpdateInstallResult.busy) return
        if (!packageManager.canRequestPackageInstalls()) {
            val source = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName"))
            if (runCatching { startActivity(source) }.isFailure) toast("Allow Pipe to install updates in Android settings.")
            return
        }
        UpdateInstallResult.begin()
        ui.removeCallbacks(installPrepTimeout)
        ui.postDelayed(installPrepTimeout, 15_000L)
        if (!VpnCoordinator.sendUpdateMessage(VpnControl.UPDATE_INSTALL, payload = artifact)) {
            ui.removeCallbacks(installPrepTimeout)
            UpdateInstallResult.finish("Pipe updater is unavailable. Try again.")
        }
    }

    private fun renderInstallation() {
        settings.renderUpdates(updateStatus)
        if (!resumed || isFinishing || isDestroyed) return
        UpdateInstallResult.takeApproval()?.let {
            if (runCatching { startActivity(it) }.isFailure) {
                UpdateInstallResult.finish("Android could not open the installer.")
            }
        }
    }

    override fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_SHORT).show()

    // Profile Import & Management

    override fun showImport() {
        data class ImportOption(val iconRes: Int, val title: String, val subtitle: String, val action: () -> Unit)
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val options = listOf(
            ImportOption(R.drawable.ic_qr, "Scan QR", "Use the camera to scan a Pipe link.") { scanQr() },
            ImportOption(R.drawable.ic_image, "Choose image", "Pick a saved QR screenshot or photo.") { importFromImage() },
            ImportOption(R.drawable.ic_paste, "Paste link", "Import a pipe:// link from clipboard.") { pasteImport() },
        )
        options.forEachIndexed { idx, (iconRes, title, subtitle, action) ->
            if (idx > 0) list.addView(hairlineDivider(insetStartDp = 52))
            val row = tapRow(minHeightDp = 64).apply {
                setPadding(dp(8), dp(10), dp(8), dp(10))
                background = pressable(Color.TRANSPARENT, CONTROL_RADIUS, neutralRipple = true)
                setOnClickListener {
                    importSheet?.dismiss()
                    action()
                }
            }
            val badge = FrameLayout(this).apply {
                background = shape(c(R.color.surface2), 12)
                addView(vectorIcon(iconRes, c(R.color.primary)), FrameLayout.LayoutParams(dp(20), dp(20), Gravity.CENTER))
            }
            row.add(badge, dp(40), dp(40), end = 12)
            val words = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            words.add(text(title, 16f, c(R.color.text), medium = true))
            words.add(text(subtitle, 13f, c(R.color.muted)), top = 1)
            row.add(words, 0, WRAP, weight = 1f)
            list.addView(row)
        }
        importSheet?.dismiss()
        val sheet = BottomSheet(this, "Add profile", list) { dismissed ->
            if (importSheet === dismissed) importSheet = null
        }
        importSheet = sheet
        sheet.show()
    }

    override fun scanQr() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            launchScanner()
        } else {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), CAMERA_PERM)
        }
    }

    private fun launchScanner() {
        startActivityForResult(Intent(this, ScanActivity::class.java), SCAN_QR)
    }

    override fun importFromImage() {
        val pick = Intent(Intent.ACTION_GET_CONTENT).apply {
            type = "image/*"
            addCategory(Intent.CATEGORY_OPENABLE)
        }
        try {
            startActivityForResult(pick, PICK_IMAGE)
        } catch (_: Exception) {
            toast("No image picker available")
        }
    }

    override fun pasteImport() {
        val clip = getSystemService(ClipboardManager::class.java).primaryClip
        val raw = if (clip != null && clip.itemCount > 0) clip.getItemAt(0).text?.toString() else null
        if (raw.isNullOrBlank()) toast("The clipboard has no Pipe link") else confirmImport(raw)
    }

    private fun decodePickedImage(uri: Uri) {
        val app = applicationContext
        imageLoader.execute {
            val raw = decodeQrFromUri(app, uri)
            ui.post {
                if (!isFinishing && !isDestroyed) {
                    if (raw.isNotEmpty()) confirmImport(raw) else toast("No Pipe QR code found in that image")
                }
            }
        }
    }

    private fun confirmImport(link: String) {
        importDialog?.dismiss()
        val raw = link.trim()
        val reqGen = ++confirmGen
        VpnCoordinator.postIo {
            val summary = try {
                describe(raw)
            } catch (_: Exception) {
                ui.post { if (!isFinishing && !isDestroyed && reqGen == confirmGen) toast("Invalid Pipe link") }
                return@postIo
            }
            val state = repository.readState()
            val recovery = state is ProfileLoadState.Unreadable
            val existingProfiles = (state as? ProfileLoadState.Ok)?.profiles
            val current = existingProfiles?.current?.let { runCatching { describe(it.link) }.getOrNull() }
            val existingTarget = existingProfiles?.current
            val targetId = existingTarget?.id.orEmpty()
            val targetRev = existingTarget?.revision ?: -1L
            val phase = VpnCoordinator.currentPhase()
            val isBlocked = phase == VpnControl.PHASE_BLOCKED
            val isActive = phase in ACTIVE_OR_BUSY_PHASES
            ui.post {
                if (isFinishing || isDestroyed || reqGen != confirmGen) return@post
                val name = summary.getString("name")
                val fingerprint = summary.getString("keyFingerprint")
                fun endpoint(preview: JSONObject, key: String, fallback: String): String =
                    preview.optString(key).ifEmpty { preview.optString(fallback).ifEmpty { "None" } }
                fun line(label: String, key: String, fallback: String = key): String {
                    val incoming = endpoint(summary, key, fallback)
                    val previous = current?.let { endpoint(it, key, fallback) }
                    return if (previous != null && previous != incoming) "$label: $previous → $incoming" else "$label: $incoming"
                }
                val message = listOf(
                    "Name: $name",
                    line("Fast", "fastEndpoint", "domain"),
                    line("Stealth", "stealthEndpoint", "domain"),
                    line("Rescue CDN", "cdn"),
                    line("HTTPS proxy", "proxyAuthority"),
                    "",
                    "Key fingerprint",
                    fingerprint,
                ).joinToString("\n")
                val recoverySuffix = when {
                    isBlocked -> "\n\nSaved profiles are unreadable. The VPN is currently blocking traffic to prevent leaks. Replacing the unreadable store will disconnect the VPN and release fail-closed traffic protection."
                    isActive -> "\n\nSaved profiles are unreadable. Replacing the unreadable store will disconnect the active VPN."
                    else -> "\n\nSaved profiles are unreadable. Replace them with this profile?"
                }
                val dialog = AlertDialog.Builder(this)
                    .setTitle("Confirm profile import")
                    .setMessage(if (recovery) "$message$recoverySuffix" else message)
                    .setNegativeButton("Cancel", null)
                if (recovery) {
                    val positiveLabel = if (isBlocked || isActive) "Replace & disconnect" else "Replace"
                    dialog.setPositiveButton(positiveLabel) { _, _ ->
                        saveImport(
                            raw,
                            replace = true,
                            recover = true,
                            allowDisconnect = isBlocked || isActive,
                            allowReleaseBlockedGuard = isBlocked,
                        )
                    }
                } else {
                    dialog.setPositiveButton("Add") { _, _ -> saveImport(raw, replace = false) }
                    if (existingTarget != null && targetId.isNotEmpty()) {
                        dialog.setNeutralButton("Replace") { _, _ ->
                            saveImport(raw, replace = true, targetId = targetId, targetRevision = targetRev)
                        }
                    }
                }
                showImportDialog(dialog, raw)
            }
        }
    }

    private fun showRepromptDialog(builder: AlertDialog.Builder) {
        repromptDialog?.dismiss()
        val dialog = builder.create()
        dialog.setOnDismissListener {
            if (repromptDialog === dialog) repromptDialog = null
        }
        repromptDialog = dialog
        dialog.show()
    }

    private fun showImportDialog(builder: AlertDialog.Builder, raw: String? = null) {
        importDialog?.dismiss()
        val dialog = builder.create()
        dialog.setOnDismissListener {
            if (importDialog === dialog) {
                importDialog = null
                pendingLink = null
            }
        }
        importDialog = dialog
        pendingLink = raw
        dialog.show()
    }

    private fun saveImport(
        raw: String,
        replace: Boolean,
        recover: Boolean = false,
        targetId: String = "",
        targetRevision: Long = -1L,
        allowDisconnect: Boolean = false,
        allowReleaseBlockedGuard: Boolean = false,
    ) {
        pendingLink = null
        if (recover) {
            VpnCoordinator.replaceUnreadable(
                applicationContext,
                raw,
                allowDisconnect = allowDisconnect,
                allowReleaseBlockedGuard = allowReleaseBlockedGuard,
            ) { outcome ->
                if (isFinishing || isDestroyed) return@replaceUnreadable
                when (outcome) {
                    VpnCoordinator.ReplaceUnreadableOutcome.Replaced -> {
                        reloadLocalState()
                        showTab(PROFILES_TAB, animate = true)
                    }
                    is VpnCoordinator.ReplaceUnreadableOutcome.NeedsConfirmation -> {
                        val msg = if (outcome.isBlocked) {
                            "The VPN is now blocking traffic to prevent leaks. Replacing the unreadable store will disconnect the VPN and release fail-closed traffic protection."
                        } else {
                            "The VPN is now active or connecting. Replacing the unreadable store will disconnect it."
                        }
                        showRepromptDialog(
                            AlertDialog.Builder(this)
                                .setTitle("Disconnect VPN to replace?")
                                .setMessage(msg)
                                .setNegativeButton("Cancel", null)
                                .setPositiveButton("Replace & disconnect") { _, _ ->
                                    saveImport(
                                        raw,
                                        replace = true,
                                        recover = true,
                                        allowDisconnect = true,
                                        allowReleaseBlockedGuard = outcome.isBlocked,
                                    )
                                }
                        )
                    }
                    is VpnCoordinator.ReplaceUnreadableOutcome.Conflict -> {
                        toast(outcome.message)
                        reloadLocalState()
                    }
                    is VpnCoordinator.ReplaceUnreadableOutcome.Failed -> toast(outcome.message)
                }
            }
            return
        }

        if (replace) {
            if (targetId.isEmpty() || targetRevision < 0L) {
                toast("Could not identify the profile to replace")
                return
            }
            VpnCoordinator.replaceProfile(applicationContext, targetId, targetRevision, raw) { res, activeTarget ->
                if (isFinishing || isDestroyed) return@replaceProfile
                when (res) {
                    is ProfileMutationResult.Success -> {
                        reloadLocalState()
                        if (subScreen == SubScreen.NONE) showTab(PROFILES_TAB, animate = true)
                    }
                    is ProfileMutationResult.Conflict -> toast(res.message)
                    else -> toast(
                        if (activeTarget) "Could not stage profile replacement"
                        else "Could not save the encrypted profile"
                    )
                }
            }
        } else {
            VpnCoordinator.postIo {
                val res = repository.addProfile(raw)
                ui.post {
                    if (isFinishing || isDestroyed) return@post
                    when (res) {
                        is ProfileMutationResult.Success -> {
                            if (!res.changed) toast("Profile already saved")
                            reloadLocalState()
                            if (subScreen == SubScreen.NONE) showTab(PROFILES_TAB, animate = true)
                        }
                        else -> toast("Could not save the encrypted profile")
                    }
                }
            }
        }
    }

    override fun selectOrSwitchProfile(profileId: String) {
        VpnCoordinator.selectOrSwitchProfile(applicationContext, profileId) { msg ->
            if (!isFinishing && !isDestroyed) toast(msg)
        }
    }

    override fun saveProfileAlias(
        profileId: String,
        alias: String,
        expectedRevision: Long,
        expectedMetaRevision: Long,
        onResult: (SavedProfile?, String?) -> Unit,
    ) {
        VpnCoordinator.saveProfileAlias(
            applicationContext,
            profileId,
            alias,
            expectedRevision,
            expectedMetaRevision,
        ) { committed, err ->
            if (!isFinishing && !isDestroyed) {
                if (err == null) toast("Display name saved")
                onResult(committed, err)
            }
        }
    }

    override fun saveProfileRelay(
        profileId: String,
        expectedLink: String,
        expectedRevision: Long,
        code: String,
        on: Boolean,
        onResult: (SavedProfile?, String?) -> Unit,
    ) {
        VpnCoordinator.saveProfileRelay(
            applicationContext,
            profileId,
            expectedLink,
            expectedRevision,
            code,
            on,
        ) { committed, err ->
            if (!isFinishing && !isDestroyed) onResult(committed, err)
        }
    }

    override fun deleteProfile(
        profileId: String,
        expectedRevision: Long,
        allowDisconnect: Boolean,
        allowReleaseBlockedGuard: Boolean,
    ) {
        VpnCoordinator.deleteProfile(
            applicationContext,
            profileId,
            expectedRevision,
            allowDisconnect = allowDisconnect,
            allowReleaseBlockedGuard = allowReleaseBlockedGuard,
        ) { outcome ->
            if (isFinishing || isDestroyed) return@deleteProfile
            when (outcome) {
                VpnCoordinator.DeleteOutcome.Deleted -> {
                    toast("Profile deleted")
                    if (subScreen == SubScreen.PROFILE_DETAIL && detailProfileId == profileId) {
                        closeSubScreen(PROFILES_TAB)
                    }
                }
                is VpnCoordinator.DeleteOutcome.NeedsConfirmation -> {
                    val msg = if (outcome.isBlocked) {
                        "The VPN is now blocking traffic to prevent leaks. Deleting this profile will disconnect the VPN and release fail-closed traffic protection."
                    } else {
                        "This profile is now active or connecting. Deleting it will disconnect the VPN and remove the saved link from this phone."
                    }
                    showRepromptDialog(
                        AlertDialog.Builder(this)
                            .setTitle("Disconnect VPN to delete?")
                            .setMessage(msg)
                            .setNegativeButton("Cancel", null)
                            .setPositiveButton("Delete & disconnect") { _, _ ->
                                deleteProfile(
                                    profileId,
                                    expectedRevision,
                                    allowDisconnect = true,
                                    allowReleaseBlockedGuard = outcome.isBlocked,
                                )
                            }
                    )
                }
                is VpnCoordinator.DeleteOutcome.Failed -> toast(outcome.message)
            }
        }
    }

    override fun openDeviceLink(profileId: String, expectedRevision: Long) {
        DeviceLinkActivity.start(this, profileId, expectedRevision)
    }

    private fun reloadLocalState() {
        val appCtx = applicationContext
        VpnCoordinator.postIo {
            val state = repository.readState()
            val snapshot = buildProfileSnapshot(state)
            val prefs = runCatching { VpnPreferences.read(appCtx) }.getOrDefault(VpnPreferences())
            ui.post {
                if (isFinishing || isDestroyed) return@post
                VpnCoordinator.syncModel(model)
                applyProfileSnapshot(snapshot)
                model.prefs = prefs
                if (pendingRestoreDetailId.isNotEmpty()) {
                    val restoreId = pendingRestoreDetailId
                    pendingRestoreDetailId = ""
                    if (model.profiles.findById(restoreId) != null) {
                        detailProfileId = restoreId
                        subScreen = SubScreen.PROFILE_DETAIL
                        applyNavigationVisibility(animate = false)
                    }
                }
                render()
            }
        }
    }

    private fun buildProfileSnapshot(state: ProfileLoadState): ProfileSnapshot {
        val profiles = (state as? ProfileLoadState.Ok)?.profiles ?: Profiles()
        val summaries = profiles.entries.map { runCatching { describe(it.link) }.getOrNull() }
        val linkNames = summaries.map { it?.optString("name").orEmpty().ifEmpty { "Unavailable profile" } }
        val names = profiles.entries.mapIndexed { i, entry -> entry.displayName(linkNames[i]) }
        val domains = summaries.map { it?.optString("domain").orEmpty() }
        val selectedName = names.getOrElse(profiles.selected) { "" }
        val selectedDomain = domains.getOrElse(profiles.selected) { "" }
        val stagedNames = HashMap<String, String>(profiles.staged.size)
        val stagedDomains = HashMap<String, String>(profiles.staged.size)
        for (entry in profiles.staged) {
            val summary = runCatching { describe(entry.link) }.getOrNull()
            val linkName = summary?.optString("name").orEmpty().ifEmpty { "Profile update" }
            stagedNames[entry.id] = entry.displayName(linkName)
            stagedDomains[entry.id] = summary?.optString("domain").orEmpty()
        }
        val fallbackHasCdn = profiles.current?.let { runCatching { profileHasCdn(it.link) }.getOrDefault(false) } ?: false
        return ProfileSnapshot(
            state, summaries, linkNames, names, domains, selectedName, selectedDomain,
            stagedNames, stagedDomains, fallbackHasCdn,
        )
    }

    private fun applyProfileSnapshot(snapshot: ProfileSnapshot) {
        model.profileState = snapshot.state
        model.summaries = snapshot.summaries
        model.linkNames = snapshot.linkNames
        model.names = snapshot.names
        model.domains = snapshot.domains
        model.selectedName = snapshot.selectedName
        model.selectedDomain = snapshot.selectedDomain
        model.stagedNames = snapshot.stagedNames
        model.stagedDomains = snapshot.stagedDomains
        model.hasCdn = if (model.connected && model.status.has("rescueAvailable")) {
            model.status.optBoolean("rescueAvailable")
        } else {
            snapshot.fallbackHasCdn
        }
    }

    private fun render() {
        when (subScreen) {
            SubScreen.PROFILE_DETAIL -> profileDetail.render(model, detailProfileId)
            SubScreen.LOGS -> Unit
            SubScreen.NONE -> when (tab) {
                HOME_TAB -> home.render(model)
                PROFILES_TAB -> profilesView.render(model)
                ROUTING_TAB -> routing.render(model)
                SETTINGS_TAB -> settings.render(model)
            }
        }
    }

    private fun describe(raw: String) = JSONObject(Mobile.parseLink(raw))

    private companion object {
        const val CONSENT = 100
        const val APPS = 101
        const val NOTIFICATIONS = 102
        const val SCAN_QR = 103
        const val PICK_IMAGE = 104
        const val CAMERA_PERM = 105
        const val HOME_TAB = 0
        const val PROFILES_TAB = 1
        const val ROUTING_TAB = 2
        const val SETTINGS_TAB = 3
        const val STATE_TAB = "tab"
        const val STATE_SUB_SCREEN = "subScreen"
        const val STATE_DETAIL_PROFILE_ID = "detailProfileId"
        const val STATE_LOGS_ORIGIN = "logsOriginTab"
        val ACTIVE_OR_BUSY_PHASES = setOf(
            VpnControl.PHASE_CONNECTING,
            VpnControl.PHASE_SWITCHING,
            VpnControl.PHASE_CONNECTED,
            VpnControl.PHASE_DIRECT,
            VpnControl.PHASE_BLOCKED,
        )
    }
}
