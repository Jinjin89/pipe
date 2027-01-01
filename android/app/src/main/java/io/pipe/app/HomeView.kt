// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.animation.ArgbEvaluator
import android.animation.ValueAnimator
import android.app.Activity
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.Rect
import android.graphics.Shader
import android.graphics.Typeface
import android.view.Gravity
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Wraps Home's toolbar and hero, painting a single subtle cached RadialGradient ambient wash. */
internal class AmbientHeroLayout(context: android.content.Context) : LinearLayout(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val argb = ArgbEvaluator()
    private var currentColor = Color.TRANSPARENT
    private var targetColor = Color.TRANSPARENT
    private var animator: ValueAnimator? = null
    private var cachedColor = 0
    private var cachedW = 0
    private var cachedH = 0
    private var cachedCy = 0f
    private val anchorRect = Rect()
    private var anchorView: View? = null

    init {
        orientation = VERTICAL
        setWillNotDraw(false)
    }

    fun setAnchor(view: View) {
        anchorView = view
    }

    fun setWashColor(color: Int) {
        if (color == targetColor) return
        targetColor = color
        animator?.cancel()
        if (ValueAnimator.areAnimatorsEnabled() && isAttachedToWindow && visibility == VISIBLE) {
            val start = currentColor
            animator = ValueAnimator.ofFloat(0f, 1f).apply {
                duration = 200L
                interpolator = DecelerateInterpolator()
                addUpdateListener {
                    currentColor = argb.evaluate(it.animatedValue as Float, start, color) as Int
                    invalidate()
                }
                start()
            }
        } else {
            currentColor = color
            invalidate()
        }
    }

    override fun onDetachedFromWindow() {
        animator?.cancel()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        if (Color.alpha(currentColor) == 0 || width <= 0 || height <= 0) return
        val cy = anchorView?.let { v ->
            if (v.height > 0 && v.isShown) {
                anchorRect.set(0, 0, v.width, v.height)
                try {
                    offsetDescendantRectToMyCoords(v, anchorRect)
                    anchorRect.exactCenterY()
                } catch (_: IllegalArgumentException) {
                    height * 0.5f
                }
            } else height * 0.5f
        } ?: (height * 0.5f)
        if (paint.shader == null || cachedColor != currentColor || cachedW != width ||
            cachedH != height || cachedCy != cy
        ) {
            cachedColor = currentColor
            cachedW = width
            cachedH = height
            cachedCy = cy
            val radius = minOf(width * 0.72f, height * 0.94f).coerceAtLeast(1f)
            paint.shader = RadialGradient(
                width / 2f,
                cy,
                radius,
                intArrayOf(currentColor, currentColor and 0x00FFFFFF),
                floatArrayOf(0f, 1f),
                Shader.TileMode.CLAMP,
            )
        }
        canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), paint)
    }
}

internal class HomeView(private val a: Activity, private val act: Actions) {
    val root = ScrollView(a).apply {
        isFillViewport = true
        overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
    }

    private val heroShell = AmbientHeroLayout(a)
    private val heroInner = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER_HORIZONTAL
        setPadding(a.dp(SCREEN_INSET), 0, a.dp(SCREEN_INSET), a.dp(8))
        minimumHeight = a.dp(196)
    }
    private val toolbar = LinearLayout(a).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = a.dp(52)
        setPadding(a.dp(SCREEN_INSET), 0, a.dp(8), 0)
    }
    private val logsShortcut = a.iconAction(R.drawable.ic_logs, "Logs", a.c(R.color.muted)) {
        act.openLogs()
    }.apply { id = R.id.open_logs }

    private val mainContent = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
    private val emptyState = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER
        setPadding(a.dp(24), a.dp(48), a.dp(24), a.dp(48))
        visibility = View.GONE
    }
    private val unreadableState = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER
        setPadding(a.dp(24), a.dp(48), a.dp(24), a.dp(48))
        visibility = View.GONE
    }

    private val power = PowerButton(a).apply { id = R.id.connect }
    private val status = QuietText(a).apply {
        id = R.id.status
        text = "Checking…"
        textSize = 28f
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        setTextColor(a.c(R.color.muted))
        gravity = Gravity.CENTER
        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    }
    private val routePill = RoutePill(a).apply { id = R.id.detail }
    private val cancelButton = a.quietButton("Cancel", a.c(R.color.primary)).apply {
        visibility = View.GONE
        setOnClickListener { act.disconnectVpn() }
    }

    private val errorStrip = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(a.dp(16), a.dp(12), a.dp(16), a.dp(12))
        background = a.shape(a.c(R.color.danger_soft), 16, a.c(R.color.hairline))
        visibility = View.GONE
    }
    private val errorText = a.text("", 14f, a.c(R.color.danger_text)).apply { id = R.id.error }
    private val retryButton = a.button("Retry", danger = true).apply {
        id = R.id.retry
        setOnClickListener { act.retryConnection() }
    }
    private val viewLogsButton = a.quietButton("View logs", a.c(R.color.danger_text)).apply {
        id = R.id.view_logs
        setOnClickListener { act.openLogs() }
    }

    private val profileCard = a.groupedCard().apply {
        id = R.id.server
        minimumHeight = a.dp(68)
        isClickable = true
        isFocusable = true
        background = a.pressable(a.c(R.color.surface), GROUP_RADIUS, a.c(R.color.hairline), neutralRipple = true)
        asButtonRole()
        setOnClickListener { act.openProfilesTab() }
    }
    private val profileName = a.text("No profile", 16f, a.c(R.color.text), medium = true).oneLine()
    private val profileHost = a.text("", 13f, a.c(R.color.muted)).oneLine()
    private val profileRelayDot = a.pill("Relay", a.c(R.color.primary), a.c(R.color.primary_soft)).apply {
        visibility = View.GONE
    }
    private var linkTargetId = ""
    private var linkTargetRev = -1L
    private val profileLinkShortcut = a.iconAction(R.drawable.ic_link, "Device link", a.c(R.color.muted)) {
        if (linkTargetId.isNotEmpty() && linkTargetRev >= 0L) {
            act.openDeviceLink(linkTargetId, linkTargetRev)
        }
    }.apply {
        visibility = View.GONE
    }

    private val mode = Segmented(
        a,
        listOf("Smart", "Global", "Direct"),
        listOf(R.id.smart, R.id.global, R.id.direct),
        minHeightDp = 54,
    ) { act.setMode(MODES[it]) }
    private val modeHint = a.text("", 13f, a.c(R.color.muted))

    private val trafficCard = a.groupedCard(padH = 18, padV = 12).apply {
        visibility = View.GONE
    }
    private val sessionHeader = a.text("Session", 13f, a.c(R.color.muted), medium = true).tabular()
    private val upRate = a.text("0 B/s", 19f, a.c(R.color.text), medium = true).tabular().oneLine()
    private val upTotal = a.text("0 B sent", 13f, a.c(R.color.muted)).tabular().oneLine()
    private val downRate = a.text("0 B/s", 19f, a.c(R.color.text), medium = true).tabular().oneLine()
    private val downTotal = a.text("0 B received", 13f, a.c(R.color.muted)).tabular().oneLine()
    private var lastSummaryMinute = -1L
    private var pillTarget: PillTarget = PillTarget.ROUTING

    private enum class PillTarget { ROUTING, LOGS, NONE }

    init {
        val shell = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        root.addView(shell, MATCH, WRAP)

        toolbar.add(
            a.boldTitle("pipe", 24f, a.c(R.color.primary)),
            0, WRAP, weight = 1f,
        )
        toolbar.add(logsShortcut, a.dp(48), a.dp(48))
        heroShell.add(toolbar, MATCH, WRAP)

        // Adaptive hero sits directly on the canvas inside AmbientHeroLayout.
        heroInner.add(power, WRAP, WRAP).also {
            (it.layoutParams as LinearLayout.LayoutParams).gravity = Gravity.CENTER_HORIZONTAL
        }
        heroInner.add(status, MATCH, WRAP)
        heroInner.add(routePill, WRAP, WRAP, top = 2).also {
            (it.layoutParams as LinearLayout.LayoutParams).gravity = Gravity.CENTER_HORIZONTAL
        }
        heroInner.add(cancelButton, WRAP, WRAP).also {
            (it.layoutParams as LinearLayout.LayoutParams).gravity = Gravity.CENTER_HORIZONTAL
        }
        heroShell.setAnchor(power)
        heroShell.add(heroInner, MATCH, WRAP)
        shell.add(heroShell, MATCH, WRAP)

        buildEmptyState()
        buildUnreadableState()
        shell.add(emptyState, MATCH, WRAP)
        shell.add(unreadableState, MATCH, WRAP)

        mainContent.setPadding(a.dp(SCREEN_INSET), a.dp(4), a.dp(SCREEN_INSET), a.dp(16))

        // Contextual error strip (only shown when blocked or when a real error exists).
        errorStrip.add(errorText)
        val errActions = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        errActions.add(retryButton, WRAP, WRAP)
        errActions.add(viewLogsButton, WRAP, WRAP, start = 8)
        errorStrip.add(errActions, MATCH, WRAP, top = 8)
        mainContent.add(errorStrip, bottom = 14)

        // Current profile card (68dp min height) -> tapping opens Profiles tab.
        val profileRow = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(68)
            setPadding(a.dp(18), a.dp(10), a.dp(12), a.dp(10))
        }
        val profileWords = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        val profileTop = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        profileTop.add(profileName, 0, WRAP, weight = 1f)
        profileTop.add(profileRelayDot, WRAP, WRAP, start = 8)
        profileWords.add(profileTop)
        profileWords.add(profileHost, top = 2)
        profileRow.add(profileWords, 0, WRAP, weight = 1f)
        profileRow.add(profileLinkShortcut, a.dp(48), a.dp(48), start = 4)
        profileRow.add(a.vectorIcon(R.drawable.ic_chevron_right, a.c(R.color.muted)), a.dp(20), a.dp(20), start = 4)
        profileCard.add(profileRow, MATCH, WRAP)
        mainContent.add(profileCard)

        // Mode control.
        mainContent.add(a.heading("Mode"), top = 14)
        mainContent.add(mode, top = 6)
        mainContent.add(modeHint, top = 6)

        // Compact 2-column traffic card (hidden when OFF / CONNECTING / BLOCKED).
        trafficCard.add(sessionHeader)
        val columns = LinearLayout(a).apply { orientation = LinearLayout.HORIZONTAL }
        val upCol = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        val upLabel = LinearLayout(a).apply { gravity = Gravity.CENTER_VERTICAL }
        upLabel.add(a.vectorIcon(R.drawable.ic_upload, a.c(R.color.muted)), a.dp(14), a.dp(14))
        upLabel.add(a.text("Upload", 12f, a.c(R.color.muted), medium = true), start = 4)
        upCol.add(upLabel)
        upCol.add(upRate, top = 2)
        upCol.add(upTotal, top = 1)

        val downCol = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        val downLabel = LinearLayout(a).apply { gravity = Gravity.CENTER_VERTICAL }
        downLabel.add(a.vectorIcon(R.drawable.ic_download, a.c(R.color.muted)), a.dp(14), a.dp(14))
        downLabel.add(a.text("Download", 12f, a.c(R.color.muted), medium = true), start = 4)
        downCol.add(downLabel)
        downCol.add(downRate, top = 2)
        downCol.add(downTotal, top = 1)

        columns.add(upCol, 0, WRAP, weight = 1f)
        columns.add(downCol, 0, WRAP, start = 12, weight = 1f)
        trafficCard.add(columns, MATCH, WRAP, top = 8)
        mainContent.add(trafficCard, top = 12)

        // Keep per-second traffic numbers quiet for screen readers and UI tools.
        listOf(upRate, upTotal, downRate, downTotal).forEach {
            it.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }

        shell.add(mainContent, MATCH, WRAP)

        power.setOnClickListener { act.toggleConnect() }
        routePill.setOnClickListener {
            when (pillTarget) {
                PillTarget.ROUTING -> act.openRoutingTab()
                PillTarget.LOGS -> act.openLogs()
                PillTarget.NONE -> Unit
            }
        }
    }

    private fun buildEmptyState() {
        val badge = FrameLayout(a).apply {
            background = a.pillShape(a.c(R.color.primary_soft))
            addView(
                a.vectorIcon(R.drawable.ic_pipe, a.c(R.color.primary)),
                FrameLayout.LayoutParams(a.dp(32), a.dp(32), Gravity.CENTER),
            )
        }
        emptyState.add(badge, a.dp(68), a.dp(68)).also {
            (it.layoutParams as LinearLayout.LayoutParams).gravity = Gravity.CENTER_HORIZONTAL
        }
        emptyState.add(
            a.titleText("Add your first server", 24f).apply { gravity = Gravity.CENTER },
            MATCH, WRAP, top = 20,
        )
        emptyState.add(
            a.text("Import a Pipe profile link or QR code to connect.", 15f, a.c(R.color.muted)).apply {
                gravity = Gravity.CENTER
            },
            MATCH, WRAP, top = 8,
        )
        emptyState.add(
            a.button("Add profile", primary = true).apply {
                id = R.id.import_profile
                setOnClickListener { act.showImport() }
            },
            MATCH, WRAP, top = 24,
        )
    }

    private fun buildUnreadableState() {
        val badge = FrameLayout(a).apply {
            background = a.pillShape(a.c(R.color.danger_soft))
            addView(
                a.vectorIcon(R.drawable.ic_shield, a.c(R.color.danger_text)),
                FrameLayout.LayoutParams(a.dp(30), a.dp(30), Gravity.CENTER),
            )
        }
        unreadableState.add(badge, a.dp(68), a.dp(68)).also {
            (it.layoutParams as LinearLayout.LayoutParams).gravity = Gravity.CENTER_HORIZONTAL
        }
        unreadableState.add(
            a.titleText("Saved profiles are unreadable", 22f).apply { gravity = Gravity.CENTER },
            MATCH, WRAP, top = 20,
        )
        unreadableState.add(
            a.text(
                "Pipe could not decrypt your saved profiles. Import a profile link to replace the unreadable store.",
                15f,
                a.c(R.color.muted),
            ).apply { gravity = Gravity.CENTER },
            MATCH, WRAP, top = 8,
        )
        unreadableState.add(
            a.button("Recover with a profile", primary = true).apply {
                setOnClickListener { act.showImport() }
            },
            MATCH, WRAP, top = 24,
        )
    }

    fun render(m: Model) {
        val unreadable = m.unreadableProfiles
        val phase = m.phase
        val noProfiles = m.profiles.entries.isEmpty()
        // Only display First-Run empty state when disconnected with zero saved profiles.
        // Keep connection/disconnect controls visible whenever VPN is active, connecting, switching,
        // blocked, or checking — even if the profile store is unreadable.
        val showFirstRunEmpty = !unreadable && noProfiles && phase == VpnControl.PHASE_OFF
        val showHero = !showFirstRunEmpty && (!unreadable || phase != VpnControl.PHASE_OFF)
        val showMain = !unreadable && !showFirstRunEmpty

        emptyState.visibility = if (showFirstRunEmpty) View.VISIBLE else View.GONE
        unreadableState.visibility = if (unreadable) View.VISIBLE else View.GONE
        if (unreadable) {
            val topPad = if (showHero) 12 else 48
            unreadableState.setPadding(a.dp(24), a.dp(topPad), a.dp(24), a.dp(48))
        }
        mainContent.visibility = if (showMain) View.VISIBLE else View.GONE
        heroInner.visibility = if (showHero) View.VISIBLE else View.GONE

        if (!showHero && !showMain) {
            heroShell.setWashColor(Color.TRANSPARENT)
            return
        }

        val s = m.status
        val isUnknown = phase == VpnControl.PHASE_UNKNOWN
        val isConnected = phase == VpnControl.PHASE_CONNECTED
        val isDirect = phase == VpnControl.PHASE_DIRECT
        val isBlocked = phase == VpnControl.PHASE_BLOCKED
        val isBusy = phase == VpnControl.PHASE_CONNECTING || phase == VpnControl.PHASE_SWITCHING
        val isActive = isConnected || isDirect

        // Ambient wash behind hero.
        val wash = when (phase) {
            VpnControl.PHASE_CONNECTED -> a.c(R.color.wash_connected)
            VpnControl.PHASE_CONNECTING, VpnControl.PHASE_SWITCHING -> a.c(R.color.wash_connecting)
            VpnControl.PHASE_BLOCKED -> a.c(R.color.wash_blocked)
            else -> Color.TRANSPARENT
        }
        heroShell.setWashColor(wash)

        // Power button state (tappable during busy states to cancel/disconnect).
        power.state = when (phase) {
            VpnControl.PHASE_CONNECTED -> PowerButton.State.ON
            VpnControl.PHASE_DIRECT -> PowerButton.State.DIRECT
            VpnControl.PHASE_BLOCKED -> PowerButton.State.BLOCKED
            VpnControl.PHASE_CONNECTING, VpnControl.PHASE_SWITCHING -> PowerButton.State.CONNECTING
            else -> PowerButton.State.OFF
        }
        power.isEnabled = !isUnknown
        power.alpha = if (isUnknown) 0.6f else 1f
        cancelButton.visibility = if (isBusy) View.VISIBLE else View.GONE

        // Hero status text.
        status.text = when (phase) {
            VpnControl.PHASE_CONNECTED -> "Connected"
            VpnControl.PHASE_DIRECT -> "Direct"
            VpnControl.PHASE_BLOCKED -> "Traffic blocked"
            VpnControl.PHASE_SWITCHING -> "Switching…"
            VpnControl.PHASE_CONNECTING -> "Connecting…"
            VpnControl.PHASE_UNKNOWN -> "Checking…"
            else -> "Not connected"
        }
        status.setTextColor(
            a.c(
                when (phase) {
                    VpnControl.PHASE_CONNECTED -> R.color.connected_text
                    VpnControl.PHASE_BLOCKED -> R.color.danger_text
                    VpnControl.PHASE_UNKNOWN -> R.color.muted
                    else -> R.color.text
                }
            )
        )

        // Route pill content & affordance.
        renderRoutePill(m, phase)

        // Contextual error strip only when blocked or when a real error exists.
        if (!showMain) return

        val errorMessage = m.lastError
        val showError = isBlocked || (!isUnknown && errorMessage.isNotEmpty())
        errorStrip.visibility = if (showError) View.VISIBLE else View.GONE
        if (showError) {
            errorText.text = errorMessage.ifEmpty { "Traffic is blocked to prevent leaks. Retry or view logs." }
            retryButton.visibility = if (isBlocked && !noProfiles) View.VISIBLE else View.GONE
        }

        // Drive active profile card from authoritative appliedProfileId (including staged entries) when active/busy/blocked.
        val appliedEntry = if ((isActive || isBlocked || isBusy) && m.appliedProfileId.isNotEmpty()) {
            m.profiles.findIncludingStaged(m.appliedProfileId)
        } else {
            null
        }
        val appliedIndex = if (appliedEntry != null) m.profiles.indexOfId(appliedEntry.id) else -1
        val isStagedApplied = appliedEntry != null && appliedIndex < 0
        val activeProfile = appliedEntry ?: m.profiles.current
        val displayProfileName = when {
            appliedIndex >= 0 -> m.names.getOrElse(appliedIndex) { "" }
            isStagedApplied -> m.stagedNames[appliedEntry!!.id].orEmpty().ifEmpty { "Profile update" }
            else -> m.selectedName
        }
        val displayProfileDomain = when {
            appliedIndex >= 0 -> m.domains.getOrElse(appliedIndex) { "" }
            isStagedApplied -> m.stagedDomains[appliedEntry!!.id].orEmpty()
            else -> m.selectedDomain
        }
        val savedSelectionDiffers = (isActive || isBlocked) && m.appliedProfileId.isNotEmpty() &&
            m.profiles.selectedId != null && m.profiles.selectedId != m.appliedProfileId

        profileName.text = when {
            appliedEntry != null -> displayProfileName.ifEmpty { "Unavailable profile" }
            noProfiles && isUnknown -> "Loading profiles…"
            noProfiles -> "No saved profile"
            else -> displayProfileName.ifEmpty { "Unavailable profile" }
        }
        profileHost.text = when {
            isStagedApplied -> listOfNotNull(
                displayProfileDomain.ifEmpty { null },
                "Replacement in progress",
            ).joinToString(" · ")
            noProfiles && isBlocked -> "Traffic is blocked — tap power to disconnect"
            noProfiles && (isActive || isBusy) -> "VPN is still active — tap power to disconnect"
            noProfiles -> "Tap to add a profile"
            savedSelectionDiffers -> listOfNotNull(
                displayProfileDomain.ifEmpty { null },
                "Saved selection differs",
            ).joinToString(" · ")
            else -> displayProfileDomain.ifEmpty { "Tap to manage profiles" }
        }
        val safeActiveRelay = activeProfile?.let { sanitizePersistedRelay(it.link, it.relay) }
        val relayConfigured = safeActiveRelay?.on == true && safeActiveRelay.code.isNotEmpty()
        val relayActiveText = when {
            isConnected && m.usingRelay -> "Via relay"
            isConnected && s.optString("relay").isNotEmpty() && s.optString("relayState") == "direct" -> "Direct fallback"
            relayConfigured -> "Relay on"
            else -> ""
        }
        if (relayActiveText.isNotEmpty()) {
            profileRelayDot.text = relayActiveText
            val isFallback = relayActiveText == "Direct fallback"
            profileRelayDot.setTextColor(a.c(when {
                isFallback -> R.color.warn_text
                relayActiveText == "Via relay" -> R.color.connected_text
                else -> R.color.primary
            }))
            profileRelayDot.background = a.pillShape(a.c(when {
                isFallback -> R.color.warn_soft
                relayActiveText == "Via relay" -> R.color.connected_soft
                else -> R.color.primary_soft
            }))
            profileRelayDot.visibility = View.VISIBLE
        } else {
            profileRelayDot.visibility = View.GONE
        }
        val linkEntry = activeProfile?.takeIf { !isStagedApplied && it.id.isNotEmpty() && it.revision >= 0L }
        linkTargetId = linkEntry?.id.orEmpty()
        linkTargetRev = linkEntry?.revision ?: -1L
        profileLinkShortcut.visibility = if (linkEntry != null) View.VISIBLE else View.GONE
        profileCard.contentDescription = listOfNotNull(
            profileName.text.toString(),
            profileHost.text.toString().ifEmpty { null },
            relayActiveText.ifEmpty { null },
            "Open Profiles",
        ).joinToString(", ")

        // Drive Mode segmented control from authoritative ackedMode when running.
        val activeMode = if (isActive && m.ackedMode.isNotEmpty()) m.ackedMode else m.prefs.mode
        val modeIndex = MODES.indexOf(activeMode).coerceAtLeast(0)
        mode.select(modeIndex)
        val baseHint = MODE_HINTS[activeMode].orEmpty()
        modeHint.text = when {
            isActive && m.prefs.mode != activeMode && m.lastPrefsError.isNotEmpty() ->
                "$baseHint Saved: ${m.prefs.mode.replaceFirstChar { it.uppercase() }} (unapplied)."
            isActive && m.prefs.mode != activeMode ->
                "$baseHint Applying ${m.prefs.mode.replaceFirstChar { it.uppercase() }}…"
            else -> baseHint
        }

        // Compact 2-column traffic card (hidden when OFF / CONNECTING / BLOCKED).
        trafficCard.visibility = if (isActive) View.VISIBLE else View.GONE
        if (isActive) {
            val since = formatSince(m.connectedSinceMs)
            sessionHeader.text = if (since.isNotEmpty()) "Session · $since" else "Session"
            upRate.text = formatRate(s.optLong("upBytesPerSecond"))
            upTotal.text = "${formatBytes(s.optLong("upBytes"))} sent"
            downRate.text = formatRate(s.optLong("downBytesPerSecond"))
            downTotal.text = "${formatBytes(s.optLong("downBytes"))} received"
            val minuteBucket = if (m.connectedSinceMs > 0L) (System.currentTimeMillis() - m.connectedSinceMs) / 60_000L else -1L
            if (minuteBucket != lastSummaryMinute) {
                lastSummaryMinute = minuteBucket
                trafficCard.contentDescription = "${sessionHeader.text}. Upload ${upTotal.text}, Download ${downTotal.text}"
            }
        } else {
            lastSummaryMinute = -1L
        }
    }

    private fun renderRoutePill(m: Model, phase: String) {
        val s = m.status
        when (phase) {
            VpnControl.PHASE_CONNECTED -> {
                val activeTier = s.optString("tier").ifEmpty { m.prefs.tier }
                val tierPref = s.optString("tierPreference").ifEmpty { m.prefs.tier }
                val validRtt = m.measuredProfileId.isNotEmpty() && m.measuredProfileId == m.appliedProfileId &&
                    !s.isNull("latencyMs")
                val msLabel = if (validRtt) "${s.optLong("latencyMs")} ms" else null
                val relayTag = when {
                    m.usingRelay -> "Relay"
                    s.optString("relay").isNotEmpty() && s.optString("relayState") == "direct" -> "Direct fallback"
                    else -> null
                }
                val parts = mutableListOf<String>()
                if (tierPref == "auto") {
                    parts.add("Auto")
                    parts.add(routeName(activeTier))
                } else {
                    parts.add(routeName(activeTier))
                }
                if (msLabel != null) parts.add(msLabel)
                if (relayTag != null) parts.add(relayTag)
                val label = parts.joinToString(" · ")
                pillTarget = PillTarget.ROUTING
                routePill.isEnabled = true
                routePill.setState(
                    text = label,
                    textColor = a.c(R.color.text),
                    bgColor = a.c(R.color.surface2),
                    showChevron = true,
                    actionLabel = "$label. Open Routing",
                )
            }
            VpnControl.PHASE_DIRECT -> {
                pillTarget = PillTarget.ROUTING
                routePill.isEnabled = true
                routePill.setState(
                    text = "Direct · Rules paused",
                    textColor = a.c(R.color.direct),
                    bgColor = a.c(R.color.direct_soft),
                    showChevron = true,
                    actionLabel = "Direct mode, rules paused. Open Routing",
                )
            }
            VpnControl.PHASE_BLOCKED -> {
                pillTarget = PillTarget.LOGS
                routePill.isEnabled = true
                routePill.setState(
                    text = "View logs",
                    textColor = a.c(R.color.danger_text),
                    bgColor = a.c(R.color.danger_soft),
                    showChevron = true,
                    actionLabel = "Traffic blocked. View logs",
                )
            }
            VpnControl.PHASE_SWITCHING -> {
                pillTarget = PillTarget.NONE
                routePill.isEnabled = false
                routePill.setState(
                    text = "Switching profile…",
                    textColor = a.c(R.color.primary),
                    bgColor = a.c(R.color.primary_soft),
                    showChevron = false,
                )
            }
            VpnControl.PHASE_CONNECTING -> {
                pillTarget = PillTarget.NONE
                routePill.isEnabled = false
                routePill.setState(
                    text = "Starting tunnel…",
                    textColor = a.c(R.color.primary),
                    bgColor = a.c(R.color.primary_soft),
                    showChevron = false,
                )
            }
            VpnControl.PHASE_UNKNOWN -> {
                pillTarget = PillTarget.NONE
                routePill.isEnabled = false
                routePill.setState(
                    text = "Checking VPN status…",
                    textColor = a.c(R.color.muted),
                    bgColor = a.c(R.color.surface2),
                    showChevron = false,
                )
            }
            else -> {
                val effectiveTier = m.prefs.withAvailableTier(m.hasCdn).tier
                val label = "Route · ${routeName(effectiveTier)}"
                pillTarget = PillTarget.ROUTING
                routePill.isEnabled = true
                routePill.setState(
                    text = label,
                    textColor = a.c(R.color.muted),
                    bgColor = a.c(R.color.surface2),
                    showChevron = true,
                    actionLabel = "$label. Open Routing",
                )
            }
        }
    }

    companion object {
        val MODES = listOf("smart", "global", "direct")
        val MODE_HINTS = mapOf(
            "smart" to "Local and China sites go direct. Everything else uses Pipe.",
            "global" to "Traffic uses Pipe by default. Custom rules and LAN stay respected.",
            "direct" to "Proxy routing and custom rules are paused.",
        )
    }
}
