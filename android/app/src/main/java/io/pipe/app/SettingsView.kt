// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import mobile.Mobile
import org.json.JSONObject

internal class SettingsView(private val a: Activity, private val act: Actions) {
    val root = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
    private val scroll = ScrollView(a).apply { isFillViewport = true }
    private val body = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(a.dp(SCREEN_INSET), a.dp(8), a.dp(SCREEN_INSET), a.dp(28))
    }

    private val prefsBanner = LinearLayout(a).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(a.dp(14), a.dp(10), a.dp(8), a.dp(10))
        visibility = View.GONE
    }
    private val prefsBannerText = a.text("", 13f, a.c(R.color.text))
    private val prefsRetryButton = a.quietButton("Retry", a.c(R.color.danger_text)).apply {
        setOnClickListener { act.retryPrefs() }
        visibility = View.GONE
    }

    private val ipv6Switch = Switch(a).apply {
        id = R.id.ipv6
        contentDescription = "IPv6"
        minimumWidth = a.dp(48)
        minimumHeight = a.dp(48)
    }
    private val ipv6Subtitle = a.text(IPV6_SUBTITLE, 13f, a.c(R.color.muted))
    private val ipv6RetryButton = a.quietButton("Retry", a.c(R.color.warn_text)).apply {
        setOnClickListener { act.retryPrefs() }
        visibility = View.GONE
    }
    private val appsSummary = a.text("All apps", 13f, a.c(R.color.muted))

    private val logLevel = Segmented(
        a,
        listOf("Normal", "Every connection"),
        listOf(R.id.log_normal, R.id.log_connections),
        minHeightDp = 54,
    ) { act.setLogLevel(if (it == 0) "warn" else "info") }
    private val logHint = a.text("", 13f, a.c(R.color.muted))

    private val updates = UpdatesView(a, act)
    private var suppressIpv6Listener = false

    init {
        val header = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(56)
            setPadding(a.dp(SCREEN_INSET), 0, a.dp(SCREEN_INSET), 0)
        }
        header.add(a.titleText("Settings", 26f), 0, WRAP, weight = 1f)
        root.add(header, MATCH, WRAP)

        prefsBanner.add(prefsBannerText, 0, WRAP, weight = 1f)
        prefsBanner.add(prefsRetryButton, WRAP, WRAP, start = 8)
        body.add(prefsBanner, bottom = 14)

        // Connection section.
        body.add(a.heading("Connection"))
        val connectionCard = a.groupedCard()

        // Inline IPv6 row.
        val ipv6Row = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(64)
            setPadding(a.dp(16), a.dp(12), a.dp(12), a.dp(12))
            background = a.pressable(Color.TRANSPARENT, 0, neutralRipple = true)
            isClickable = true
            isFocusable = true
            setOnClickListener {
                if (ipv6Switch.isEnabled) ipv6Switch.toggle()
            }
        }
        val ipv6Words = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        ipv6Words.add(a.text("IPv6", 16f, a.c(R.color.text), medium = true))
        ipv6Words.add(ipv6Subtitle, top = 2)
        ipv6Row.add(ipv6Words, 0, WRAP, weight = 1f)
        ipv6Row.add(ipv6RetryButton, WRAP, WRAP, start = 4)
        ipv6Row.add(ipv6Switch, WRAP, WRAP, start = 4)
        ipv6Switch.setOnCheckedChangeListener { _, enabled ->
            if (!suppressIpv6Listener) act.setIpv6(enabled)
        }
        connectionCard.addView(ipv6Row)

        connectionCard.addView(a.hairlineDivider(insetStartDp = 16))

        // Per-app VPN row.
        val appsRow = a.tapRow(minHeightDp = 62).apply {
            id = R.id.open_apps
            setPadding(a.dp(16), a.dp(12), a.dp(12), a.dp(12))
            background = a.pressable(Color.TRANSPARENT, 0, neutralRipple = true)
            setOnClickListener { act.openApps() }
        }
        val appsWords = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        appsWords.add(a.text("Per-app VPN", 16f, a.c(R.color.text), medium = true))
        appsWords.add(appsSummary, top = 2)
        appsRow.add(appsWords, 0, WRAP, weight = 1f)
        appsRow.add(a.vectorIcon(R.drawable.ic_chevron_right, a.c(R.color.muted)), a.dp(20), a.dp(20), start = 8)
        connectionCard.addView(appsRow)

        connectionCard.addView(a.hairlineDivider(insetStartDp = 16))

        // Android VPN settings row + Always-on / Lockdown guidance.
        val sysVpnRow = a.tapRow(minHeightDp = 68).apply {
            setPadding(a.dp(16), a.dp(12), a.dp(12), a.dp(12))
            background = a.pressable(Color.TRANSPARENT, 0, neutralRipple = true)
            setOnClickListener {
                try {
                    a.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                } catch (_: Exception) {
                    act.toast("Open Android settings and search for VPN")
                }
            }
        }
        val sysWords = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        sysWords.add(a.text("Android VPN settings", 16f, a.c(R.color.text), medium = true))
        sysWords.add(
            a.text("Enable Always-on VPN and Block connections without VPN for a kill switch.", 13f, a.c(R.color.muted)),
            top = 2,
        )
        sysVpnRow.add(sysWords, 0, WRAP, weight = 1f)
        sysVpnRow.add(a.vectorIcon(R.drawable.ic_chevron_right, a.c(R.color.muted)), a.dp(20), a.dp(20), start = 8)
        connectionCard.addView(sysVpnRow)

        body.add(connectionCard, top = 8)

        // Diagnostics section.
        body.add(a.heading("Diagnostics"), top = 20)
        val diagCard = a.groupedCard()

        val logsRow = a.tapRow(minHeightDp = 60).apply {
            setPadding(a.dp(16), a.dp(12), a.dp(12), a.dp(12))
            background = a.pressable(Color.TRANSPARENT, 0, neutralRipple = true)
            setOnClickListener { act.openLogs() }
        }
        val logsWords = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        logsWords.add(a.text("Logs", 16f, a.c(R.color.text), medium = true))
        logsWords.add(a.text("Inspect recent tunnel activity in memory.", 13f, a.c(R.color.muted)), top = 2)
        logsRow.add(logsWords, 0, WRAP, weight = 1f)
        logsRow.add(a.vectorIcon(R.drawable.ic_chevron_right, a.c(R.color.muted)), a.dp(20), a.dp(20), start = 8)
        diagCard.addView(logsRow)

        diagCard.addView(a.hairlineDivider(insetStartDp = 16))

        val detailBox = LinearLayout(a).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(a.dp(16), a.dp(12), a.dp(16), a.dp(14))
        }
        detailBox.add(a.text("Log detail", 16f, a.c(R.color.text), medium = true))
        detailBox.add(logLevel, MATCH, WRAP, top = 10)
        detailBox.add(logHint, MATCH, WRAP, top = 8)
        diagCard.addView(detailBox)

        body.add(diagCard, top = 8)

        // Updates section.
        body.add(a.heading("Updates"), top = 20)
        body.add(updates.root, top = 8)

        // About section.
        body.add(a.heading("About"), top = 20)
        val aboutCard = a.groupedCard(padH = 16, padV = 14)
        aboutCard.add(a.text("Pipe ${Mobile.version()}", 15f, a.c(R.color.text), medium = true))
        aboutCard.add(
            a.text("A private VPN. Logs stay in memory and are never written to disk.", 13f, a.c(R.color.muted)),
            top = 2,
        )
        body.add(aboutCard, top = 8)

        scroll.addView(body, MATCH, WRAP)
        root.add(scroll, MATCH, 0, weight = 1f)
    }

    fun renderUpdates(status: JSONObject) = updates.render(status)

    fun render(m: Model) {
        val phase = m.phase
        val isUnknown = phase == VpnControl.PHASE_UNKNOWN
        val isBlocked = phase == VpnControl.PHASE_BLOCKED
        val isActiveOrBusy = phase in setOf(
            VpnControl.PHASE_CONNECTED, VpnControl.PHASE_DIRECT,
            VpnControl.PHASE_CONNECTING, VpnControl.PHASE_SWITCHING,
        )
        val hasUnapplied = m.prefs.prefRevision > m.ackedPrefRevision

        when {
            m.lastPrefsError.isNotEmpty() -> {
                prefsBanner.visibility = View.VISIBLE
                prefsBanner.background = a.shape(a.c(R.color.danger_soft), 14, a.c(R.color.hairline))
                prefsBannerText.text = m.lastPrefsError
                prefsBannerText.setTextColor(a.c(R.color.danger_text))
                prefsRetryButton.visibility = View.VISIBLE
            }
            isBlocked && hasUnapplied -> {
                prefsBanner.visibility = View.VISIBLE
                prefsBanner.background = a.shape(a.c(R.color.warn_soft), 14, a.c(R.color.hairline))
                prefsBannerText.text = "Staged for next connection."
                prefsBannerText.setTextColor(a.c(R.color.warn_text))
                prefsRetryButton.visibility = View.GONE
            }
            isActiveOrBusy && hasUnapplied && m.pendingIpv6Rev == 0L -> {
                prefsBanner.visibility = View.VISIBLE
                prefsBanner.background = a.shape(a.c(R.color.primary_soft), 14, a.c(R.color.hairline))
                prefsBannerText.text = "Applying…"
                prefsBannerText.setTextColor(a.c(R.color.primary))
                prefsRetryButton.visibility = View.GONE
            }
            else -> prefsBanner.visibility = View.GONE
        }

        // Inline IPv6 state with authoritative ACK / uncertain / staged tracking.
        val applyingIpv6 = m.pendingIpv6Rev > 0L || m.ipv6Submitting
        val ipv6Staged = isBlocked && hasUnapplied && m.prefs.ipv6 != m.ackedIpv6
        suppressIpv6Listener = true
        ipv6Switch.isChecked = if (applyingIpv6) m.pendingIpv6Target else m.prefs.ipv6
        ipv6Switch.isEnabled = !m.ipv6Submitting && (!applyingIpv6 || m.ipv6Uncertain)
        suppressIpv6Listener = false
        ipv6Subtitle.text = when {
            applyingIpv6 && m.ipv6Uncertain -> "Status uncertain — waiting for VPN confirmation."
            applyingIpv6 -> "Applying…"
            isUnknown -> "Checking VPN status…"
            ipv6Staged -> "Staged for next connection."
            m.ipv6Error.isNotEmpty() -> m.ipv6Error
            else -> IPV6_SUBTITLE
        }
        ipv6Subtitle.setTextColor(
            a.c(
                when {
                    (applyingIpv6 && m.ipv6Uncertain) || ipv6Staged -> R.color.warn_text
                    m.ipv6Error.isNotEmpty() && !applyingIpv6 -> R.color.danger_text
                    applyingIpv6 -> R.color.primary
                    else -> R.color.muted
                }
            )
        )
        val showIpv6Retry = (applyingIpv6 && m.ipv6Uncertain) || (!applyingIpv6 && m.ipv6Error.isNotEmpty())
        ipv6RetryButton.visibility = if (showIpv6Retry) View.VISIBLE else View.GONE
        if (showIpv6Retry) {
            ipv6RetryButton.setTextColor(a.c(if (m.ipv6Uncertain) R.color.warn_text else R.color.danger_text))
        }

        // Live Per-app VPN summary.
        val count = m.prefs.packages.size
        appsSummary.text = when (m.prefs.perApp) {
            "bypass" -> if (count == 0) "Bypass selected (none)" else "$count bypassed"
            "only" -> if (count == 0) "Only selected (none)" else "$count included"
            else -> "All apps"
        }

        // Log detail segmented control.
        val level = m.prefs.logLevel
        logLevel.select(if (level == "info") 1 else 0)
        val baseHint = if (level == "info") "Logs record every connection and route."
        else "Logs record warnings and errors only."
        logHint.text = when {
            isBlocked && hasUnapplied -> "$baseHint Staged for next connection."
            isActiveOrBusy && hasUnapplied && m.pendingIpv6Rev == 0L -> "$baseHint Applying…"
            else -> baseHint
        }
    }

    private companion object {
        const val IPV6_SUBTITLE = "Controls IPv6 dialing and DNS; TUN IPv6 follows network availability."
    }
}
