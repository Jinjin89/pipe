// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.app.Activity
import android.content.res.ColorStateList
import android.graphics.Color
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView

internal class ProfilesView(private val a: Activity, private val act: Actions) {
    val root = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
    private val scroll = ScrollView(a).apply { isFillViewport = true }
    private val body = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(a.dp(SCREEN_INSET), a.dp(8), a.dp(SCREEN_INSET), a.dp(24))
    }
    private val addButton = LinearLayout(a).apply {
        id = R.id.import_profile
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = a.dp(48)
        setPadding(a.dp(14), a.dp(8), a.dp(16), a.dp(8))
        isClickable = true
        isFocusable = true
        contentDescription = "Add profile"
        asButtonRole()
        setOnClickListener { act.showImport() }
    }
    private val checkingBanner = a.text("Checking VPN status…", 13f, a.c(R.color.muted), medium = true).apply {
        setPadding(a.dp(14), a.dp(10), a.dp(14), a.dp(10))
        background = a.shape(a.c(R.color.surface2), 14, a.c(R.color.hairline))
        visibility = View.GONE
    }
    private val listCard = a.groupedCard()
    private val emptyBox = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER
        setPadding(a.dp(20), a.dp(40), a.dp(20), a.dp(40))
        visibility = View.GONE
    }
    private val unreadableBox = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER
        setPadding(a.dp(20), a.dp(40), a.dp(20), a.dp(40))
        visibility = View.GONE
    }

    private class RowHolder(
        val id: String,
        val root: LinearLayout,
        val stripe: View,
        val title: TextView,
        val host: TextView,
        val statusRow: LinearLayout,
        val statusDot: View,
        val statusSpinner: ProgressBar,
        val statusText: TextView,
        val metricBox: LinearLayout,
        val metricValue: TextView,
        val metricAge: TextView,
        val detailsButton: ImageButton,
    ) {
        var lastStripeColor = Int.MIN_VALUE
        var lastStatusKey = ""
        var lastMetricKey = ""
        var lastDescription = ""
    }

    private val rowHolders = linkedMapOf<String, RowHolder>()
    private var lastOrder: List<String> = emptyList()

    init {
        val header = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(56)
            setPadding(a.dp(SCREEN_INSET), 0, a.dp(SCREEN_INSET - 4), 0)
        }
        header.add(a.titleText("Profiles", 26f), 0, WRAP, weight = 1f)

        val addInner = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(a.dp(12), a.dp(7), a.dp(14), a.dp(7))
            background = a.pressablePill(a.c(R.color.primary_soft), neutralRipple = false)
        }
        addInner.add(a.vectorIcon(R.drawable.ic_add, a.c(R.color.primary)), a.dp(16), a.dp(16))
        addInner.add(a.text("Add", 14f, a.c(R.color.primary), medium = true).apply {
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, start = 4)
        addButton.setPadding(a.dp(4), a.dp(6), a.dp(4), a.dp(6))
        addButton.addView(addInner, LinearLayout.LayoutParams(WRAP, WRAP))
        header.add(addButton, WRAP, WRAP)
        root.add(header, MATCH, WRAP)

        body.add(checkingBanner, bottom = 10)
        body.add(listCard)
        body.add(emptyBox)
        body.add(unreadableBox)
        buildEmpty()
        buildUnreadable()
        scroll.addView(body, MATCH, WRAP)
        root.add(scroll, MATCH, 0, weight = 1f)
    }

    private fun buildEmpty() {
        emptyBox.add(
            a.vectorIcon(R.drawable.ic_tab_profiles, a.c(R.color.muted)),
            a.dp(40), a.dp(40),
        )
        emptyBox.add(a.text("No profiles yet", 17f, a.c(R.color.text), medium = true), WRAP, WRAP, top = 12)
        emptyBox.add(
            a.text("Scan a QR code, choose an image, or paste a Pipe link.", 14f, a.c(R.color.muted)).apply {
                gravity = Gravity.CENTER
            },
            MATCH, WRAP, top = 4,
        )
        emptyBox.add(
            a.button("Add profile", primary = true).apply { setOnClickListener { act.showImport() } },
            WRAP, WRAP, top = 16,
        )
    }

    private fun buildUnreadable() {
        unreadableBox.add(
            a.vectorIcon(R.drawable.ic_shield, a.c(R.color.danger_text)),
            a.dp(40), a.dp(40),
        )
        unreadableBox.add(a.text("Saved profiles are unreadable", 17f, a.c(R.color.text), medium = true), WRAP, WRAP, top = 12)
        unreadableBox.add(
            a.text("Import a profile link to replace the unreadable store.", 14f, a.c(R.color.muted)).apply {
                gravity = Gravity.CENTER
            },
            MATCH, WRAP, top = 4,
        )
        unreadableBox.add(
            a.button("Recover profile", primary = true).apply { setOnClickListener { act.showImport() } },
            WRAP, WRAP, top = 16,
        )
    }

    fun render(m: Model) {
        val phase = m.phase
        checkingBanner.visibility = if (!m.unreadableProfiles && phase == VpnControl.PHASE_UNKNOWN) {
            View.VISIBLE
        } else {
            View.GONE
        }
        if (m.unreadableProfiles) {
            listCard.visibility = View.GONE
            emptyBox.visibility = View.GONE
            unreadableBox.visibility = View.VISIBLE
            return
        }
        val entries = m.profiles.entries
        if (entries.isEmpty()) {
            listCard.visibility = View.GONE
            unreadableBox.visibility = View.GONE
            emptyBox.visibility = View.VISIBLE
            return
        }

        unreadableBox.visibility = View.GONE
        emptyBox.visibility = View.GONE
        listCard.visibility = View.VISIBLE

        val s = m.status
        val latencyMs = if (s.isNull("latencyMs")) null else s.optLong("latencyMs")
        val relayState = s.optString("relayState")
        val ageText = if (m.measuredAtMs > 0L) formatAge(m.measuredAtMs) else ""

        // Retain keyed row holders; only rebuild listCard children when the ID order changes.
        val order = entries.map { it.id }
        if (order != lastOrder) {
            val presentIds = order.toHashSet()
            rowHolders.keys.retainAll(presentIds)
            order.forEach { id ->
                if (id !in rowHolders) rowHolders[id] = createRowHolder(id)
            }
            listCard.removeAllViews()
            order.forEachIndexed { index, id ->
                if (index > 0) listCard.addView(a.hairlineDivider(insetStartDp = 20))
                listCard.addView(rowHolders.getValue(id).root)
            }
            lastOrder = order
        }

        entries.forEachIndexed { index, profile ->
            val holder = rowHolders.getValue(profile.id)
            updateRowHolder(holder, m, index, profile, phase, latencyMs, relayState, ageText)
        }
    }

    private fun createRowHolder(profileId: String): RowHolder {
        val row = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(72)
            background = a.pressable(Color.TRANSPARENT, 0, neutralRipple = true)
            isClickable = true
            isFocusable = true
            setOnClickListener { act.selectOrSwitchProfile(profileId) }
        }

        val stripe = View(a).apply {
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        row.add(stripe, a.dp(3), a.dp(28), start = 8, end = 9)

        val content = LinearLayout(a).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, a.dp(12), a.dp(6), a.dp(12))
        }
        val title = a.text("", 16f, a.c(R.color.text), medium = true).oneLine()
        val host = a.text("", 13f, a.c(R.color.muted)).oneLine()
        val statusRow = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            visibility = View.GONE
        }
        val statusDot = View(a).apply {
            visibility = View.GONE
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        val statusSpinner = ProgressBar(a, null, android.R.attr.progressBarStyleSmall).apply {
            indeterminateTintList = ColorStateList.valueOf(a.c(R.color.primary))
            visibility = View.GONE
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        val statusText = a.text("", 12f, a.c(R.color.muted), medium = true).apply { maxLines = 2 }
        statusRow.add(statusDot, a.dp(6), a.dp(6), end = 6)
        statusRow.add(statusSpinner, a.dp(14), a.dp(14), end = 6)
        statusRow.add(statusText, 0, WRAP, weight = 1f)

        content.add(title)
        content.add(host, top = 2)
        content.add(statusRow, top = 4)
        row.add(content, 0, WRAP, weight = 1f)

        val metricBox = LinearLayout(a).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.END
            visibility = View.GONE
        }
        val metricValue = a.text("", 13f, a.c(R.color.connected_text), medium = true).tabular()
        val metricAge = a.text("", 11f, a.c(R.color.muted)).tabular()
        metricBox.add(metricValue, WRAP, WRAP)
        metricBox.add(metricAge, WRAP, WRAP)
        row.add(metricBox, WRAP, WRAP, start = 6)

        val detailsButton = ImageButton(a).apply {
            setImageResource(R.drawable.ic_chevron_right)
            imageTintList = ColorStateList.valueOf(a.c(R.color.muted))
            scaleType = ImageView.ScaleType.CENTER_INSIDE
            background = a.pressableBorderless(24, neutralRipple = true)
            tooltipText = "Profile details"
            minimumWidth = a.dp(48)
            minimumHeight = a.dp(48)
            setPadding(a.dp(12), a.dp(12), a.dp(12), a.dp(12))
            setOnClickListener { act.openProfileDetail(profileId) }
        }
        row.add(detailsButton, a.dp(48), a.dp(48), start = 2, end = 4)

        return RowHolder(
            id = profileId,
            root = row,
            stripe = stripe,
            title = title,
            host = host,
            statusRow = statusRow,
            statusDot = statusDot,
            statusSpinner = statusSpinner,
            statusText = statusText,
            metricBox = metricBox,
            metricValue = metricValue,
            metricAge = metricAge,
            detailsButton = detailsButton,
        )
    }

    private fun updateRowHolder(
        holder: RowHolder,
        m: Model,
        index: Int,
        profile: SavedProfile,
        phase: String,
        latencyMs: Long?,
        relayState: String,
        ageText: String,
    ) {
        val displayName = m.names.getOrElse(index) { "Unavailable profile" }
        val domain = m.domains.getOrElse(index) { "" }
        val isUnknown = phase == VpnControl.PHASE_UNKNOWN
        val isSelected = profile.id == m.profiles.selectedId
        val isApplied = profile.id.isNotEmpty() && profile.id == m.appliedProfileId
        val isTarget = profile.id.isNotEmpty() && profile.id == m.targetProfileId &&
            (phase == VpnControl.PHASE_SWITCHING || phase == VpnControl.PHASE_CONNECTING)
        val isConnected = isApplied && phase == VpnControl.PHASE_CONNECTED
        val isDirect = isApplied && phase == VpnControl.PHASE_DIRECT
        val isBlocked = isApplied && phase == VpnControl.PHASE_BLOCKED
        val failedHere = (profile.id == m.lastSwitchFailedProfileId && m.lastSwitchFailedMessage.isNotEmpty()) ||
            (isBlocked && m.lastError.isNotEmpty())

        holder.root.isEnabled = !isUnknown
        holder.root.alpha = if (isUnknown) 0.72f else 1f

        val stripeColor = when {
            isConnected -> a.c(R.color.connected)
            isDirect -> a.c(R.color.direct)
            isBlocked || failedHere -> a.c(R.color.danger)
            isTarget || isSelected -> a.c(R.color.primary)
            else -> Color.TRANSPARENT
        }
        if (holder.lastStripeColor != stripeColor) {
            holder.lastStripeColor = stripeColor
            holder.stripe.background = a.pillShape(stripeColor)
        }

        holder.title.text = displayName

        val hostParts = mutableListOf<String>()
        if (domain.isNotEmpty()) hostParts.add(domain)
        when {
            isConnected && relayState == "via" -> hostParts.add("Via relay")
            isConnected && profile.relay.on && relayState == "direct" -> hostParts.add("Direct fallback")
            profile.relay.on && profile.relay.code.isNotEmpty() -> hostParts.add("Relay")
        }
        holder.host.text = hostParts.joinToString(" · ")

        val statusLabel: String
        val statusMode: String
        val statusColor: Int
        var dotColor = 0
        when {
            failedHere -> {
                statusMode = "text"
                statusLabel = if (isBlocked) m.lastError.ifEmpty { "Traffic blocked" } else m.lastSwitchFailedMessage
                statusColor = a.c(R.color.danger_text)
            }
            isTarget -> {
                statusMode = "spinner"
                statusLabel = if (phase == VpnControl.PHASE_CONNECTING) "Connecting…" else "Switching…"
                statusColor = a.c(R.color.primary)
            }
            isConnected -> {
                statusMode = "dot"
                statusLabel = "Connected"
                dotColor = a.c(R.color.connected)
                statusColor = a.c(R.color.connected_text)
            }
            isDirect -> {
                statusMode = "dot"
                statusLabel = "Direct"
                dotColor = a.c(R.color.direct)
                statusColor = a.c(R.color.direct)
            }
            isSelected && !isUnknown -> {
                statusMode = "text"
                statusLabel = "Selected"
                statusColor = a.c(R.color.primary)
            }
            else -> {
                statusMode = "none"
                statusLabel = ""
                statusColor = 0
            }
        }
        val statusKey = "$statusMode|$statusLabel|$statusColor|$dotColor"
        if (holder.lastStatusKey != statusKey) {
            holder.lastStatusKey = statusKey
            if (statusMode == "none") {
                holder.statusRow.visibility = View.GONE
            } else {
                holder.statusRow.visibility = View.VISIBLE
                holder.statusText.text = statusLabel
                holder.statusText.setTextColor(statusColor)
                holder.statusSpinner.visibility = if (statusMode == "spinner") View.VISIBLE else View.GONE
                if (statusMode == "dot") {
                    holder.statusDot.background = a.pillShape(dotColor)
                    holder.statusDot.visibility = View.VISIBLE
                } else {
                    holder.statusDot.visibility = View.GONE
                }
            }
        }

        val activeTier = m.status.optString("tier")
        val activeRoute = m.status.optJSONObject("routes")?.optJSONObject(activeTier)
        val rttLabel = if (m.measuredProfileId.isNotEmpty() && m.measuredProfileId == profile.id && m.measuredAtMs > 0L) {
            when {
                latencyMs != null -> "$latencyMs ms"
                activeRoute?.optBoolean("ok") == true && activeRoute.optLong("ms") == 0L -> "Reachable"
                activeRoute?.optBoolean("ok") == true -> "${activeRoute.optLong("ms")} ms"
                else -> ""
            }
        } else ""
        val metricKey = "$rttLabel|$ageText"
        if (holder.lastMetricKey != metricKey) {
            holder.lastMetricKey = metricKey
            if (rttLabel.isNotEmpty()) {
                holder.metricBox.visibility = View.VISIBLE
                holder.metricValue.text = rttLabel
                holder.metricAge.text = ageText
                holder.metricAge.visibility = if (ageText.isNotEmpty()) View.VISIBLE else View.GONE
            } else {
                holder.metricBox.visibility = View.GONE
            }
        }

        val detailDesc = "Details for $displayName"
        if (holder.detailsButton.contentDescription != detailDesc) {
            holder.detailsButton.contentDescription = detailDesc
        }
        val stateDescription = when {
            isUnknown -> "Checking status"
            isConnected -> "Connected"
            isDirect -> "Direct"
            isTarget -> if (phase == VpnControl.PHASE_CONNECTING) "Connecting" else "Switching"
            isBlocked -> "Traffic blocked"
            isSelected -> "Selected, disconnected"
            else -> "Not selected"
        }
        val rowDesc = listOfNotNull(displayName, domain.ifEmpty { null }, stateDescription).joinToString(", ")
        if (holder.lastDescription != rowDesc) {
            holder.lastDescription = rowDesc
            holder.root.contentDescription = rowDesc
        }
    }
}
