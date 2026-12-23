// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.app.Activity
import android.app.AlertDialog
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import org.json.JSONObject

internal class ProfileDetailView(private val a: Activity, private val act: Actions) {
    val root = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
    private val toolbarTitle = a.titleText("Profile details", 20f)
    private val scroll = ScrollView(a).apply { isFillViewport = true }
    private val col = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(a.dp(SCREEN_INSET), a.dp(8), a.dp(SCREEN_INSET), a.dp(28))
    }

    private val aliasDisplay = a.text("", 16f, a.c(R.color.text), medium = true)
    private val aliasEditToggle = a.quietButton("Edit")
    private val aliasEditor = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        visibility = View.GONE
    }
    private val aliasInput = styledInput("Display name")
    private val aliasError = a.text("", 13f, a.c(R.color.danger_text)).apply { visibility = View.GONE }

    private val serverRows = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }

    private val relayStatus = a.text("", 13f, a.c(R.color.muted))
    private val relaySwitch = Switch(a).apply {
        text = "Use relay"
        textSize = 15f
        setTextColor(a.c(R.color.text))
        minHeight = a.dp(48)
    }
    private val relayFields = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        visibility = View.GONE
    }
    private val relayInput = styledInput("Relay IP, name, or code").apply {
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
    }
    private val relayError = a.text("", 13f, a.c(R.color.danger_text)).apply { visibility = View.GONE }
    private val saveRelayButton = a.button("Save relay", primary = true)

    private val deviceLinkRow = a.tapRow(minHeightDp = 64).apply {
        setPadding(a.dp(16), a.dp(12), a.dp(12), a.dp(12))
        background = a.pressable(a.c(R.color.surface), GROUP_RADIUS, a.c(R.color.hairline), neutralRipple = true)
    }
    private val deleteButton = a.button("Delete profile", danger = true)

    private var boundProfile: SavedProfile? = null
    private var boundProfileId = ""
    private var boundDisplayName = ""
    private var boundLinkName = ""
    private var lastSummarySignature = ""
    private var lastModelPhase = VpnControl.PHASE_UNKNOWN
    private var lastModelAppliedId = ""
    private var lastModelTargetId = ""
    private var lastModelProfileCount = 0

    private var aliasDraftProfileId = ""
    private var aliasDraftRevision = -1L
    private var aliasDraftMetaRevision = -1L
    private var aliasDraftGen = 0L
    private var aliasDirty = false
    private var suppressAliasWatcher = false

    private var relayDraftProfileId = ""
    private var relayDraftRevision = -1L
    private var relayDraftLink = ""
    private var relayDraftGen = 0L
    private var relayDirty = false
    private var suppressRelayWatcher = false
    private var confirmDialog: AlertDialog? = null

    init {
        val toolbar = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(56)
            setPadding(a.dp(8), 0, a.dp(SCREEN_INSET), 0)
        }
        toolbar.add(a.iconAction(R.drawable.ic_back, "Back", a.c(R.color.text)) { act.navigateBack() }, a.dp(48), a.dp(48))
        toolbar.add(toolbarTitle, 0, WRAP, start = 8, weight = 1f)
        root.add(toolbar, MATCH, WRAP)

        // Display name (local alias) section.
        col.add(a.heading("Display name"))
        val aliasCard = a.groupedCard(padH = 16, padV = 12)
        val aliasTop = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        aliasTop.add(aliasDisplay, 0, WRAP, weight = 1f)
        aliasTop.add(aliasEditToggle, WRAP, WRAP)
        aliasCard.add(aliasTop)

        aliasEditor.add(aliasInput, MATCH, WRAP, top = 8)
        aliasEditor.add(aliasError, MATCH, WRAP, top = 4)
        val aliasActions = LinearLayout(a).apply { orientation = LinearLayout.HORIZONTAL }
        aliasActions.add(a.button("Save", primary = true).apply {
            setOnClickListener { saveAlias() }
        }, 0, WRAP, weight = 1f)
        aliasActions.add(a.button("Cancel").apply {
            setOnClickListener {
                aliasDirty = false
                aliasEditor.visibility = View.GONE
                aliasEditToggle.visibility = View.VISIBLE
                aliasError.visibility = View.GONE
            }
        }, 0, WRAP, start = 8, weight = 1f)
        aliasEditor.add(aliasActions, MATCH, WRAP, top = 10)
        aliasCard.add(aliasEditor)
        aliasCard.add(
            a.text("Stored locally on this phone. Credentials and proxy username stay unchanged.", 13f, a.c(R.color.muted)),
            top = 6,
        )
        col.add(aliasCard, top = 8)

        aliasInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                if (!suppressAliasWatcher) {
                    aliasDraftGen++
                    aliasDirty = true
                }
            }
            override fun afterTextChanged(s: Editable?) = Unit
        })

        aliasEditToggle.setOnClickListener {
            val profile = boundProfile ?: return@setOnClickListener
            aliasDraftProfileId = profile.id
            aliasDraftRevision = profile.revision
            aliasDraftMetaRevision = profile.metaRevision
            aliasDraftGen++
            aliasDirty = false
            suppressAliasWatcher = true
            aliasInput.setText(profile.alias.ifEmpty { boundLinkName })
            aliasInput.setSelection(aliasInput.text.length)
            suppressAliasWatcher = false
            aliasEditor.visibility = View.VISIBLE
            aliasEditToggle.visibility = View.GONE
            aliasError.visibility = View.GONE
        }

        // Server info section.
        col.add(a.heading("Server"), top = 20)
        val serverCard = a.groupedCard()
        serverCard.add(serverRows)
        col.add(serverCard, top = 8)

        // Relay section.
        col.add(a.heading("Relay"), top = 20)
        val relayCard = a.groupedCard(padH = 16, padV = 12)
        relayCard.add(relaySwitch)
        relayCard.add(relayStatus, top = 2)
        relayFields.add(relayInput, MATCH, WRAP, top = 10)
        relayFields.add(relayError, MATCH, WRAP, top = 4)
        relayFields.add(saveRelayButton, MATCH, WRAP, top = 10)
        relayCard.add(relayFields)
        col.add(relayCard, top = 8)

        relayInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                if (!suppressRelayWatcher) {
                    if (!relayDirty) captureRelayDraft()
                    relayDraftGen++
                    relayDirty = true
                }
            }
            override fun afterTextChanged(s: Editable?) = Unit
        })
        attachRelaySwitchListener()
        saveRelayButton.setOnClickListener { saveRelay() }

        // Device link & QR row (opens dedicated FLAG_SECURE Activity).
        col.add(a.heading("Sharing"), top = 20)
        val linkIcon = a.vectorIcon(R.drawable.ic_link, a.c(R.color.primary))
        deviceLinkRow.add(linkIcon, a.dp(22), a.dp(22), end = 12)
        val linkWords = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        linkWords.add(a.text("Device link & QR", 16f, a.c(R.color.text), medium = true))
        linkWords.add(a.text("View link, QR code, and HTTPS proxy credentials.", 13f, a.c(R.color.muted)))
        deviceLinkRow.add(linkWords, 0, WRAP, weight = 1f)
        deviceLinkRow.add(a.vectorIcon(R.drawable.ic_chevron_right, a.c(R.color.muted)), a.dp(20), a.dp(20), start = 8)
        deviceLinkRow.setOnClickListener {
            boundProfile?.let { act.openDeviceLink(it.id, it.revision) }
        }
        col.add(deviceLinkRow, top = 8)

        // Destructive action.
        col.add(deleteButton, MATCH, WRAP, top = 24)
        deleteButton.setOnClickListener { confirmDelete() }

        scroll.addView(col, MATCH, WRAP)
        root.add(scroll, MATCH, 0, weight = 1f)
    }

    private fun styledInput(hintText: String): EditText = EditText(a).apply {
        hint = hintText
        setSingleLine()
        textSize = 15f
        setTextColor(a.c(R.color.text))
        setHintTextColor(a.c(R.color.muted))
        minHeight = a.dp(48)
        setPadding(a.dp(14), a.dp(10), a.dp(14), a.dp(10))
        background = a.shape(a.c(R.color.surface2), CONTROL_RADIUS, a.c(R.color.hairline))
    }

    private fun captureRelayDraft() {
        val profile = boundProfile ?: return
        relayDraftProfileId = profile.id
        relayDraftRevision = profile.revision
        relayDraftLink = profile.link
    }

    private fun attachRelaySwitchListener() {
        relaySwitch.setOnCheckedChangeListener { _, checked ->
            if (!relayDirty) captureRelayDraft()
            relayDraftGen++
            relayDirty = true
            relayFields.visibility = if (checked || relayInput.text.isNotEmpty() || boundProfile?.relay?.code?.isNotEmpty() == true) {
                View.VISIBLE
            } else {
                View.GONE
            }
        }
    }

    fun resetDrafts() {
        boundProfileId = ""
        boundProfile = null
        aliasDirty = false
        aliasDraftProfileId = ""
        aliasDraftRevision = -1L
        aliasDraftMetaRevision = -1L
        aliasDraftGen++
        relayDirty = false
        relayDraftProfileId = ""
        relayDraftRevision = -1L
        relayDraftLink = ""
        relayDraftGen++
        lastSummarySignature = ""
        aliasEditor.visibility = View.GONE
        aliasEditToggle.visibility = View.VISIBLE
        aliasError.visibility = View.GONE
        relayError.visibility = View.GONE
    }

    fun render(m: Model, profileId: String) {
        val index = m.profiles.indexOfId(profileId)
        val profile = if (index >= 0) m.profiles.entries[index] else null
        if (profile == null) {
            boundProfile = null
            return
        }
        lastModelPhase = m.phase
        lastModelAppliedId = m.appliedProfileId
        lastModelTargetId = m.targetProfileId
        lastModelProfileCount = m.profiles.entries.size

        val switchedProfile = boundProfileId != profile.id
        val relayChangedExternally = boundProfile?.relay != profile.relay
        val revisionChanged = boundProfile != null && boundProfile?.revision != profile.revision
        val metaRevisionChanged = boundProfile != null && boundProfile?.metaRevision != profile.metaRevision
        boundProfile = profile
        boundProfileId = profile.id
        boundLinkName = m.linkNames.getOrElse(index) { "" }
        boundDisplayName = m.names.getOrElse(index) { "Unavailable profile" }

        toolbarTitle.text = boundDisplayName
        aliasDisplay.text = boundDisplayName

        if (switchedProfile) {
            aliasEditor.visibility = View.GONE
            aliasEditToggle.visibility = View.VISIBLE
            aliasError.visibility = View.GONE
            aliasDirty = false
            aliasDraftProfileId = profile.id
            aliasDraftRevision = profile.revision
            aliasDraftMetaRevision = profile.metaRevision
            aliasDraftGen++
            relayError.visibility = View.GONE
            relayDirty = false
            relayDraftProfileId = profile.id
            relayDraftRevision = profile.revision
            relayDraftLink = profile.link
            relayDraftGen++
        } else {
            if (aliasDirty && aliasEditor.visibility == View.VISIBLE &&
                ((revisionChanged && profile.revision != aliasDraftRevision) ||
                    (metaRevisionChanged && profile.metaRevision != aliasDraftMetaRevision))
            ) {
                aliasError.text = "This profile changed while editing. Cancel to reload."
                aliasError.visibility = View.VISIBLE
            }
            if (relayDirty && revisionChanged && profile.revision != relayDraftRevision) {
                relayError.text = "This profile changed while editing. Save to check or reopen."
                relayError.visibility = View.VISIBLE
            }
        }

        // Server summary rows: only rebuild when summary fields actually change.
        val summary = m.summaries.getOrNull(index)
        renderServerSummary(summary)

        // Relay controls: bind to original revision when dirty; never clobber active typing.
        val safeRelay = sanitizePersistedRelay(profile.link, profile.relay)
        if (switchedProfile || (!relayDirty && (relayChangedExternally || revisionChanged))) {
            relayDraftProfileId = profile.id
            relayDraftRevision = profile.revision
            relayDraftLink = profile.link
            relaySwitch.setOnCheckedChangeListener(null)
            suppressRelayWatcher = true
            relaySwitch.isChecked = safeRelay.on
            relayInput.setText(safeRelay.code)
            suppressRelayWatcher = false
            relayFields.visibility = if (safeRelay.on || safeRelay.code.isNotEmpty()) View.VISIBLE else View.GONE
            attachRelaySwitchListener()
        }

        val isApplied = profile.id == m.appliedProfileId &&
            (m.phase == VpnControl.PHASE_CONNECTED || m.phase == VpnControl.PHASE_DIRECT)
        val isBusyOnThis = profile.id == m.appliedProfileId || profile.id == m.targetProfileId
        // Reconcile relay status by applied profile revision rather than comparing a raw relay code
        // against Go's parsed hostname (which omits ports/hops).
        val savedDiffersFromApplied = isApplied && (
            m.appliedProfileRevision < profile.revision ||
                (m.lastPrefsError.isNotEmpty() && m.lastPrefsErrorRev >= 0L)
            )
        val isHandoverPending = m.phase == VpnControl.PHASE_CONNECTING || m.phase == VpnControl.PHASE_SWITCHING
        relayStatus.text = when {
            m.phase == VpnControl.PHASE_BLOCKED && isBusyOnThis && safeRelay.on ->
                "Relay setting staged for next connection."
            isHandoverPending && isBusyOnThis && safeRelay.on ->
                "Relay change will reconcile after handover."
            savedDiffersFromApplied ->
                "Saved relay differs from the active connection. Applying or tap Save to retry."
            isApplied && m.usingRelay -> "Connected through relay."
            isApplied && safeRelay.on && m.status.optString("relayState") == "direct" ->
                "Relay unreachable — connected directly to server."
            safeRelay.on && safeRelay.code.isNotEmpty() -> "Relay enabled for this profile."
            else -> "Optional relay sits in front of your server."
        }
        if (savedDiffersFromApplied || (m.lastPrefsError.isNotEmpty() && isApplied)) {
            relayStatus.setTextColor(a.c(if (m.lastPrefsError.isNotEmpty() && isApplied) R.color.danger_text else R.color.warn_text))
        } else {
            relayStatus.setTextColor(a.c(R.color.muted))
        }
        saveRelayButton.text = if (isApplied && m.phase == VpnControl.PHASE_CONNECTED) "Save and apply" else "Save relay"
    }

    private fun renderServerSummary(summary: JSONObject?) {
        val sig = if (summary == null) "null" else buildString {
            append(summary.optString("domain")).append('|')
            append(summary.optString("fastEndpoint")).append('|')
            append(summary.optString("stealthEndpoint")).append('|')
            append(summary.optString("cdn"))
        }
        if (sig == lastSummarySignature) return
        lastSummarySignature = sig

        serverRows.removeAllViews()
        if (summary == null) {
            serverRows.add(
                a.text("Server details unavailable", 14f, a.c(R.color.muted)).apply {
                    setPadding(a.dp(16), a.dp(14), a.dp(16), a.dp(14))
                }
            )
            return
        }
        val domain = summary.optString("domain").ifEmpty { "Unknown" }
        val fast = summary.optString("fastEndpoint").ifEmpty { domain }
        val stealth = summary.optString("stealthEndpoint").ifEmpty { domain }
        val cdn = summary.optString("cdn").ifEmpty { "Not configured" }
        val items = listOf(
            "Server" to domain,
            "Fast" to fast,
            "Stealth" to stealth,
            "Rescue CDN" to cdn,
        )
        items.forEachIndexed { idx, (label, value) ->
            if (idx > 0) serverRows.addView(a.hairlineDivider(insetStartDp = 16))
            val row = LinearLayout(a).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(a.dp(16), a.dp(12), a.dp(16), a.dp(12))
            }
            row.add(a.text(label, 12f, a.c(R.color.muted), medium = true))
            row.add(a.text(value, 14f, a.c(R.color.text)), top = 2)
            serverRows.add(row)
        }
    }

    private fun saveAlias() {
        val id = aliasDraftProfileId.ifEmpty { boundProfile?.id.orEmpty() }
        val rev = if (aliasDraftProfileId.isNotEmpty()) aliasDraftRevision else (boundProfile?.revision ?: -1L)
        val metaRev = if (aliasDraftProfileId.isNotEmpty()) aliasDraftMetaRevision else (boundProfile?.metaRevision ?: -1L)
        val savedGen = aliasDraftGen
        if (id.isEmpty()) return
        act.saveProfileAlias(id, aliasInput.text.toString(), rev, metaRev) { committed, error ->
            if (boundProfileId != id) return@saveProfileAlias
            if (error != null) {
                if (aliasDraftGen == savedGen) {
                    aliasError.text = error
                    aliasError.visibility = View.VISIBLE
                }
            } else {
                if (committed != null) {
                    val current = boundProfile
                    if (current == null || committed.revision > current.revision ||
                        (committed.revision == current.revision && committed.metaRevision > current.metaRevision)
                    ) {
                        boundProfile = committed
                    }
                    aliasDraftRevision = maxOf(aliasDraftRevision, committed.revision)
                    aliasDraftMetaRevision = maxOf(aliasDraftMetaRevision, committed.metaRevision)
                }
                if (aliasDraftGen == savedGen) {
                    aliasDirty = false
                    aliasError.visibility = View.GONE
                    aliasEditor.visibility = View.GONE
                    aliasEditToggle.visibility = View.VISIBLE
                }
            }
        }
    }

    private fun saveRelay() {
        val id = relayDraftProfileId.ifEmpty { boundProfile?.id.orEmpty() }
        val link = if (relayDraftProfileId.isNotEmpty()) relayDraftLink else boundProfile?.link.orEmpty()
        val rev = if (relayDraftProfileId.isNotEmpty()) relayDraftRevision else (boundProfile?.revision ?: -1L)
        val savedGen = relayDraftGen
        if (id.isEmpty() || link.isEmpty() || rev < 0L) return
        act.saveProfileRelay(id, link, rev, relayInput.text.toString(), relaySwitch.isChecked) { committed, error ->
            if (boundProfileId != id) return@saveProfileRelay
            if (error != null) {
                if (relayDraftGen == savedGen) {
                    relayError.text = error
                    relayError.visibility = View.VISIBLE
                }
            } else {
                if (committed != null) {
                    val current = boundProfile
                    if (current == null || committed.revision > current.revision ||
                        (committed.revision == current.revision && committed.metaRevision > current.metaRevision)
                    ) {
                        boundProfile = committed
                    }
                    relayDraftRevision = maxOf(relayDraftRevision, committed.revision)
                    relayDraftLink = committed.link
                }
                if (relayDraftGen == savedGen) {
                    relayDirty = false
                    relayError.visibility = View.GONE
                }
                act.toast("Relay saved")
            }
        }
    }

    private fun confirmDelete() {
        val profile = boundProfile ?: return
        val capturedId = profile.id
        val capturedRevision = profile.revision
        val capturedName = boundDisplayName
        val pending = VpnCoordinator.pendingSwitch
        val isTargeted = capturedId == lastModelAppliedId ||
            capturedId == lastModelTargetId ||
            capturedId == pending?.targetId ||
            capturedId == pending?.replacingId
        val isBlockedHere = lastModelPhase == VpnControl.PHASE_BLOCKED && (isTargeted || lastModelProfileCount <= 1)
        val isActiveHere = lastModelPhase in setOf(
            VpnControl.PHASE_CONNECTING,
            VpnControl.PHASE_SWITCHING,
            VpnControl.PHASE_CONNECTED,
            VpnControl.PHASE_DIRECT,
        ) && (isTargeted || lastModelProfileCount <= 1)

        val message = when {
            isBlockedHere -> "The VPN is currently blocking traffic to prevent leaks. Deleting this profile will disconnect the VPN and release fail-closed traffic protection."
            isActiveHere -> "This profile is currently active or connecting. Deleting it will disconnect the VPN and remove the saved link from this phone."
            else -> "The saved link for this profile will be removed from this phone."
        }
        val positiveLabel = if (isBlockedHere || isActiveHere) "Delete & disconnect" else "Delete"
        val allowDisconnect = isBlockedHere || isActiveHere
        val allowReleaseBlockedGuard = isBlockedHere

        confirmDialog?.dismiss()
        val dialog = AlertDialog.Builder(a)
            .setTitle("Delete $capturedName?")
            .setMessage(message)
            .setNegativeButton("Cancel", null)
            .setPositiveButton(positiveLabel) { _, _ ->
                act.deleteProfile(capturedId, capturedRevision, allowDisconnect, allowReleaseBlockedGuard)
            }
            .create()
        dialog.setOnDismissListener {
            if (confirmDialog === dialog) confirmDialog = null
        }
        confirmDialog = dialog
        dialog.show()
    }

    fun dismiss() {
        confirmDialog?.dismiss()
        confirmDialog = null
    }
}
