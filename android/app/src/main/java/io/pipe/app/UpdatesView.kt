// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.app.Activity
import android.content.Context
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.Switch
import mobile.Mobile
import org.json.JSONObject

internal class UpdatesView(private val a: Activity, private val actions: Actions) {
    val root = a.groupedCard()
    private val statusText = a.text("Not checked yet", 13f, a.c(R.color.muted)).apply {
        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    }
    private val actionButton = a.button("Check now")
    private val topRow = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(a.dp(16), a.dp(14), a.dp(16), a.dp(14))
    }
    private val autoSwitch = Switch(a).apply {
        text = "Check automatically"
        textSize = 15f
        setTextColor(a.c(R.color.text))
        minHeight = a.dp(48)
        isChecked = automatic(a)
        setOnCheckedChangeListener { _, enabled ->
            prefs(a).edit().putBoolean(AUTO, enabled).apply()
            if (enabled) actions.checkUpdates(automatic = true)
        }
    }

    private var currentAction: UpdateAction = UpdateAction.CHECK

    private enum class UpdateAction { CHECK, DOWNLOAD, INSTALL, RETRY }

    init {
        topRow.add(a.text("Installed version ${Mobile.version()}", 16f, a.c(R.color.text), medium = true))
        topRow.add(statusText, top = 2)
        topRow.add(actionButton, MATCH, WRAP, top = 12)
        root.addView(topRow)

        root.addView(a.hairlineDivider(insetStartDp = 16))
        val autoRow = LinearLayout(a).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(a.dp(16), a.dp(4), a.dp(12), a.dp(4))
        }
        autoRow.add(autoSwitch, MATCH, WRAP)
        root.addView(autoRow)

        actionButton.setOnClickListener {
            when (currentAction) {
                UpdateAction.CHECK, UpdateAction.RETRY -> actions.checkUpdates()
                UpdateAction.DOWNLOAD -> actions.downloadUpdate()
                UpdateAction.INSTALL -> actions.installUpdate()
            }
        }
        render(JSONObject())
    }

    fun render(status: JSONObject) {
        val state = status.optString("state")
        val version = status.optString("version")
        val verifying = status.optBoolean("verifying")
        val ready = status.optString("artifact").isNotEmpty()
        val installing = UpdateInstallResult.busy
        val installMessage = UpdateInstallResult.message

        val highlighted = state in setOf("available", "downloading", "ready") || ready
        val strokeColor = if (highlighted) a.c(R.color.primary) else a.c(R.color.hairline)
        val fillColor = if (highlighted) a.c(R.color.primary_soft) else a.c(R.color.surface)
        root.background = a.shape(fillColor, GROUP_RADIUS, strokeColor, strokePx = 1)

        val busy = installing || verifying || state in setOf("checking", "downloading")
        val summary = when {
            installing -> installMessage.ifEmpty { "Installing…" }
            installMessage.isNotEmpty() -> installMessage
            verifying -> "Verifying…"
            state == "checking" -> "Checking…"
            state == "downloading" -> "Downloading version $version…"
            state == "ready" || ready -> "Ready to install ($version)"
            state == "available" -> "Update available ($version)"
            state == "current" -> "Up to date"
            state == "error" -> status.optString("error").ifEmpty { "Could not check for updates." }
            else -> "Not checked yet"
        }
        statusText.text = summary
        statusText.setTextColor(
            a.c(
                when {
                    state == "error" && !busy -> R.color.danger_text
                    highlighted -> R.color.primary
                    else -> R.color.muted
                }
            )
        )

        currentAction = when {
            ready -> UpdateAction.INSTALL
            state == "available" && version.isNotEmpty() -> UpdateAction.DOWNLOAD
            state == "error" -> UpdateAction.RETRY
            else -> UpdateAction.CHECK
        }
        val label = when {
            installing -> "Installing…"
            verifying -> "Verifying…"
            state == "checking" -> "Checking…"
            state == "downloading" -> "Downloading…"
            currentAction == UpdateAction.INSTALL -> "Install"
            currentAction == UpdateAction.DOWNLOAD -> "Download"
            currentAction == UpdateAction.RETRY -> "Retry"
            else -> "Check"
        }
        val primary = currentAction == UpdateAction.DOWNLOAD || currentAction == UpdateAction.INSTALL
        actionButton.text = label
        actionButton.isEnabled = !busy
        actionButton.alpha = if (busy) 0.6f else 1f
        actionButton.setTextColor(a.c(if (primary) R.color.on_primary else R.color.text))
        actionButton.background = a.pressable(
            a.c(if (primary) R.color.primary else R.color.surface2),
            CONTROL_RADIUS,
            neutralRipple = !primary,
        )
    }

    companion object {
        private const val AUTO = "automatic"
        private fun prefs(context: Context) = context.getSharedPreferences("updates", Context.MODE_PRIVATE)
        fun automatic(context: Context) = prefs(context).getBoolean(AUTO, true)
    }
}
