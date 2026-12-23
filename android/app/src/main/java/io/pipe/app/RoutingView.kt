// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.app.Activity
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.TextView
import mobile.Mobile

internal class RoutingView(private val a: Activity, private val act: Actions) {
    val root = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
    private val scroll = ScrollView(a).apply { isFillViewport = true }
    private val body = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(a.dp(SCREEN_INSET), a.dp(8), a.dp(SCREEN_INSET), a.dp(24))
    }

    private val directBannerText = a.text("Direct mode is active — proxy routing and custom rules are paused.", 13f, a.c(R.color.text))
    private val directBanner = LinearLayout(a).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(a.dp(14), a.dp(12), a.dp(14), a.dp(12))
        background = a.shape(a.c(R.color.direct_soft), 14, a.c(R.color.hairline))
        visibility = View.GONE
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

    private class TierRow(
        val box: LinearLayout,
        val radio: View,
        val radioDot: View,
        val title: TextView,
        val note: TextView,
        val metricBox: LinearLayout,
        val metric: TextView,
        val age: TextView,
    ) {
        var selectedLook: String = ""
    }

    private val testButton = a.quietButton("Test routes", a.c(R.color.primary)).apply { id = R.id.test }
    private val tierRows = linkedMapOf<String, TierRow>()

    private val addRuleButton = LinearLayout(a).apply {
        id = R.id.add_rule
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = a.dp(48)
        setPadding(a.dp(4), a.dp(6), a.dp(4), a.dp(6))
        isClickable = true
        isFocusable = true
        contentDescription = "Add rule"
        asButtonRole()
    }
    private val rulesContainer = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
    private val emptyRules = a.text(
        "No custom rules yet. Rules are evaluated top to bottom before the mode. Local network addresses always go direct.",
        13f,
        a.c(R.color.muted),
    ).apply {
        setPadding(a.dp(16), a.dp(16), a.dp(16), a.dp(16))
    }

    private var shownRules: List<Rule>? = null
    private var rulesRevision = 0L
    private var rules: List<Rule> = emptyList()
    private var ruleSheet: BottomSheet? = null

    init {
        val header = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(56)
            setPadding(a.dp(SCREEN_INSET), 0, a.dp(SCREEN_INSET), 0)
        }
        header.add(a.titleText("Routing", 26f), 0, WRAP, weight = 1f)
        root.add(header, MATCH, WRAP)

        directBanner.add(a.vectorIcon(R.drawable.ic_shield, a.c(R.color.direct)), a.dp(18), a.dp(18), end = 10)
        directBanner.add(
            directBannerText,
            0, WRAP, weight = 1f,
        )
        body.add(directBanner, bottom = 14)

        prefsBanner.add(prefsBannerText, 0, WRAP, weight = 1f)
        prefsBanner.add(prefsRetryButton, WRAP, WRAP, start = 8)
        body.add(prefsBanner, bottom = 14)

        // Route section header + Test routes action.
        val routeHead = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        routeHead.add(a.heading("Route"), 0, WRAP, weight = 1f)
        routeHead.add(testButton, WRAP, WRAP)
        testButton.setOnClickListener { act.testRoutes() }
        body.add(routeHead)

        val routeCard = a.groupedCard()
        TIERS.forEachIndexed { idx, tier ->
            if (idx > 0) routeCard.addView(a.hairlineDivider(insetStartDp = 50))
            val r = createTierRow(tier)
            tierRows[tier] = r
            routeCard.addView(r.box)
        }
        body.add(routeCard, top = 4)

        // Rules section header + Add rule button.
        val rulesHead = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        rulesHead.add(a.heading("Rules"), 0, WRAP, weight = 1f)
        val addInner = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(a.dp(12), a.dp(7), a.dp(14), a.dp(7))
            background = a.pressablePill(a.c(R.color.primary_soft), neutralRipple = false)
        }
        addInner.add(a.vectorIcon(R.drawable.ic_add, a.c(R.color.primary)), a.dp(16), a.dp(16))
        addInner.add(a.text("Add rule", 14f, a.c(R.color.primary), medium = true).apply {
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, start = 4)
        addRuleButton.addView(addInner, LinearLayout.LayoutParams(WRAP, WRAP))
        addRuleButton.setOnClickListener { openRuleSheet(editIndex = -1, existing = null) }
        rulesHead.add(addRuleButton, WRAP, WRAP)
        body.add(rulesHead, top = 20)

        val rulesCard = a.groupedCard()
        rulesCard.addView(rulesContainer)
        body.add(rulesCard, top = 4)

        scroll.addView(body, MATCH, WRAP)
        root.add(scroll, MATCH, 0, weight = 1f)
    }

    private fun createTierRow(tier: String): TierRow {
        val box = LinearLayout(a).apply {
            id = when (tier) {
                "auto" -> R.id.tier_auto
                "fast" -> R.id.tier_fast
                "stealth" -> R.id.tier_stealth
                else -> R.id.tier_rescue
            }
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(62)
            setPadding(a.dp(16), a.dp(12), a.dp(16), a.dp(12))
            background = a.pressable(Color.TRANSPARENT, 0, neutralRipple = true)
            isClickable = true
            isFocusable = true
            setOnClickListener { if (isEnabled) act.setTier(tier) }
        }

        val radioDot = View(a).apply {
            background = a.pillShape(a.c(R.color.primary))
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        val radio = FrameLayout(a).apply {
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            addView(radioDot, FrameLayout.LayoutParams(a.dp(10), a.dp(10), Gravity.CENTER))
        }
        box.add(radio, a.dp(20), a.dp(20), end = 14)

        val words = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        val title = a.text(TIER_TITLES.getValue(tier), 16f, a.c(R.color.text), medium = true)
        val note = a.text(TIER_HINTS.getValue(tier), 13f, a.c(R.color.muted))
        words.add(title)
        words.add(note, top = 1)
        box.add(words, 0, WRAP, weight = 1f)

        val metricBox = LinearLayout(a).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.END
            visibility = View.GONE
        }
        val metric = a.text("", 13f, a.c(R.color.muted), medium = true).tabular()
        val age = a.text("", 11f, a.c(R.color.muted)).tabular()
        metricBox.add(metric, WRAP, WRAP)
        metricBox.add(age, WRAP, WRAP)
        box.add(metricBox, WRAP, WRAP, start = 10)

        return TierRow(box, radio, radioDot, title, note, metricBox, metric, age)
    }

    private fun styleTierRow(row: TierRow, selected: Boolean, enabled: Boolean) {
        val look = "$selected/$enabled"
        if (row.selectedLook == look) return
        row.selectedLook = look
        row.box.isEnabled = enabled
        row.box.isSelected = selected
        row.box.alpha = if (enabled) 1f else 0.48f
        val ringColor = when {
            !enabled -> a.c(R.color.muted)
            selected -> a.c(R.color.primary)
            else -> a.c(R.color.control_border)
        }
        row.radio.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Color.TRANSPARENT)
            setStroke(a.dp(2), ringColor)
        }
        row.radioDot.visibility = if (selected && enabled) View.VISIBLE else View.GONE
    }

    fun render(m: Model) {
        val phase = m.phase
        val isConnected = phase == VpnControl.PHASE_CONNECTED
        val isActive = isConnected || phase == VpnControl.PHASE_DIRECT
        val isBlocked = phase == VpnControl.PHASE_BLOCKED
        val isActiveOrBusy = phase in setOf(
            VpnControl.PHASE_CONNECTED, VpnControl.PHASE_DIRECT,
            VpnControl.PHASE_CONNECTING, VpnControl.PHASE_SWITCHING,
        )
        // Drive Direct banner from authoritative service state while running.
        val effectiveMode = if (isActive && m.ackedMode.isNotEmpty()) m.ackedMode else m.prefs.mode
        val isDirect = phase == VpnControl.PHASE_DIRECT || (isActive && effectiveMode == "direct")
        val isDirectSelectedOff = phase == VpnControl.PHASE_OFF && m.prefs.mode == "direct"
        val hasUnapplied = m.prefs.prefRevision > m.ackedPrefRevision || (isActive && m.prefs.mode != effectiveMode)
        val canTest = isConnected && !isDirect && !m.testing
        when {
            isDirect -> {
                directBannerText.text = "Direct mode is active — proxy routing and custom rules are paused."
                directBanner.visibility = View.VISIBLE
            }
            isDirectSelectedOff -> {
                directBannerText.text = "Direct mode is selected — proxy routing and custom rules will be paused when connected."
                directBanner.visibility = View.VISIBLE
            }
            else -> directBanner.visibility = View.GONE
        }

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
                prefsBannerText.text = "Changes staged for next connection."
                prefsBannerText.setTextColor(a.c(R.color.warn_text))
                prefsRetryButton.visibility = View.GONE
            }
            isActiveOrBusy && hasUnapplied -> {
                prefsBanner.visibility = View.VISIBLE
                prefsBanner.background = a.shape(a.c(R.color.primary_soft), 14, a.c(R.color.hairline))
                prefsBannerText.text = "Applying routing changes…"
                prefsBannerText.setTextColor(a.c(R.color.primary))
                prefsRetryButton.visibility = View.GONE
            }
            else -> prefsBanner.visibility = View.GONE
        }

        testButton.isEnabled = canTest
        testButton.alpha = if (canTest || m.testing) 1f else 0.45f
        testButton.text = if (m.testing) "Testing…" else "Test routes"

        val routes = m.status.optJSONObject("routes")
        val activeTier = m.status.optString("tier")
        val hasFreshMeasurement = isConnected && m.measuredProfileId.isNotEmpty() && m.measuredProfileId == m.appliedProfileId
        val ageText = if (hasFreshMeasurement && m.measuredAtMs > 0L) formatAge(m.measuredAtMs) else ""

        // Render effective available tier so Rescue fallback always leaves an enabled radio selected.
        val rawSelectedTier = if (isConnected || phase == VpnControl.PHASE_DIRECT) {
            m.ackedTier.ifEmpty { m.status.optString("tierPreference") }.ifEmpty { m.prefs.tier }
        } else {
            m.prefs.tier
        }
        val effectiveSelectedTier = if (rawSelectedTier == "rescue" && !m.hasCdn) "auto" else rawSelectedTier

        tierRows.forEach { (tier, row) ->
            val enabled = tier != "rescue" || m.hasCdn
            val selected = tier == effectiveSelectedTier && enabled
            styleTierRow(row, selected, enabled)

            row.note.text = when {
                !enabled -> "No CDN configured"
                tier == "auto" && isConnected && !isDirect && activeTier.isNotEmpty() ->
                    "Using ${routeName(activeTier)}"
                else -> TIER_HINTS.getValue(tier)
            }

            val item = if (hasFreshMeasurement && tier != "auto") routes?.optJSONObject(tier) else null
            val metricText = when {
                item == null -> ""
                !item.optBoolean("ok") -> "No reply"
                item.optLong("ms") == 0L -> "Reachable"
                else -> "${item.optLong("ms")} ms"
            }
            if (metricText.isNotEmpty()) {
                row.metric.text = metricText
                row.metric.setTextColor(
                    a.c(
                        if (item?.optBoolean("ok") == true) R.color.connected_text else R.color.danger_text
                    )
                )
                row.age.text = ageText
                row.age.visibility = if (ageText.isNotEmpty()) View.VISIBLE else View.GONE
                row.metricBox.visibility = View.VISIBLE
            } else {
                row.metricBox.visibility = View.GONE
            }
        }

        if (rules != m.prefs.rules || rulesRevision != m.prefs.rulesRevision || shownRules == null) {
            rules = m.prefs.rules
            rulesRevision = m.prefs.rulesRevision
            drawRules()
        }
    }

    private fun drawRules() {
        shownRules = rules
        rulesContainer.removeAllViews()
        if (rules.isEmpty()) {
            rulesContainer.addView(emptyRules)
            return
        }
        rules.forEachIndexed { index, rule ->
            if (index > 0) rulesContainer.addView(a.hairlineDivider(insetStartDp = 16))
            rulesContainer.addView(ruleRow(index, rule))
        }
    }

    private fun ruleRow(index: Int, rule: Rule): View {
        val row = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(60)
            setPadding(a.dp(16), a.dp(10), a.dp(4), a.dp(10))
        }
        val words = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        words.add(
            a.text(rule.value, 15f, a.c(R.color.text), medium = true).apply {
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.MIDDLE
            }
        )
        val actionColor = when (rule.action) {
            "block" -> R.color.danger_text
            "direct" -> R.color.connected_text
            else -> R.color.primary
        }
        val typeLabel = TYPE_SHORT[rule.type] ?: rule.type
        words.add(
            a.text("$typeLabel · ${rule.action.replaceFirstChar { it.uppercase() }}", 12f, a.c(actionColor), medium = true),
            top = 2,
        )
        row.add(words, 0, WRAP, weight = 1f)

        lateinit var overflow: View
        overflow = a.iconAction(R.drawable.ic_more_vert, "Options for rule ${index + 1}", a.c(R.color.muted)) {
            showRuleMenu(overflow, index, rule)
        }
        row.add(overflow, a.dp(48), a.dp(48))
        return row
    }

    private fun showRuleMenu(anchor: View, index: Int, rule: Rule) {
        val expectedRev = rulesRevision
        val menu = PopupMenu(a, anchor)
        if (index > 0) menu.menu.add(0, MENU_UP, 0, "Move up")
        if (index < rules.lastIndex) menu.menu.add(0, MENU_DOWN, 1, "Move down")
        menu.menu.add(0, MENU_EDIT, 2, "Edit")
        menu.menu.add(0, MENU_DELETE, 3, "Delete")
        menu.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                MENU_UP -> act.moveRule(index, -1, rule, expectedRev)
                MENU_DOWN -> act.moveRule(index, 1, rule, expectedRev)
                MENU_EDIT -> openRuleSheet(editIndex = index, existing = rule, expectedRev = expectedRev)
                MENU_DELETE -> act.deleteRule(index, rule, expectedRev)
            }
            true
        }
        menu.show()
    }

    private fun openRuleSheet(editIndex: Int, existing: Rule?, expectedRev: Long = rulesRevision) {
        val isEdit = existing != null && editIndex >= 0
        val form = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }

        var chosenType = existing?.type ?: "domain"
        var chosenAction = existing?.action ?: "proxy"

        form.add(a.text("Match type", 13f, a.c(R.color.muted), medium = true))

        // Two-row type chip picker so all four labels remain legible.
        val typeChips = linkedMapOf<String, TextView>()
        fun styleChips() {
            typeChips.forEach { (key, chip) ->
                val on = key == chosenType
                chip.isSelected = on
                chip.setTextColor(a.c(if (on) R.color.primary else R.color.text))
                chip.background = a.pressable(
                    a.c(if (on) R.color.primary_soft else R.color.surface2),
                    12,
                    a.c(if (on) R.color.primary else R.color.hairline),
                    neutralRipple = !on,
                )
            }
        }

        val valueInput = EditText(a).apply {
            hint = RULE_HINTS.getValue(chosenType)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine()
            setTextColor(a.c(R.color.text))
            setHintTextColor(a.c(R.color.muted))
            textSize = 15f
            minHeight = a.dp(48)
            setPadding(a.dp(14), a.dp(10), a.dp(14), a.dp(10))
            background = a.shape(a.c(R.color.surface2), CONTROL_RADIUS, a.c(R.color.hairline))
            if (existing != null) setText(existing.value)
        }

        listOf(listOf("domain", "suffix"), listOf("keyword", "ip")).forEachIndexed { rowIdx, keys ->
            val chipRow = LinearLayout(a).apply { orientation = LinearLayout.HORIZONTAL }
            keys.forEachIndexed { colIdx, key ->
                val chip = a.text(TYPE_NAMES.getValue(key), 14f, a.c(R.color.text), medium = true).apply {
                    gravity = Gravity.CENTER
                    minimumHeight = a.dp(48)
                    isClickable = true
                    isFocusable = true
                    setOnClickListener {
                        chosenType = key
                        valueInput.hint = RULE_HINTS.getValue(key)
                        styleChips()
                    }
                }
                typeChips[key] = chip
                chipRow.add(chip, 0, WRAP, start = if (colIdx > 0) 8 else 0, weight = 1f)
            }
            form.add(chipRow, MATCH, WRAP, top = if (rowIdx == 0) 8 else 8)
        }
        styleChips()

        form.add(valueInput, MATCH, WRAP, top = 12)

        form.add(a.text("Action", 13f, a.c(R.color.muted), medium = true), top = 16)
        val actionSeg = Segmented(
            a,
            listOf("Proxy", "Direct", "Block"),
            listOf(View.generateViewId(), View.generateViewId(), View.generateViewId()),
            minHeightDp = 54,
        ) { idx ->
            chosenAction = ACTIONS[idx]
        }
        actionSeg.select(ACTIONS.indexOf(chosenAction).coerceAtLeast(0))
        form.add(actionSeg, MATCH, WRAP, top = 8)

        val problem = a.text("", 13f, a.c(R.color.danger_text)).apply { visibility = View.GONE }
        form.add(problem, MATCH, WRAP, top = 8)

        ruleSheet?.dismiss()
        lateinit var sheet: BottomSheet
        val actions = LinearLayout(a).apply { orientation = LinearLayout.HORIZONTAL }
        actions.add(a.button("Cancel").apply { setOnClickListener { sheet.dismiss() } }, 0, WRAP, weight = 1f)
        val saveBtn = a.button(if (isEdit) "Save" else "Add", primary = true)
        saveBtn.setOnClickListener {
            val clean = cleanRule(chosenType, valueInput.text.toString())
            if (clean == null) {
                problem.text = RULE_HELP.getValue(chosenType)
                problem.visibility = View.VISIBLE
                return@setOnClickListener
            }
            val candidate = Rule(chosenType, clean, chosenAction)
            val validationError = Mobile.validateRule(chosenType, clean, chosenAction)
            if (validationError.isNotEmpty()) {
                problem.text = validationError
                problem.visibility = View.VISIBLE
                return@setOnClickListener
            }
            val onDone: (String?) -> Unit = { err ->
                saveBtn.isEnabled = true
                if (err != null) {
                    problem.text = err
                    problem.visibility = View.VISIBLE
                } else {
                    sheet.dismiss()
                }
            }
            saveBtn.isEnabled = false
            if (isEdit) {
                act.editRule(editIndex, existing!!, expectedRev, candidate, onDone)
            } else {
                if (rules.size >= MAX_RULES) {
                    onDone("You can have at most $MAX_RULES rules.")
                } else {
                    act.addRule(candidate, expectedRev, onDone)
                }
            }
        }
        actions.add(saveBtn, 0, WRAP, start = 8, weight = 1f)

        sheet = BottomSheet(
            a,
            if (isEdit) "Edit rule" else "Add rule",
            form,
            footer = actions,
        ) { dismissed ->
            if (ruleSheet === dismissed) ruleSheet = null
        }
        ruleSheet = sheet
        sheet.show()
    }

    fun dismiss() {
        ruleSheet?.dismiss()
        ruleSheet = null
    }

    companion object {
        const val MAX_RULES = 500
        private const val MENU_UP = 1
        private const val MENU_DOWN = 2
        private const val MENU_EDIT = 3
        private const val MENU_DELETE = 4
        val TIERS = listOf("auto", "fast", "stealth", "rescue")
        val ACTIONS = listOf("proxy", "direct", "block")
        val TIER_TITLES = mapOf("auto" to "Auto", "fast" to "Fast", "stealth" to "Stealth", "rescue" to "Rescue")
        val TIER_HINTS = mapOf(
            "auto" to "Picks Fast, switching to Stealth or Rescue if needed.",
            "fast" to "UDP (Hysteria2).",
            "stealth" to "TCP (REALITY).",
            "rescue" to "Cloudflare CDN fallback.",
        )
        val TYPE_NAMES = linkedMapOf(
            "domain" to "Domain",
            "suffix" to "Domain suffix",
            "keyword" to "Keyword",
            "ip" to "IP or range",
        )
        val TYPE_SHORT = mapOf(
            "domain" to "Domain",
            "suffix" to "Suffix",
            "keyword" to "Keyword",
            "ip" to "IP",
        )
        private val RULE_HINTS = mapOf(
            "domain" to "example.com",
            "suffix" to "example.com",
            "keyword" to "streaming",
            "ip" to "203.0.113.0/24",
        )
        private val RULE_HELP = mapOf(
            "domain" to "Enter one domain, like example.com.",
            "suffix" to "Enter a domain ending, like example.com.",
            "keyword" to "Enter a word without spaces.",
            "ip" to "Enter an IP address or range, like 203.0.113.0/24.",
        )
        private val NAME = Regex("[A-Za-z0-9._-]+")
        private val V4 = Regex("\\d{1,3}(\\.\\d{1,3}){3}")
        private val V6 = Regex("[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")

        /** Returns the cleaned value, or null when it can't be a rule of this type. */
        fun cleanRule(kind: String, raw: String): String? {
            val text = raw.trim().lowercase()
            if (text.isEmpty() || text.length > 253) return null
            return when (kind) {
                "domain" -> text.takeIf { NAME.matches(it) && !V4.matches(it) && '.' in it }
                "suffix" -> text.trimStart('.').takeIf { NAME.matches(it) && !V4.matches(it) }
                "keyword" -> text.takeIf { NAME.matches(it) }
                else -> {
                    val address = text.substringBefore('/')
                    val prefix = if ('/' in text) text.substringAfter('/').toIntOrNull() else 0
                    val v4 = V4.matches(address) && address.split('.').all { it.toInt() in 0..255 }
                    val v6 = V6.matches(address) && address.count { it == ':' } in 2..7
                    text.takeIf { prefix != null && prefix in 0..(if (v6) 128 else 32) && (v4 || v6) }
                }
            }
        }
    }
}
