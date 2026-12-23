// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Typeface
import android.text.Editable
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.TextWatcher
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.AbsListView
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import org.json.JSONObject

internal class LogsView(private val a: Activity, private val act: Actions) {
    private class Entry(val seq: Long, val time: String, val level: String, val source: String, val message: String)

    val root = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
    private val all = ArrayList<Entry>()
    private var shown: List<Entry> = emptyList()
    private var cursor = 0L
    private var lastSeq = 0L
    private var serviceInstanceId = ""
    private var filterRank = RANK_WARN // 3=All, 2=Info, 1=Warn, 0=Error
    private var userPickedFilter = false
    private var query = ""
    var paused = false
        private set

    private val adapter = LogAdapter()
    private val list = ListView(a)
    private val empty = a.text("", 14f, a.c(R.color.muted)).apply {
        gravity = Gravity.CENTER
        setPadding(a.dp(24), a.dp(24), a.dp(24), a.dp(24))
    }
    private lateinit var pauseButton: ImageButton
    private val chips = linkedMapOf<Int, TextView>()

    init {
        val toolbar = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(56)
            setPadding(a.dp(8), 0, a.dp(8), 0)
        }
        toolbar.add(a.iconAction(R.drawable.ic_back, "Back", a.c(R.color.text)) { act.navigateBack() }, a.dp(48), a.dp(48))
        toolbar.add(a.titleText("Logs", 20f), 0, WRAP, start = 8, weight = 1f)

        pauseButton = a.iconAction(R.drawable.ic_pause, "Pause logs", a.c(R.color.text)) {
            paused = !paused
            updatePauseButton()
            // onLogsPauseChanged(false) starts polling immediately, issuing a single fetch.
            act.onLogsPauseChanged(paused)
        }
        val copyButton = a.iconAction(R.drawable.ic_copy, "Copy filtered logs", a.c(R.color.text)) {
            copyFiltered()
        }.apply { tooltipText = "Copy filtered" }
        val clearButton = a.iconAction(R.drawable.ic_delete, "Clear logs", a.c(R.color.text)) {
            act.clearLogs()
        }
        toolbar.add(pauseButton, a.dp(48), a.dp(48))
        toolbar.add(copyButton, a.dp(48), a.dp(48))
        toolbar.add(clearButton, a.dp(48), a.dp(48))
        root.add(toolbar, MATCH, WRAP)

        val content = LinearLayout(a).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(a.dp(SCREEN_INSET), a.dp(4), a.dp(SCREEN_INSET), a.dp(16))
        }

        // Compact filter chips: All / Info / Warn / Error.
        val chipRow = LinearLayout(a).apply { orientation = LinearLayout.HORIZONTAL }
        listOf(
            RANK_ALL to "All",
            RANK_INFO to "Info",
            RANK_WARN to "Warn",
            RANK_ERROR to "Error",
        ).forEachIndexed { idx, (rank, label) ->
            val chip = a.text(label, 13f, a.c(R.color.text), medium = true).apply {
                gravity = Gravity.CENTER
                minimumHeight = a.dp(48)
                setPadding(a.dp(12), a.dp(6), a.dp(12), a.dp(6))
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    userPickedFilter = true
                    filterRank = rank
                    styleChips()
                    refilter(true)
                }
            }
            chips[rank] = chip
            chipRow.add(chip, 0, WRAP, start = if (idx > 0) 8 else 0, weight = 1f)
        }
        styleChips()
        content.add(chipRow)

        // Rounded search bar with vector search icon.
        val searchBox = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = a.dp(48)
            setPadding(a.dp(14), 0, a.dp(12), 0)
            background = a.shape(a.c(R.color.surface), CONTROL_RADIUS, a.c(R.color.hairline))
        }
        searchBox.add(a.vectorIcon(R.drawable.ic_search, a.c(R.color.muted)), a.dp(18), a.dp(18), end = 10)
        val search = EditText(a).apply {
            hint = "Search logs"
            setSingleLine()
            imeOptions = EditorInfo.IME_ACTION_DONE
            setTextColor(a.c(R.color.text))
            setHintTextColor(a.c(R.color.muted))
            textSize = 14f
            background = null
            minHeight = a.dp(48)
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    query = s.toString().trim()
                    refilter(true)
                }
                override fun afterTextChanged(s: Editable?) = Unit
            })
        }
        searchBox.add(search, 0, WRAP, weight = 1f)
        content.add(searchBox, MATCH, WRAP, top = 10)

        // Log lines container.
        val frame = FrameLayout(a).apply {
            background = a.shape(a.c(R.color.surface), GROUP_RADIUS, a.c(R.color.hairline))
            clipToOutline = true
        }
        list.adapter = adapter
        list.divider = null
        list.transcriptMode = AbsListView.TRANSCRIPT_MODE_NORMAL
        list.setPadding(a.dp(12), a.dp(10), a.dp(12), a.dp(10))
        list.clipToPadding = false
        frame.addView(list, MATCH, MATCH)
        frame.addView(empty, MATCH, MATCH)
        content.add(frame, MATCH, 0, top = 10, weight = 1f)

        root.add(content, MATCH, 0, weight = 1f)
        refilter(false)
    }

    /** Automatically defaults to Info when "Every connection" logging is enabled. */
    fun prepareForOpen(verboseLogging: Boolean) {
        if (!userPickedFilter) {
            filterRank = if (verboseLogging) RANK_INFO else RANK_WARN
            styleChips()
            refilter(false)
        }
    }

    private fun updatePauseButton() {
        val desc = if (paused) "Resume logs" else "Pause logs"
        pauseButton.setImageResource(if (paused) R.drawable.ic_play else R.drawable.ic_pause)
        pauseButton.contentDescription = desc
        pauseButton.tooltipText = desc
    }

    private fun styleChips() {
        chips.forEach { (rank, chip) ->
            val on = rank == filterRank
            chip.isSelected = on
            chip.setTextColor(a.c(if (on) R.color.primary else R.color.muted))
            chip.background = a.pressablePill(
                a.c(if (on) R.color.primary_soft else R.color.surface2),
                if (on) a.c(R.color.primary) else a.c(R.color.hairline),
                neutralRipple = !on,
            )
        }
    }

    /** Resets the cursor immediately whenever the VPN service restarts. Returns true if a restart was detected. */
    fun onServiceInstanceChanged(serviceId: String): Boolean {
        if (serviceId.isEmpty()) return false
        if (serviceInstanceId.isNotEmpty() && serviceId != serviceInstanceId) {
            serviceInstanceId = serviceId
            all.clear()
            cursor = 0L
            lastSeq = 0L
            refilter(false)
            return true
        } else if (serviceInstanceId.isEmpty()) {
            serviceInstanceId = serviceId
        }
        return false
    }

    /** Applies a LOGS reply. Returns true when an unexpected instance change requires refetching from cursor 0. */
    fun onLogs(json: String, serviceId: String = "", requestedCursor: Long = -1L): Boolean {
        if (paused) return false
        val restarted = serviceId.isNotEmpty() && serviceInstanceId.isNotEmpty() && serviceId != serviceInstanceId
        if (restarted) {
            serviceInstanceId = serviceId
            all.clear()
            cursor = 0L
            lastSeq = 0L
            refilter(false)
            if (requestedCursor > 0L) return true
        } else if (serviceId.isNotEmpty()) {
            serviceInstanceId = serviceId
        }
        val body = try {
            JSONObject(json)
        } catch (_: Exception) {
            return restarted
        }
        val next = body.optLong("next")
        if (restarted && requestedCursor < 0L && next > 0L) return true
        val reset = restarted || next < cursor
        if (reset) {
            all.clear()
            lastSeq = 0
        }
        cursor = next
        val items = body.optJSONArray("entries")
        if (items != null) {
            for (i in 0 until items.length()) {
                val o = items.optJSONObject(i) ?: continue
                val seq = o.optLong("seq")
                if (seq <= lastSeq) continue
                lastSeq = seq
                all.add(Entry(seq, o.optString("time"), o.optString("level"), o.optString("source"), o.optString("message")))
            }
        }
        if (reset || (items != null && items.length() > 0)) {
            while (all.size > MAX) all.removeAt(0)
            refilter(false)
        }
        return false
    }

    fun onClearDone() {
        all.clear()
        cursor = 0L
        lastSeq = 0L
        refilter(false)
    }

    val currentCursor: Long get() = cursor

    private fun matches(e: Entry): Boolean {
        val rank = when (e.level) {
            "error" -> RANK_ERROR
            "warn" -> RANK_WARN
            "info" -> RANK_INFO
            else -> RANK_ALL
        }
        if (rank > filterRank) return false
        return query.isEmpty() ||
            e.message.contains(query, true) ||
            e.source.contains(query, true) ||
            e.level.contains(query, true)
    }

    private fun refilter(jump: Boolean) {
        shown = all.filter(::matches)
        adapter.notifyDataSetChanged()
        empty.visibility = if (shown.isEmpty()) View.VISIBLE else View.GONE
        empty.text = if (all.isEmpty()) "No log entries yet." else "No lines match this filter."
        if (jump && shown.isNotEmpty()) list.setSelection(shown.lastIndex)
    }

    private fun copyFiltered() {
        if (shown.isEmpty()) {
            act.toast("Nothing to copy")
            return
        }
        val text = shown.joinToString("\n") { "${clock(it.time)} ${it.level.uppercase()} ${it.source} ${it.message}" }
        a.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("pipe logs", text))
        act.toast("Copied ${shown.size} filtered lines")
    }

    private fun clock(time: String): String = if (time.length >= 19) time.substring(11, 19) else time

    private inner class LogAdapter : BaseAdapter() {
        override fun getCount() = shown.size
        override fun getItem(position: Int) = shown[position]
        override fun getItemId(position: Int) = shown[position].seq

        override fun getView(position: Int, recycled: View?, parent: ViewGroup): View {
            val row = (recycled as? TextView) ?: a.text("", 12f).apply {
                typeface = Typeface.MONOSPACE
                setPadding(a.dp(2), a.dp(4), a.dp(2), a.dp(4))
                setTextIsSelectable(false)
            }
            val e = shown[position]
            val color = when (e.level) {
                "error" -> R.color.danger_text
                "warn" -> R.color.warn
                "info" -> R.color.primary
                else -> R.color.muted
            }
            val tag = when (e.level) {
                "error" -> "ERR"
                "warn" -> "WARN"
                "info" -> "INFO"
                else -> "DBG"
            }
            val s = SpannableStringBuilder()
            s.append(clock(e.time), ForegroundColorSpan(a.c(R.color.muted)), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            s.append(' ')
            s.append(tag, ForegroundColorSpan(a.c(color)), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            s.append(' ').append(e.message)
            row.text = s
            row.setTextColor(a.c(R.color.text))
            return row
        }
    }

    private companion object {
        const val MAX = 1000
        const val RANK_ERROR = 0
        const val RANK_WARN = 1
        const val RANK_INFO = 2
        const val RANK_ALL = 3
    }
}
