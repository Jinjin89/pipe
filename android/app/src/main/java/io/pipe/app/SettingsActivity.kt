// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.app.Activity
import android.content.pm.ApplicationInfo
import android.graphics.Color
import android.graphics.drawable.Drawable
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.util.LruCache
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.BaseAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import java.util.concurrent.Executors

class SettingsActivity : Activity() {
    private data class InstalledApp(val info: ApplicationInfo, val label: String)
    private class AppRow(view: View) {
        val icon: ImageView = view.findViewById(R.id.icon)
        val name: TextView = view.findViewById(R.id.app_label)
        val pkg: TextView = view.findViewById(R.id.app_package)
        val selection: CheckBox = view.findViewById(R.id.include_app)
        var packageName: String? = null
        var iconBound = false
    }

    private val selected = LinkedHashSet<String>()
    private var installedPackages: Set<String>? = null
    private val inFlightIcons = HashSet<String>()
    private val loader = Executors.newSingleThreadExecutor()
    private val icons = LruCache<String, Drawable>(64)
    private lateinit var apps: AppAdapter
    private lateinit var preferences: VpnPreferences
    private var currentMode = "all"
    private var searchQuery = ""

    private lateinit var saveButton: android.widget.Button
    private lateinit var countSummary: TextView
    private lateinit var searchBox: LinearLayout
    private lateinit var listCard: LinearLayout
    private lateinit var allAppsNotice: LinearLayout
    private var backCallback: OnBackInvokedCallback? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdgeBars()
        preferences = runCatching { VpnPreferences.read(this) }.getOrDefault(VpnPreferences())
        if (savedInstanceState != null) {
            currentMode = savedInstanceState.getString(STATE_MODE, preferences.perApp).takeIf { it in MODES } ?: "all"
            searchQuery = savedInstanceState.getString(STATE_SEARCH).orEmpty()
            val savedPkgs = savedInstanceState.getStringArrayList(STATE_PACKAGES)
            if (savedPkgs != null) selected.addAll(savedPkgs)
            else selected.addAll(preferences.packages)
        } else {
            selected.addAll(preferences.packages)
            currentMode = preferences.perApp.takeIf { it in MODES } ?: "all"
        }

        val root = LinearLayout(this).apply {
            id = R.id.root
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(c(R.color.bg))
        }

        // 56dp toolbar with Back vector, title, and trailing Save action.
        val toolbar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(56)
            setPadding(dp(8), 0, dp(12), 0)
        }
        toolbar.add(iconAction(R.drawable.ic_back, "Back", c(R.color.text)) { finish() }, dp(48), dp(48))
        toolbar.add(titleText("Per-app VPN", 20f), 0, WRAP, start = 8, weight = 1f)
        saveButton = quietButton("Save", c(R.color.primary)).apply {
            id = R.id.save
            setOnClickListener { saveAndClose() }
        }
        toolbar.add(saveButton, WRAP, WRAP)
        root.add(toolbar, MATCH, WRAP)

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(SCREEN_INSET), dp(8), dp(SCREEN_INSET), dp(16))
        }

        val modePicker = Segmented(
            this,
            listOf("All apps", "Only selected", "Bypass selected"),
            listOf(R.id.per_app_all, R.id.per_app_only, R.id.per_app_bypass),
            minHeightDp = 54,
            textSizeSp = 13f,
        ) { idx ->
            currentMode = MODES[idx]
            syncModeVisibility()
        }.apply { id = R.id.per_app }
        modePicker.select(MODES.indexOf(currentMode).coerceAtLeast(0))
        content.add(modePicker)

        countSummary = text("", 13f, c(R.color.muted), medium = true)
        content.add(countSummary, MATCH, WRAP, top = 12)

        allAppsNotice = groupedCard(padH = 18, padV = 18).apply {
            add(text("All apps use Pipe", 16f, c(R.color.text), medium = true))
            add(
                text(
                    "Choose Only selected or Bypass selected to control individual apps. Previous selections are preserved.",
                    13f,
                    c(R.color.muted),
                ),
                top = 4,
            )
        }
        content.add(allAppsNotice, MATCH, WRAP, top = 10)

        searchBox = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(48)
            setPadding(dp(14), 0, dp(12), 0)
            background = shape(c(R.color.surface), CONTROL_RADIUS, c(R.color.hairline))
        }
        searchBox.add(vectorIcon(R.drawable.ic_search, c(R.color.muted)), dp(18), dp(18), end = 10)
        val searchInput = EditText(this).apply {
            id = R.id.search_apps
            hint = "Search apps"
            setSingleLine()
            imeOptions = EditorInfo.IME_ACTION_DONE
            textSize = 15f
            setTextColor(c(R.color.text))
            setHintTextColor(c(R.color.muted))
            background = null
            minHeight = dp(48)
            if (searchQuery.isNotEmpty()) setText(searchQuery)
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(text: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(text: CharSequence?, start: Int, before: Int, count: Int) {
                    searchQuery = text.toString()
                    apps.search(searchQuery)
                }
                override fun afterTextChanged(text: Editable?) = Unit
            })
        }
        searchBox.add(searchInput, 0, WRAP, weight = 1f)
        content.add(searchBox, MATCH, WRAP, top = 10)

        listCard = groupedCard()
        val listView = ListView(this).apply {
            id = R.id.apps
            divider = null
            setBackgroundColor(Color.TRANSPARENT)
            clipToPadding = false
        }
        apps = AppAdapter()
        listView.adapter = apps
        listCard.addView(listView, LinearLayout.LayoutParams(MATCH, MATCH))
        content.add(listCard, MATCH, 0, top = 10, weight = 1f)

        root.add(content, MATCH, 0, weight = 1f)
        setContentView(root)
        root.padForSystemBars()

        if (Build.VERSION.SDK_INT >= 33) {
            val cb = OnBackInvokedCallback { finish() }
            backCallback = cb
            onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, cb)
        }

        syncModeVisibility()

        loader.execute {
            @Suppress("DEPRECATION")
            val installed = packageManager.getInstalledApplications(0)
                .filter { it.packageName != packageName }
                .map { InstalledApp(it, it.loadLabel(packageManager).toString()) }
                .sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.label })
            val pkgSet = installed.mapTo(HashSet()) { it.info.packageName }
            runOnUiThread {
                if (!isDestroyed) {
                    installedPackages = pkgSet
                    apps.setApps(installed, searchQuery)
                    syncModeVisibility()
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(STATE_MODE, currentMode)
        outState.putString(STATE_SEARCH, searchQuery)
        outState.putStringArrayList(STATE_PACKAGES, ArrayList(selected))
    }

    override fun onStart() {
        super.onStart()
        VpnCoordinator.attachClient(this)
    }

    override fun onStop() {
        VpnCoordinator.detachClient()
        super.onStop()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) SecretClipboard.clearExpired(this)
    }

    private fun syncModeVisibility() {
        val all = currentMode == "all"
        allAppsNotice.visibility = if (all) View.VISIBLE else View.GONE
        searchBox.visibility = if (all) View.GONE else View.VISIBLE
        listCard.visibility = if (all) View.GONE else View.VISIBLE
        countSummary.visibility = if (all) View.GONE else View.VISIBLE
        val waitingForApps = currentMode == "only" && installedPackages == null
        saveButton.isEnabled = !waitingForApps
        saveButton.alpha = if (waitingForApps) 0.5f else 1f
        if (::apps.isInitialized) apps.notifyDataSetChanged()
        updateCountSummary()
    }

    private fun updateCountSummary() {
        val installed = installedPackages
        if (installed == null) {
            countSummary.text = "Loading installed apps…"
            return
        }
        val count = selected.count { it in installed }
        val stale = selected.size - count
        val staleNote = if (stale > 0) " ($stale uninstalled)" else ""
        countSummary.text = when (currentMode) {
            "only" -> if (count == 0) "No installed apps selected$staleNote" else "$count included$staleNote"
            "bypass" -> if (count == 0) "No installed apps bypassed$staleNote" else "$count bypassed$staleNote"
            else -> ""
        }
    }

    private fun saveAndClose() {
        if (currentMode == "only") {
            val installed = installedPackages
            if (installed == null) {
                toast("Wait for installed apps to finish loading")
                return
            }
            if (selected.none { it in installed }) {
                toast("Select at least one installed app")
                return
            }
        }
        val targetMode = currentMode
        val targetPackages = selected.sorted()
        saveButton.isEnabled = false
        VpnCoordinator.updatePrefs(
            context = this,
            debounce = false,
            edit = { current ->
                current.copy(
                    perApp = targetMode,
                    packages = targetPackages,
                )
            },
            onComplete = { ok ->
                if (isFinishing || isDestroyed) return@updatePrefs
                if (ok) {
                    setResult(RESULT_OK)
                    finish()
                } else {
                    saveButton.isEnabled = true
                    toast("Could not save VPN settings")
                }
            },
        )
    }

    override fun onDestroy() {
        if (Build.VERSION.SDK_INT >= 33) {
            backCallback?.let { onBackInvokedDispatcher.unregisterOnBackInvokedCallback(it) }
            backCallback = null
        }
        loader.shutdownNow()
        super.onDestroy()
    }

    private inner class AppAdapter : BaseAdapter() {
        private var installed = emptyList<InstalledApp>()
        private var visible = installed
        private var query = ""

        fun setApps(apps: List<InstalledApp>, initialQuery: String) {
            installed = apps
            search(initialQuery)
        }

        fun search(query: String) {
            this.query = query
            visible = installed.filter {
                it.label.contains(query, ignoreCase = true) || it.info.packageName.contains(query, ignoreCase = true)
            }
            notifyDataSetChanged()
        }

        override fun getCount(): Int = visible.size
        override fun getItem(position: Int): InstalledApp = visible[position]
        override fun getItemId(position: Int): Long = position.toLong()

        override fun getView(position: Int, recycled: View?, parent: ViewGroup): View {
            val row = recycled ?: LayoutInflater.from(parent.context).inflate(R.layout.row_app, parent, false)
                .apply { tag = AppRow(this) }
            val holder = row.tag as AppRow
            val app = getItem(position)
            val id = app.info.packageName
            val cached = icons.get(id)
            if (holder.packageName != id) {
                holder.packageName = id
                holder.iconBound = cached != null
                holder.icon.setImageDrawable(cached?.constantState?.newDrawable(resources) ?: cached)
                if (cached == null && inFlightIcons.add(id)) {
                    loader.execute {
                        val icon = runCatching { app.info.loadIcon(packageManager) }.getOrNull()
                        runOnUiThread {
                            inFlightIcons.remove(id)
                            if (!isDestroyed && icon != null) {
                                icons.put(id, icon)
                                notifyDataSetChanged()
                            }
                        }
                    }
                }
            } else if (!holder.iconBound && cached != null) {
                holder.iconBound = true
                holder.icon.setImageDrawable(cached.constantState?.newDrawable(resources) ?: cached)
            }
            holder.name.text = app.label
            holder.pkg.text = id
            holder.selection.contentDescription =
                "${app.label}, ${if (currentMode == "bypass") "bypass VPN" else "use VPN"}"
            holder.selection.setOnCheckedChangeListener(null)
            holder.selection.isChecked = id in selected
            holder.selection.setOnCheckedChangeListener { _, checked ->
                if (checked) selected.add(id) else selected.remove(id)
                updateCountSummary()
            }
            row.setOnClickListener { holder.selection.toggle() }
            return row
        }
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_SHORT).show()

    companion object {
        private val MODES = listOf("all", "only", "bypass")
        private const val STATE_MODE = "mode"
        private const val STATE_SEARCH = "search"
        private const val STATE_PACKAGES = "packages"
    }
}
