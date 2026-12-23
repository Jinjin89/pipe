// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.animation.ValueAnimator
import android.app.Dialog
import android.content.Context
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import android.view.animation.DecelerateInterpolator
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.util.Locale

internal const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
internal const val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT
internal const val SCREEN_INSET = 20
internal const val GROUP_RADIUS = 20
internal const val CONTROL_RADIUS = 14
internal const val SHEET_RADIUS = 28

internal fun Context.dp(value: Int): Int = (value * resources.displayMetrics.density + 0.5f).toInt()
internal fun Context.dpF(value: Float): Float = value * resources.displayMetrics.density
internal fun Context.c(id: Int): Int = getColor(id)
internal fun Context.isDarkMode(): Boolean =
    (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES

internal fun Context.shape(fill: Int, radius: Int, stroke: Int = 0, strokePx: Int = 1): GradientDrawable =
    GradientDrawable().apply {
        setColor(fill)
        cornerRadius = dp(radius).toFloat()
        if (stroke != 0) setStroke(strokePx, stroke)
    }

internal fun Context.pillShape(fill: Int, stroke: Int = 0, strokePx: Int = 1): GradientDrawable =
    GradientDrawable().apply {
        setColor(fill)
        cornerRadius = dpF(999f)
        if (stroke != 0) setStroke(strokePx, stroke)
    }

internal fun Context.topRoundedShape(fill: Int, radiusDp: Int, stroke: Int = 0): GradientDrawable {
    val r = dp(radiusDp).toFloat()
    return GradientDrawable().apply {
        setColor(fill)
        cornerRadii = floatArrayOf(r, r, r, r, 0f, 0f, 0f, 0f)
        if (stroke != 0) setStroke(1, stroke)
    }
}

internal fun Context.pressable(fill: Int, radius: Int, stroke: Int = 0, neutralRipple: Boolean = false): Drawable {
    val rippleColor = c(if (neutralRipple) R.color.ripple_neutral else R.color.ripple)
    return RippleDrawable(ColorStateList.valueOf(rippleColor), shape(fill, radius, stroke), shape(-1, radius))
}

internal fun Context.pressablePill(fill: Int, stroke: Int = 0, neutralRipple: Boolean = true): Drawable {
    val rippleColor = c(if (neutralRipple) R.color.ripple_neutral else R.color.ripple)
    return RippleDrawable(ColorStateList.valueOf(rippleColor), pillShape(fill, stroke), pillShape(Color.WHITE))
}

internal fun Context.pressableBorderless(radiusDp: Int = 24, neutralRipple: Boolean = true): Drawable {
    val rippleColor = c(if (neutralRipple) R.color.ripple_neutral else R.color.ripple)
    return RippleDrawable(ColorStateList.valueOf(rippleColor), null, shape(Color.WHITE, radiusDp))
}

internal fun Context.text(
    value: CharSequence,
    size: Float = 15f,
    color: Int = c(R.color.text),
    medium: Boolean = false,
): TextView = QuietText(this).apply {
    text = value
    textSize = size
    setTextColor(color)
    if (medium) typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
}

internal fun Context.titleText(value: CharSequence, size: Float = 26f, color: Int = c(R.color.text)): TextView =
    QuietText(this).apply {
        text = value
        textSize = size
        setTextColor(color)
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        if (Build.VERSION.SDK_INT >= 28) isAccessibilityHeading = true
    }

internal fun Context.boldTitle(value: CharSequence, size: Float = 26f, color: Int = c(R.color.text)): TextView =
    QuietText(this).apply {
        text = value
        textSize = size
        setTextColor(color)
        typeface = Typeface.create("sans-serif", Typeface.BOLD)
        if (Build.VERSION.SDK_INT >= 28) isAccessibilityHeading = true
    }

internal fun TextView.tabular(): TextView = apply {
    fontFeatureSettings = "tnum"
}

internal fun Context.pill(value: String, fg: Int, bg: Int): TextView =
    text(value, 12f, fg, medium = true).apply {
        setPadding(dp(10), dp(4), dp(10), dp(4))
        background = pillShape(bg)
        gravity = Gravity.CENTER
        maxLines = 1
    }

/** Grouped surface with 20dp radius, physical 1px hairline stroke, and zero elevation. */
internal fun Context.groupedCard(padH: Int = 0, padV: Int = 0): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    setPadding(dp(padH), dp(padV), dp(padH), dp(padV))
    background = shape(c(R.color.surface), GROUP_RADIUS, c(R.color.hairline), strokePx = 1)
    clipToOutline = true
}

internal fun Context.card(): LinearLayout = groupedCard(padH = 16, padV = 16)

internal fun Context.hairlineDivider(insetStartDp: Int = 16, insetEndDp: Int = 0): View =
    View(this).apply {
        setBackgroundColor(c(R.color.hairline))
        layoutParams = LinearLayout.LayoutParams(MATCH, 1).apply {
            marginStart = dp(insetStartDp)
            marginEnd = dp(insetEndDp)
        }
    }

internal fun Context.button(label: String, primary: Boolean = false, danger: Boolean = false): Button =
    Button(this).apply {
        text = label
        isAllCaps = false
        stateListAnimator = null
        textSize = 14f
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        minHeight = dp(48)
        minimumHeight = dp(48)
        minWidth = dp(64)
        setPadding(dp(16), dp(10), dp(16), dp(10))
        val fg = when {
            primary -> R.color.on_primary
            danger -> R.color.danger_text
            else -> R.color.text
        }
        val bg = when {
            primary -> R.color.primary
            danger -> R.color.danger_soft
            else -> R.color.surface2
        }
        setTextColor(c(fg))
        background = pressable(c(bg), CONTROL_RADIUS, neutralRipple = !primary)
    }

internal fun Context.quietButton(label: String, color: Int = c(R.color.primary)): Button =
    Button(this).apply {
        text = label
        isAllCaps = false
        stateListAnimator = null
        textSize = 14f
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        minHeight = dp(48)
        minimumHeight = dp(48)
        minWidth = dp(48)
        setPadding(dp(12), dp(8), dp(12), dp(8))
        setTextColor(color)
        background = pressableBorderless(CONTROL_RADIUS, neutralRipple = false)
    }

internal fun Context.iconAction(
    iconRes: Int,
    description: String,
    tintColor: Int = c(R.color.muted),
    onClick: () -> Unit,
): ImageButton = ImageButton(this).apply {
    setImageResource(iconRes)
    imageTintList = ColorStateList.valueOf(tintColor)
    scaleType = ImageView.ScaleType.CENTER_INSIDE
    contentDescription = description
    tooltipText = description
    background = pressableBorderless(24, neutralRipple = true)
    minimumWidth = dp(48)
    minimumHeight = dp(48)
    setPadding(dp(12), dp(12), dp(12), dp(12))
    setOnClickListener { onClick() }
}

internal fun Context.vectorIcon(iconRes: Int, tintColor: Int = c(R.color.muted)): ImageView =
    ImageView(this).apply {
        setImageResource(iconRes)
        imageTintList = ColorStateList.valueOf(tintColor)
        scaleType = ImageView.ScaleType.FIT_CENTER
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }

/** Restrained title-case section header directly on the canvas. */
internal fun Context.heading(value: String): TextView =
    text(value, 13f, c(R.color.muted), medium = true).apply {
        if (Build.VERSION.SDK_INT >= 28) isAccessibilityHeading = true
    }

internal fun Context.tapRow(minHeightDp: Int = 56): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    gravity = Gravity.CENTER_VERTICAL
    minimumHeight = dp(minHeightDp)
    isClickable = true
    isFocusable = true
}

internal fun LinearLayout.add(
    child: View,
    width: Int = MATCH,
    height: Int = WRAP,
    top: Int = 0,
    start: Int = 0,
    end: Int = 0,
    bottom: Int = 0,
    weight: Float = 0f,
): View {
    addView(child, LinearLayout.LayoutParams(width, height, weight).apply {
        topMargin = context.dp(top)
        marginStart = context.dp(start)
        marginEnd = context.dp(end)
        bottomMargin = context.dp(bottom)
    })
    return child
}

internal fun TextView.oneLine(): TextView = apply {
    maxLines = 1
    ellipsize = TextUtils.TruncateAt.END
}

/** Accessible button role for custom clickable containers. */
internal fun View.asButtonRole() {
    accessibilityDelegate = object : View.AccessibilityDelegate() {
        override fun onInitializeAccessibilityNodeInfo(host: View, info: AccessibilityNodeInfo) {
            super.onInitializeAccessibilityNodeInfo(host, info)
            info.className = Button::class.java.name
        }
    }
}

/** Tappable pill inside a 48dp minimum touch target, used on Home for the live route summary. */
internal class RoutePill(context: Context) : FrameLayout(context) {
    private val pillBox = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = context.dp(32)
        setPadding(context.dp(14), context.dp(6), context.dp(10), context.dp(6))
        isDuplicateParentStateEnabled = true
        background = context.pressablePill(context.c(R.color.surface2))
    }
    private val label = context.text("", 14f, context.c(R.color.text), medium = true).apply {
        maxLines = 2
        ellipsize = TextUtils.TruncateAt.END
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }
    private val chevron = context.vectorIcon(R.drawable.ic_chevron_right, context.c(R.color.muted))
    private var cachedBgColor = context.c(R.color.surface2)
    private var cachedTextColor = context.c(R.color.text)
    private var cachedChevron = true

    init {
        minimumHeight = context.dp(48)
        minimumWidth = context.dp(48)
        isClickable = true
        isFocusable = true
        asButtonRole()
        pillBox.add(label, WRAP, WRAP, weight = 1f)
        pillBox.add(chevron, context.dp(16), context.dp(16), start = 4)
        addView(pillBox, LayoutParams(WRAP, WRAP, Gravity.CENTER))
    }

    fun setState(text: String, textColor: Int, bgColor: Int, showChevron: Boolean, actionLabel: String = text) {
        label.text = text
        if (cachedTextColor != textColor) {
            cachedTextColor = textColor
            label.setTextColor(textColor)
            chevron.imageTintList = ColorStateList.valueOf(textColor)
        }
        if (cachedChevron != showChevron) {
            cachedChevron = showChevron
            chevron.visibility = if (showChevron) View.VISIBLE else View.GONE
        }
        if (cachedBgColor != bgColor) {
            cachedBgColor = bgColor
            pillBox.background = context.pressablePill(bgColor)
        }
        if (contentDescription != actionLabel) contentDescription = actionLabel
    }

    override fun drawableHotspotChanged(x: Float, y: Float) {
        super.drawableHotspotChanged(x, y)
        pillBox.drawableHotspotChanged(x - pillBox.left, y - pillBox.top)
    }

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        alpha = if (enabled) 1f else 0.72f
    }
}

/**
 * Modern segmented control: pale track, raised contrasting thumb with smooth 180ms slide,
 * crisp ripples, and native selected/disabled accessibility semantics.
 */
internal class Segmented(
    context: Context,
    private val labels: List<String>,
    private val ids: List<Int>,
    minHeightDp: Int = 54,
    private val textSizeSp: Float = 14f,
    private val onPick: (Int) -> Unit,
) : FrameLayout(context) {
    private val effectiveMinHeightDp = maxOf(54, minHeightDp)
    private val thumb = View(context).apply {
        val fill = context.c(R.color.surface_elevated)
        val stroke = if (context.isDarkMode()) context.c(R.color.hairline) else 0
        background = context.shape(fill, 11, stroke)
        if (!context.isDarkMode()) elevation = context.dpF(1.5f)
        translationZ = 0f
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }
    private val row = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        // Keep labels strictly above the elevated light-mode thumb without casting a shadow.
        outlineProvider = null
        translationZ = context.dpF(3f)
    }
    private val items = labels.mapIndexed { index, label ->
        context.text(label, textSizeSp, context.c(R.color.muted), medium = true).apply {
            id = ids[index]
            gravity = Gravity.CENTER
            minimumHeight = context.dp(maxOf(48, effectiveMinHeightDp - 6))
            setPadding(context.dp(6), context.dp(6), context.dp(6), context.dp(6))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            isClickable = true
            isFocusable = true
            background = context.pressableBorderless(11, neutralRipple = true)
            setOnClickListener {
                if (isEnabled) {
                    select(index)
                    onPick(index)
                }
            }
            accessibilityDelegate = object : AccessibilityDelegate() {
                override fun onInitializeAccessibilityNodeInfo(host: View, info: AccessibilityNodeInfo) {
                    super.onInitializeAccessibilityNodeInfo(host, info)
                    info.className = Button::class.java.name
                    info.isSelected = host.isSelected
                }
            }
        }
    }

    private var current = -1
    private var thumbAnim: ValueAnimator? = null
    private val padPx = context.dp(3)

    init {
        minimumHeight = context.dp(effectiveMinHeightDp)
        setPadding(padPx, padPx, padPx, padPx)
        background = context.shape(context.c(R.color.surface2), CONTROL_RADIUS)
        addView(thumb, LayoutParams(0, MATCH))
        items.forEach { row.add(it, 0, MATCH, weight = 1f) }
        addView(row, LayoutParams(MATCH, MATCH))
        row.bringToFront()
    }

    fun select(index: Int) {
        val valid = if (index in items.indices) index else -1
        if (valid == current) return
        val previous = current
        current = valid
        items.forEachIndexed { i, view ->
            val on = i == valid
            view.isSelected = on
            view.setTextColor(context.c(if (on) R.color.text else R.color.muted))
        }
        positionThumb(animate = previous >= 0 && valid >= 0 && isLaidOut)
    }

    private fun positionThumb(animate: Boolean) {
        thumbAnim?.cancel()
        if (current !in items.indices) {
            thumb.visibility = View.INVISIBLE
            return
        }
        val innerWidth = width - paddingLeft - paddingRight
        if (innerWidth <= 0) return
        val itemWidth = innerWidth.toFloat() / items.size
        val targetWidth = itemWidth.toInt()
        val lp = thumb.layoutParams
        if (lp.width != targetWidth) {
            lp.width = targetWidth
            thumb.layoutParams = lp
        }
        thumb.visibility = View.VISIBLE
        val targetX = current * itemWidth
        if (animate && ValueAnimator.areAnimatorsEnabled()) {
            val startX = thumb.translationX
            thumbAnim = ValueAnimator.ofFloat(startX, targetX).apply {
                duration = 180L
                interpolator = DecelerateInterpolator()
                addUpdateListener { thumb.translationX = it.animatedValue as Float }
                start()
            }
        } else {
            thumb.translationX = targetX
        }
    }

    override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
        super.onLayout(changed, left, top, right, bottom)
        positionThumb(animate = false)
    }

    override fun onDetachedFromWindow() {
        thumbAnim?.cancel()
        super.onDetachedFromWindow()
    }

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        items.forEach { it.isEnabled = enabled }
        alpha = if (enabled) 1f else 0.55f
    }
}

/**
 * Native bottom-aligned modal sheet Dialog for short choices (Import methods, Add/Edit rule).
 * Zero AndroidX dependency; supports edge-to-edge system bars, scrollable body above IME insets,
 * sticky footer actions, and reduced motion.
 */
internal class BottomSheet(
    private val context: Context,
    title: String,
    content: View,
    footer: View? = null,
    onDismiss: ((BottomSheet) -> Unit)? = null,
) {
    private val dialog = Dialog(context, R.style.Theme_Pipe_BottomSheet)
    private val scroll = ScrollView(context).apply {
        isFillViewport = false
        overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
    }
    private val outerScroll = ScrollView(context).apply {
        isFillViewport = false
        overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
    }
    private var maxSheetHeightPx = 0
    private val sheet = object : LinearLayout(context) {
        override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
            val hMode = MeasureSpec.getMode(heightMeasureSpec)
            val fallbackCap = if (hMode == MeasureSpec.UNSPECIFIED || MeasureSpec.getSize(heightMeasureSpec) <= 0) {
                maxSheetHeightPx
            } else {
                MeasureSpec.getSize(heightMeasureSpec)
            }
            val cap = if (maxSheetHeightPx > 0) maxSheetHeightPx else fallbackCap
            if (cap <= 0) {
                super.onMeasure(widthMeasureSpec, heightMeasureSpec)
                return
            }
            val innerW = (MeasureSpec.getSize(widthMeasureSpec) - paddingLeft - paddingRight).coerceAtLeast(0)
            val wSpec = MeasureSpec.makeMeasureSpec(innerW, MeasureSpec.getMode(widthMeasureSpec))
            var fixedH = paddingTop + paddingBottom
            for (i in 0 until childCount) {
                val child = getChildAt(i)
                if (child === scroll || child.visibility == View.GONE) continue
                val lp = child.layoutParams as MarginLayoutParams
                measureChildWithMargins(child, widthMeasureSpec, 0, MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED), 0)
                fixedH += child.measuredHeight + lp.topMargin + lp.bottomMargin
            }
            val scrollLp = scroll.layoutParams as MarginLayoutParams
            val remainingForBody = cap - fixedH - scrollLp.topMargin - scrollLp.bottomMargin
            // When fixed chrome exceeds the available height (short landscape + large font + IME),
            // let the body measure naturally so outerScroll scrolls header, body, and footer together
            // instead of collapsing the body or clipping footer actions outside measured bounds.
            val minBodyRoom = minOf(context.dp(88), cap / 3)
            val bodyHSpec = if (remainingForBody >= minBodyRoom) {
                MeasureSpec.makeMeasureSpec(remainingForBody, MeasureSpec.AT_MOST)
            } else {
                MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED)
            }
            scroll.measure(getChildMeasureSpec(wSpec, 0, scrollLp.width), bodyHSpec)
            val totalH = fixedH + scroll.measuredHeight + scrollLp.topMargin + scrollLp.bottomMargin
            setMeasuredDimension(
                resolveSize(MeasureSpec.getSize(widthMeasureSpec), widthMeasureSpec),
                totalH,
            )
        }
    }.apply {
        orientation = LinearLayout.VERTICAL
        background = context.topRoundedShape(context.c(R.color.surface), SHEET_RADIUS, context.c(R.color.hairline))
        setPadding(context.dp(20), context.dp(10), context.dp(20), context.dp(24))
    }

    init {
        val backdrop = object : FrameLayout(context) {
            override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
                val availH = MeasureSpec.getSize(heightMeasureSpec) - paddingTop - paddingBottom
                val cap = if (availH > 0) (availH * 0.94f).toInt().coerceAtLeast(1) else 0
                maxSheetHeightPx = cap
                val wSpec = MeasureSpec.makeMeasureSpec(
                    (MeasureSpec.getSize(widthMeasureSpec) - paddingLeft - paddingRight).coerceAtLeast(0),
                    MeasureSpec.getMode(widthMeasureSpec),
                )
                val hSpec = if (cap > 0) {
                    MeasureSpec.makeMeasureSpec(cap, MeasureSpec.AT_MOST)
                } else {
                    heightMeasureSpec
                }
                outerScroll.measure(wSpec, hSpec)
                setMeasuredDimension(
                    resolveSize(MeasureSpec.getSize(widthMeasureSpec), widthMeasureSpec),
                    resolveSize(MeasureSpec.getSize(heightMeasureSpec), heightMeasureSpec),
                )
            }
        }.apply {
            setOnClickListener { dismiss() }
            padForSystemBars()
        }
        sheet.isClickable = true
        sheet.isFocusable = true

        val handle = View(context).apply {
            background = context.pillShape(
                if (context.isDarkMode()) 0x33FFFFFF else 0x260F172A
            )
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        sheet.addView(handle, LinearLayout.LayoutParams(context.dp(36), context.dp(4)).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            bottomMargin = context.dp(16)
        })

        val header = context.titleText(title, 20f).apply {
            layoutParams = LinearLayout.LayoutParams(MATCH, WRAP).apply {
                bottomMargin = context.dp(12)
            }
        }
        sheet.addView(header)

        scroll.addView(content, FrameLayout.LayoutParams(MATCH, WRAP))
        sheet.addView(scroll, LinearLayout.LayoutParams(MATCH, WRAP))

        if (footer != null) {
            sheet.addView(footer, LinearLayout.LayoutParams(MATCH, WRAP).apply {
                topMargin = context.dp(14)
            })
        }

        outerScroll.addView(sheet, FrameLayout.LayoutParams(MATCH, WRAP))
        backdrop.addView(outerScroll, FrameLayout.LayoutParams(MATCH, WRAP, Gravity.BOTTOM))
        dialog.setContentView(backdrop)
        dialog.setCanceledOnTouchOutside(true)
        dialog.window?.apply {
            setLayout(MATCH, MATCH)
            setGravity(Gravity.BOTTOM)
            setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
            if (Build.VERSION.SDK_INT >= 30) {
                setDecorFitsSystemWindows(false)
            }
            if (Build.VERSION.SDK_INT >= 29) {
                isNavigationBarContrastEnforced = false
            }
        }
        if (onDismiss != null) dialog.setOnDismissListener { onDismiss(this) }
    }

    fun show() {
        dialog.show()
        if (ValueAnimator.areAnimatorsEnabled()) {
            sheet.translationY = context.dpF(180f)
            sheet.alpha = 0f
            sheet.animate()
                .translationY(0f)
                .alpha(1f)
                .setDuration(200L)
                .setInterpolator(DecelerateInterpolator())
                .start()
        }
    }

    fun dismiss() {
        if (dialog.isShowing) dialog.dismiss()
    }

    val isShowing: Boolean get() = dialog.isShowing
}

internal fun formatRate(bytes: Long): String = when {
    bytes >= 1024 * 1024 -> String.format(Locale.getDefault(), "%.1f MB/s", bytes / (1024.0 * 1024))
    bytes >= 1024 -> String.format(Locale.getDefault(), "%.0f KB/s", bytes / 1024.0)
    else -> "$bytes B/s"
}

internal fun formatBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024 * 1024 -> String.format(Locale.getDefault(), "%.2f GB", bytes / (1024.0 * 1024 * 1024))
    bytes >= 1024 * 1024 -> String.format(Locale.getDefault(), "%.1f MB", bytes / (1024.0 * 1024))
    bytes >= 1024 -> String.format(Locale.getDefault(), "%.0f KB", bytes / 1024.0)
    else -> "$bytes B"
}

internal fun formatSince(millis: Long): String {
    if (millis <= 0L) return ""
    val minutes = ((System.currentTimeMillis() - millis) / 60_000L).coerceAtLeast(0L)
    return when {
        minutes < 1 -> "< 1 min"
        minutes < 60 -> "$minutes min"
        else -> "${minutes / 60} h ${minutes % 60} min"
    }
}

internal fun formatAge(measuredAtMs: Long): String {
    if (measuredAtMs <= 0L) return ""
    val minutes = ((System.currentTimeMillis() - measuredAtMs) / 60_000L).coerceAtLeast(0L)
    return when {
        minutes < 1 -> "<1m"
        minutes < 60 -> "${minutes}m ago"
        else -> "${minutes / 60}h ago"
    }
}

internal fun routeName(tier: String): String = tier.replaceFirstChar { it.uppercase() }

/** Authoritative state snapshot consumed by all tabs and secondary views. */
internal class Model {
    var status = JSONObject().put("phase", VpnControl.PHASE_UNKNOWN)
    var profileState: ProfileLoadState = ProfileLoadState.Ok(Profiles())
    val profiles: Profiles get() = (profileState as? ProfileLoadState.Ok)?.profiles ?: Profiles()
    val unreadableProfiles: Boolean get() = profileState is ProfileLoadState.Unreadable
    var summaries: List<JSONObject?> = emptyList()
    var names: List<String> = emptyList()
    var linkNames: List<String> = emptyList()
    var domains: List<String> = emptyList()
    var selectedName = ""
    var selectedDomain = ""
    var stagedNames: Map<String, String> = emptyMap()
    var stagedDomains: Map<String, String> = emptyMap()
    var hasCdn = false
    var prefs = VpnPreferences()
    var testing = false
    var pendingIpv6Rev = 0L
    var pendingIpv6Target = true
    var ipv6Submitting = false
    var ipv6Error = ""
    var ipv6Uncertain = false
    var lastPrefsError = ""
    var lastPrefsErrorRev = -1L
    var ackedPrefRevision = 0L
    var ackedRulesRevision = 0L
    var stagedPrefRevision = -1L
    var ackedIpv6 = true
    var ackedMode = ""
    var ackedTier = ""
    var hasAuthoritativeStatus = false
    var localConnectPending = false

    val phase: String
        get() {
            val explicit = status.optString("phase")
            if (localConnectPending && (explicit.isEmpty() || explicit == VpnControl.PHASE_OFF)) {
                return VpnControl.PHASE_CONNECTING
            }
            if (explicit.isNotEmpty()) return explicit
            val isBlocked = status.optBoolean("blocked")
            return when {
                connecting && !connected && !isBlocked -> VpnControl.PHASE_CONNECTING
                isBlocked -> VpnControl.PHASE_BLOCKED
                connected && status.optString("mode") == "direct" -> VpnControl.PHASE_DIRECT
                connected -> VpnControl.PHASE_CONNECTED
                else -> VpnControl.PHASE_UNKNOWN
            }
        }
    var connected = false
    val blocked get() = status.optBoolean("blocked") || status.optString("phase") == VpnControl.PHASE_BLOCKED
    var connecting = false
    val switching get() = status.optString("phase") == VpnControl.PHASE_SWITCHING
    val appliedProfileId: String get() = status.optString("appliedProfileId")
    val appliedProfileRevision: Long get() = status.optLong("appliedProfileRevision", -1L)
    val appliedSessionId: Long get() = status.optLong("appliedSessionId", 0L)
    val targetProfileId: String get() = status.optString("targetProfileId")
    val measuredProfileId: String get() = status.optString("measuredProfileId")
    val measuredAtMs: Long get() = status.optLong("measuredAtMs", 0L)
    val usingRelay: Boolean get() = status.optBoolean("usingRelay") || status.optString("relayState") == "via"
    val lastError: String get() = status.optString("lastError")
    val lastErrorOpId: Long get() = status.optLong("lastErrorOpId", 0L)
    val connectedSinceMs: Long get() = status.optLong("connectedSinceMs", status.optLong("connectedSince", 0L))
    var lastSwitchFailedProfileId: String = ""
    var lastSwitchFailedMessage: String = ""
}

/** What the tabs and sub-screens can ask the activity to do. */
internal interface Actions {
    fun toggleConnect()
    fun retryConnection()
    fun disconnectVpn()
    fun openProfilesTab()
    fun openRoutingTab()
    fun openLogs()
    fun openProfileDetail(profileId: String)
    fun navigateBack()
    fun showImport()
    fun scanQr()
    fun importFromImage()
    fun pasteImport()
    fun selectOrSwitchProfile(profileId: String)
    fun saveProfileAlias(
        profileId: String,
        alias: String,
        expectedRevision: Long,
        expectedMetaRevision: Long,
        onResult: (SavedProfile?, String?) -> Unit,
    )
    fun saveProfileRelay(
        profileId: String,
        expectedLink: String,
        expectedRevision: Long,
        code: String,
        on: Boolean,
        onResult: (SavedProfile?, String?) -> Unit,
    )
    fun deleteProfile(
        profileId: String,
        expectedRevision: Long,
        allowDisconnect: Boolean,
        allowReleaseBlockedGuard: Boolean,
    )
    fun openDeviceLink(profileId: String, expectedRevision: Long)
    fun setMode(mode: String)
    fun setTier(tier: String)
    fun setIpv6(enabled: Boolean)
    fun retryPrefs()
    fun addRule(rule: Rule, expectedRulesRevision: Long, onResult: (String?) -> Unit)
    fun editRule(
        index: Int,
        expectedRule: Rule,
        expectedRulesRevision: Long,
        replacement: Rule,
        onResult: (String?) -> Unit,
    )
    fun moveRule(index: Int, delta: Int, expectedRule: Rule, expectedRulesRevision: Long)
    fun deleteRule(index: Int, expectedRule: Rule, expectedRulesRevision: Long)
    fun setLogLevel(level: String)
    fun testRoutes()
    fun fetchLogs(after: Long)
    fun onLogsPauseChanged(paused: Boolean)
    fun clearLogs()
    fun openApps()
    fun checkUpdates(automatic: Boolean = false)
    fun downloadUpdate()
    fun installUpdate()
    fun toast(text: String)
}

/** Ignores identical updates, so screen readers and UI tools are not flooded with change events every second. */
internal class QuietText(context: Context) : TextView(context) {
    override fun setText(text: CharSequence?, type: BufferType?) {
        if (text != null && this.text != null && this.text.toString() == text.toString()) return
        super.setText(text, type)
    }
}
