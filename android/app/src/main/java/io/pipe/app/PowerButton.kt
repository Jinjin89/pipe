// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.animation.ArgbEvaluator
import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.view.MotionEvent
import android.view.View
import android.view.accessibility.AccessibilityNodeInfo
import android.view.animation.DecelerateInterpolator
import android.view.animation.LinearInterpolator
import android.widget.Button

/**
 * Tactile power button with 5 truthful connection states:
 * OFF, CONNECTING (also used for SWITCHING), ON (teal proxy active),
 * DIRECT (VPN active, rules paused), and BLOCKED (fail-closed warning).
 */
internal class PowerButton(context: Context) : View(context) {
    enum class State { OFF, CONNECTING, ON, DIRECT, BLOCKED }

    private data class Palette(val face: Int, val ring: Int, val glyph: Int, val halo: Int)

    var state = State.OFF
        set(value) {
            if (field == value) return
            val prev = paletteFor(field)
            field = value
            transitionTo(prev, paletteFor(value))
            sync()
        }

    private val argb = ArgbEvaluator()
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val haloPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val shadowPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val box = RectF()

    private var currentFace = 0
    private var currentRing = 0
    private var currentGlyph = 0
    private var currentHalo = 0
    private var cachedHaloColor = 0
    private var cachedHaloRadius = 0f
    private var cachedCx = 0f
    private var cachedCy = 0f

    private var sweep = 0f
    private var colorAnimator: ValueAnimator? = null
    private val spinner = ValueAnimator.ofFloat(0f, 360f).apply {
        duration = 1100L
        repeatCount = ValueAnimator.INFINITE
        interpolator = LinearInterpolator()
        addUpdateListener {
            sweep = it.animatedValue as Float
            invalidate()
        }
    }

    init {
        isClickable = true
        isFocusable = true
        contentDescription = "Connect"
        val initial = paletteFor(State.OFF)
        currentFace = initial.face
        currentRing = initial.ring
        currentGlyph = initial.glyph
        currentHalo = initial.halo
        accessibilityDelegate = object : AccessibilityDelegate() {
            override fun onInitializeAccessibilityNodeInfo(host: View, info: AccessibilityNodeInfo) {
                super.onInitializeAccessibilityNodeInfo(host, info)
                info.className = Button::class.java.name
            }
        }
    }

    private fun paletteFor(s: State): Palette = when (s) {
        State.OFF -> Palette(
            face = context.c(R.color.surface),
            ring = context.c(R.color.hairline),
            glyph = context.c(R.color.muted),
            halo = Color.TRANSPARENT,
        )
        State.CONNECTING -> Palette(
            face = context.c(R.color.surface),
            ring = context.c(R.color.hairline),
            glyph = context.c(R.color.primary),
            halo = withAlpha(context.c(R.color.primary), if (context.isDarkMode()) 40 else 28),
        )
        State.ON -> {
            val teal = context.c(R.color.connected)
            Palette(
                face = teal,
                ring = withAlpha(Color.WHITE, if (context.isDarkMode()) 36 else 56),
                glyph = context.c(if (context.isDarkMode()) R.color.on_primary else R.color.surface),
                halo = withAlpha(teal, if (context.isDarkMode()) 68 else 48),
            )
        }
        State.DIRECT -> {
            val direct = context.c(R.color.direct)
            Palette(
                face = context.c(R.color.direct_soft),
                ring = withAlpha(direct, 96),
                glyph = context.c(R.color.text),
                halo = Color.TRANSPARENT,
            )
        }
        State.BLOCKED -> {
            val danger = context.c(R.color.danger)
            Palette(
                face = context.c(R.color.danger_soft),
                ring = withAlpha(danger, 165),
                glyph = context.c(R.color.danger_text),
                halo = withAlpha(danger, if (context.isDarkMode()) 56 else 40),
            )
        }
    }

    private fun transitionTo(from: Palette, to: Palette) {
        colorAnimator?.cancel()
        if (ValueAnimator.areAnimatorsEnabled() && isAttachedToWindow && isActuallyVisible()) {
            val sf = currentFace
            val sr = currentRing
            val sg = currentGlyph
            val sh = currentHalo
            colorAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
                duration = 200L
                interpolator = DecelerateInterpolator()
                addUpdateListener { anim ->
                    val f = anim.animatedValue as Float
                    currentFace = argb.evaluate(f, sf, to.face) as Int
                    currentRing = argb.evaluate(f, sr, to.ring) as Int
                    currentGlyph = argb.evaluate(f, sg, to.glyph) as Int
                    currentHalo = argb.evaluate(f, sh, to.halo) as Int
                    invalidate()
                }
                start()
            }
        } else {
            currentFace = to.face
            currentRing = to.ring
            currentGlyph = to.glyph
            currentHalo = to.halo
            invalidate()
        }
    }

    private fun snapPalette(target: State) {
        val palette = paletteFor(target)
        currentFace = palette.face
        currentRing = palette.ring
        currentGlyph = palette.glyph
        currentHalo = palette.halo
        invalidate()
    }

    private fun isActuallyVisible(): Boolean =
        visibility == VISIBLE && windowVisibility == VISIBLE && isShown

    private fun sync() {
        contentDescription = when (state) {
            State.OFF -> "Connect"
            State.CONNECTING -> "Connecting, tap to cancel"
            State.ON -> "Disconnect"
            State.DIRECT -> "Disconnect direct VPN"
            State.BLOCKED -> "Traffic blocked, tap to disconnect"
        }
        if (state == State.CONNECTING && isAttachedToWindow && isActuallyVisible() && ValueAnimator.areAnimatorsEnabled()) {
            if (!spinner.isRunning) spinner.start()
        } else if (spinner.isRunning) {
            spinner.cancel()
        }
        if (!isActuallyVisible() && colorAnimator?.isRunning == true) {
            colorAnimator?.cancel()
            snapPalette(state)
        }
    }

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        if (!enabled) {
            animate().cancel()
            isPressed = false
            scaleX = 1f
            scaleY = 1f
        }
    }

    override fun performClick(): Boolean = super.performClick()

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (!isEnabled || !isClickable) return super.onTouchEvent(event)
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                isPressed = true
                scaleButton(0.97f, 90L)
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                val inside = event.x in 0f..width.toFloat() && event.y in 0f..height.toFloat()
                if (!inside && isPressed) {
                    isPressed = false
                    scaleButton(1f, 160L)
                }
                return true
            }
            MotionEvent.ACTION_UP -> {
                val wasPressed = isPressed
                isPressed = false
                scaleButton(1f, 160L)
                if (wasPressed) performClick()
                return true
            }
            MotionEvent.ACTION_CANCEL -> {
                isPressed = false
                scaleButton(1f, 160L)
                return true
            }
        }
        return super.onTouchEvent(event)
    }

    private fun scaleButton(target: Float, durationMs: Long) {
        if (!ValueAnimator.areAnimatorsEnabled()) {
            scaleX = target
            scaleY = target
            return
        }
        animate().scaleX(target).scaleY(target)
            .setDuration(durationMs)
            .setInterpolator(DecelerateInterpolator())
            .start()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        sync()
    }

    override fun onDetachedFromWindow() {
        spinner.cancel()
        colorAnimator?.cancel()
        animate().cancel()
        isPressed = false
        scaleX = 1f
        scaleY = 1f
        snapPalette(state)
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        sync()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        sync()
    }

    override fun onMeasure(widthSpec: Int, heightSpec: Int) {
        // 132dp button face surrounded by a gentle 18dp soft halo margin.
        val size = context.dp(168)
        setMeasuredDimension(resolveSize(size, widthSpec), resolveSize(size, heightSpec))
    }

    override fun onDraw(canvas: Canvas) {
        val cx = width / 2f
        val cy = height / 2f
        val haloRoom = minOf(width, height) * 0.11f
        val radius = (minOf(width, height) / 2f - haloRoom).coerceAtLeast(context.dpF(36f))
        val haloRadius = radius + haloRoom
        val ringWidth = context.dpF(2.75f)

        // Cached RadialGradient halo that blends seamlessly into Home's ambient wash.
        if (Color.alpha(currentHalo) > 0) {
            if (haloPaint.shader == null || cachedHaloColor != currentHalo ||
                cachedHaloRadius != haloRadius || cachedCx != cx || cachedCy != cy
            ) {
                cachedHaloColor = currentHalo
                cachedHaloRadius = haloRadius
                cachedCx = cx
                cachedCy = cy
                haloPaint.shader = RadialGradient(
                    cx, cy, haloRadius,
                    intArrayOf(currentHalo, withAlpha(currentHalo, 0)),
                    floatArrayOf(0.55f, 1f),
                    Shader.TileMode.CLAMP,
                )
            }
            canvas.drawCircle(cx, cy, haloRadius, haloPaint)
        }

        // Subtle face lift shadow in light mode (no heavy drop shadows).
        if (!context.isDarkMode()) {
            shadowPaint.style = Paint.Style.FILL
            shadowPaint.color = 0x120F172A
            canvas.drawCircle(cx, cy + context.dpF(1.75f), radius + context.dpF(0.5f), shadowPaint)
        }

        // Button face.
        paint.style = Paint.Style.FILL
        paint.color = currentFace
        canvas.drawCircle(cx, cy, radius, paint)

        // Crisp ring.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = if (state == State.OFF) maxOf(1f, context.dpF(1.5f)) else ringWidth
        paint.color = currentRing
        canvas.drawCircle(cx, cy, radius - paint.strokeWidth / 2f, paint)

        // Indeterminate connecting / switching arc.
        if (state == State.CONNECTING) {
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = ringWidth
            paint.strokeCap = Paint.Cap.ROUND
            paint.color = context.c(R.color.primary)
            val inset = ringWidth / 2f
            box.set(cx - radius + inset, cy - radius + inset, cx + radius - inset, cy + radius - inset)
            val startAngle = if (spinner.isRunning) sweep - 90f else -90f
            canvas.drawArc(box, startAngle, 108f, false, paint)
        }

        drawPowerIcon(canvas, cx, cy, radius * 0.34f)
    }

    private fun drawPowerIcon(canvas: Canvas, cx: Float, cy: Float, r: Float) {
        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        paint.strokeWidth = context.dpF(2.85f)
        paint.color = currentGlyph
        box.set(cx - r, cy - r + r * 0.08f, cx + r, cy + r + r * 0.08f)
        canvas.drawArc(box, -56f, 292f, false, paint)
        canvas.drawLine(cx, cy - r * 1.12f, cx, cy - r * 0.14f, paint)
    }

    private fun withAlpha(color: Int, alpha: Int): Int =
        (color and 0x00FFFFFF) or (alpha.coerceIn(0, 255) shl 24)
}
