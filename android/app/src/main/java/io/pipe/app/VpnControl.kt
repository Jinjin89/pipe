// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Message
import android.os.Messenger
import android.os.RemoteException
import android.view.View
import android.view.WindowInsets

internal object VpnControl {
    const val CONNECT = "io.pipe.app.CONNECT"
    const val DISCONNECT = "io.pipe.app.DISCONNECT"
    const val BIND = "io.pipe.app.BIND_VPN_UI"
    const val SUBSCRIBE = 1
    const val UNSUBSCRIBE = 2
    const val STATUS = 3
    const val APPLY_PREFS = 4
    const val LOGS_REQUEST = 5
    const val LOGS = 6
    const val CLEAR_LOGS = 7
    const val TEST_ROUTES = 8
    const val TEST_DONE = 9
    const val UPDATE_POLL = 10
    const val UPDATE_CHECK = 11
    const val UPDATE_DOWNLOAD = 12
    const val UPDATE_STATUS = 13
    const val UPDATE_INSTALL = 14
    const val UPDATE_INSTALL_ERROR = 15
    const val SWITCH_PROFILE = 16
    const val RETRY = 17
    const val CLEAR_LOGS_DONE = 18
    const val UPDATE_VIA_TUNNEL = 1
    const val UPDATE_AUTOMATIC = 2
    const val STATUS_JSON = "status"
    const val PAYLOAD = "payload"
    const val AFTER = "after"
    const val PROFILE_ID = "profileId"
    const val PROFILE_REVISION = "profileRevision"
    const val REQUEST_ID = "requestId"
    const val PREF_REVISION = "prefRevision"
    const val SESSION_ID = "sessionId"
    const val LOGS_GEN = "logsGen"
    const val SERVICE_INSTANCE_ID = "serviceInstanceId"
    const val DISCONNECT_FLAGS = "disconnectFlags"
    const val FLAG_ALLOW_RELEASE_BLOCKED_GUARD = 1
    const val FLAG_REQUIRE_APPLIED_MATCH = 2

    const val PHASE_UNKNOWN = "UNKNOWN"
    const val PHASE_OFF = "OFF"
    const val PHASE_CONNECTING = "CONNECTING"
    const val PHASE_SWITCHING = "SWITCHING"
    const val PHASE_CONNECTED = "CONNECTED"
    const val PHASE_DIRECT = "DIRECT"
    const val PHASE_BLOCKED = "BLOCKED"

    fun intent(context: Context, action: String) =
        Intent(context, PipeVpnService::class.java).setAction(action)

    fun disconnectIntent(
        context: Context,
        flags: Int = 0,
        profileId: String = "",
    ): Intent = intent(context, DISCONNECT).apply {
        putExtra(DISCONNECT_FLAGS, flags)
        if (profileId.isNotEmpty()) putExtra(PROFILE_ID, profileId)
    }

    fun send(
        receiver: Messenger?,
        what: Int,
        reply: Messenger? = null,
        status: String? = null,
        payload: String? = null,
        after: Long = 0,
        flags: Int = 0,
        profileId: String? = null,
        profileRevision: Long = -1L,
        requestId: Long = 0,
        prefRevision: Long = -1L,
        sessionId: Long = 0,
        logsGen: Long = -1L,
        serviceInstanceId: String? = null,
    ): Boolean {
        if (receiver == null) return false
        return try {
            receiver.send(Message.obtain(null, what).apply {
                replyTo = reply
                arg1 = flags
                if (status != null || payload != null || after != 0L ||
                    profileId != null || profileRevision >= 0L || requestId != 0L ||
                    prefRevision >= 0L || sessionId != 0L || logsGen >= 0L || serviceInstanceId != null
                ) {
                    data = Bundle().apply {
                        if (status != null) putString(STATUS_JSON, status)
                        if (payload != null) putString(PAYLOAD, payload)
                        if (after != 0L) putLong(AFTER, after)
                        if (profileId != null) putString(PROFILE_ID, profileId)
                        if (profileRevision >= 0L) putLong(PROFILE_REVISION, profileRevision)
                        if (requestId != 0L) putLong(REQUEST_ID, requestId)
                        if (prefRevision >= 0L) putLong(PREF_REVISION, prefRevision)
                        if (sessionId != 0L) putLong(SESSION_ID, sessionId)
                        if (logsGen >= 0L) putLong(LOGS_GEN, logsGen)
                        if (serviceInstanceId != null) putString(SERVICE_INSTANCE_ID, serviceInstanceId)
                    }
                }
            })
            true
        } catch (_: RemoteException) {
            false
        }
    }

    fun switchProfile(
        receiver: Messenger?,
        profileId: String,
        profileRevision: Long,
        requestId: Long,
        reply: Messenger? = null,
    ): Boolean = send(
        receiver = receiver,
        what = SWITCH_PROFILE,
        reply = reply,
        profileId = profileId,
        profileRevision = profileRevision,
        requestId = requestId,
    )

    fun retry(
        receiver: Messenger?,
        profileId: String = "",
        profileRevision: Long = -1L,
        requestId: Long,
        reply: Messenger? = null,
    ): Boolean = send(
        receiver = receiver,
        what = RETRY,
        reply = reply,
        profileId = profileId.takeIf { it.isNotEmpty() },
        profileRevision = profileRevision,
        requestId = requestId,
    )
}

internal fun Activity.enableEdgeToEdgeBars() {
    if (Build.VERSION.SDK_INT >= 30) {
        window.setDecorFitsSystemWindows(false)
    } else {
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility = window.decorView.systemUiVisibility or
            View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
            View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
            View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
    }
    if (Build.VERSION.SDK_INT >= 29) {
        window.isStatusBarContrastEnforced = false
        window.isNavigationBarContrastEnforced = false
    }
}

internal fun View.padForSystemBars(extraTop: Int = 0, extraBottom: Int = 0) {
    val left = paddingLeft
    val top = paddingTop + extraTop
    val right = paddingRight
    val bottom = paddingBottom + extraBottom
    setOnApplyWindowInsetsListener { view, insets ->
        if (Build.VERSION.SDK_INT >= 30) {
            val mask = WindowInsets.Type.systemBars() or WindowInsets.Type.ime() or WindowInsets.Type.displayCutout()
            val bars = insets.getInsets(mask)
            view.setPadding(left + bars.left, top + bars.top, right + bars.right, bottom + bars.bottom)
        } else {
            @Suppress("DEPRECATION")
            var padLeft = insets.systemWindowInsetLeft
            @Suppress("DEPRECATION")
            var padTop = insets.systemWindowInsetTop
            @Suppress("DEPRECATION")
            var padRight = insets.systemWindowInsetRight
            @Suppress("DEPRECATION")
            var padBottom = insets.systemWindowInsetBottom
            if (Build.VERSION.SDK_INT >= 28) {
                insets.displayCutout?.let { cutout ->
                    padLeft = maxOf(padLeft, cutout.safeInsetLeft)
                    padTop = maxOf(padTop, cutout.safeInsetTop)
                    padRight = maxOf(padRight, cutout.safeInsetRight)
                    padBottom = maxOf(padBottom, cutout.safeInsetBottom)
                }
            }
            view.setPadding(left + padLeft, top + padTop, right + padRight, bottom + padBottom)
        }
        insets
    }
    requestApplyInsets()
}
