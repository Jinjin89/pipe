// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Messenger
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import org.json.JSONObject

class PipeTileService : TileService() {
    private var bound = false
    private var running = false
    private var hasAuthority = false
    private var phase = VpnControl.PHASE_UNKNOWN
    private var service: Messenger? = null
    private val listener = Messenger(Handler(Looper.getMainLooper()) { message ->
        if (message.what == VpnControl.STATUS) {
            val status = message.data.getString(VpnControl.STATUS_JSON)?.let(::JSONObject) ?: JSONObject()
            val nextPhase = status.optString("phase").ifEmpty {
                when {
                    status.optBoolean("blocked") -> VpnControl.PHASE_BLOCKED
                    status.optBoolean("running") -> VpnControl.PHASE_CONNECTED
                    else -> VpnControl.PHASE_OFF
                }
            }
            hasAuthority = nextPhase != VpnControl.PHASE_UNKNOWN
            render(status.optBoolean("running"), status.optBoolean("blocked"), nextPhase)
        }
        true
    })
    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            service = Messenger(binder)
            hasAuthority = false
            render(false, false, VpnControl.PHASE_UNKNOWN)
            VpnControl.send(service, VpnControl.SUBSCRIBE, listener)
        }

        override fun onServiceDisconnected(name: ComponentName) {
            service = null
            hasAuthority = false
            render(false, false, VpnControl.PHASE_UNKNOWN)
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        hasAuthority = false
        render(false, false, VpnControl.PHASE_UNKNOWN)
        bound = bindService(VpnControl.intent(this, VpnControl.BIND), connection, Context.BIND_AUTO_CREATE)
    }

    override fun onStopListening() {
        if (bound) {
            VpnControl.send(service, VpnControl.UNSUBSCRIBE, listener)
            unbindService(connection)
            bound = false
        }
        service = null
        hasAuthority = false
        render(false, false, VpnControl.PHASE_UNKNOWN)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) unlockAndRun { toggle() } else toggle()
    }

    private fun toggle() {
        if (VpnService.prepare(this) != null) {
            openApp()
            return
        }
        if (!hasAuthority || phase == VpnControl.PHASE_UNKNOWN) {
            if (!bound) {
                bound = bindService(VpnControl.intent(this, VpnControl.BIND), connection, Context.BIND_AUTO_CREATE)
            }
            openApp()
            return
        }
        try {
            when {
                running -> startService(
                    VpnControl.disconnectIntent(this, flags = VpnControl.FLAG_ALLOW_RELEASE_BLOCKED_GUARD)
                )
                phase == VpnControl.PHASE_CONNECTING || phase == VpnControl.PHASE_SWITCHING -> Unit
                else -> startForegroundService(VpnControl.intent(this, VpnControl.CONNECT))
            }
        } catch (_: Exception) {
            openApp()
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(
                PendingIntent.getActivity(
                    this, 0, intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
            )
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun render(running: Boolean, blocked: Boolean = false, nextPhase: String = VpnControl.PHASE_OFF) {
        this.running = running || blocked
        this.phase = nextPhase
        val busy = nextPhase == VpnControl.PHASE_CONNECTING || nextPhase == VpnControl.PHASE_SWITCHING
        qsTile?.apply {
            state = if (running || blocked || busy) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            if (Build.VERSION.SDK_INT >= 29) subtitle = when (nextPhase) {
                VpnControl.PHASE_CONNECTING -> "Connecting"
                VpnControl.PHASE_SWITCHING -> "Switching…"
                VpnControl.PHASE_BLOCKED -> "Traffic blocked"
                VpnControl.PHASE_DIRECT -> "Direct"
                VpnControl.PHASE_CONNECTED -> "Connected"
                VpnControl.PHASE_UNKNOWN -> "Checking…"
                else -> "Disconnected"
            }
            updateTile()
        }
    }
}
