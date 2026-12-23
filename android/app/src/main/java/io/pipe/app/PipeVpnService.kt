// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Messenger
import android.os.Process
import android.service.quicksettings.TileService
import mobile.Mobile
import mobile.Platform
import mobile.Updates
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.Instant
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class PipeVpnService : VpnService(), Platform {
    private class PendingSwitch(
        val profileId: String,
        val profileRevision: Long,
        val requestId: Long,
        val epoch: Long,
        val isRetry: Boolean,
        val startId: Int,
    )

    private class ProbeRequest(
        val requestId: Long,
        val profileId: String,
        val profileRevision: Long,
        val sessionId: Long,
        val generation: Long,
        val reply: Messenger?,
    )

    private data class StatusSnapshot(
        val phase: String = VpnControl.PHASE_OFF,
        val running: Boolean = false,
        val blocked: Boolean = false,
        val appliedProfileId: String = "",
        val appliedProfileRevision: Long = -1L,
        val appliedSessionId: Long = 0L,
        val targetProfileId: String = "",
        val targetProfileRevision: Long = -1L,
        val operationId: Long = 0L,
        val lastOpId: Long = 0L,
        val lastOpKind: String = "",
        val lastOpSuccess: Boolean = false,
        val lastOpStaged: Boolean = false,
        val lastError: String = "",
        val lastErrorOpId: Long = 0L,
        val ackedPrefRevision: Long = 0L,
        val ackedRulesRevision: Long = 0L,
        val stagedPrefRevision: Long = -1L,
        val ackedIpv6: Boolean = true,
        val ackedMode: String = "",
        val ackedTier: String = "",
        val serviceInstanceId: String = "",
        val epoch: Long = 0L,
        val generation: Long = 0L,
        val seq: Long = 0L,
    )

    private val main = Handler(Looper.getMainLooper())
    private val serviceInstanceId = UUID.randomUUID().toString()
    private lateinit var connectivity: ConnectivityManager
    private lateinit var updates: Updates

    // Main-thread owned UI state.
    private val subscribers = LinkedHashSet<Messenger>()
    private var latestStatus = JSONObject()
        .put("running", false)
        .put("phase", VpnControl.PHASE_OFF)
        .put("serviceInstanceId", serviceInstanceId)
        .put("statusEpoch", 0L)
        .put("statusSeq", 0L)
    private var latestPublishedEpoch = -1L
    private var latestPublishedSeq = -1L
    @Volatile private var latestStartId = 0
    private var foreground = false

    // Cross-thread coordination primitives. Lock order: lifecycleLock -> switchLock.
    private val lifecycleLock = Any()
    private var commandSeq = 0L
    private val minConnectSeq = AtomicLong(0L)
    private val disconnectEpoch = AtomicLong(0L)
    private val destroyed = AtomicBoolean(false)
    private val pendingConnectCount = AtomicInteger(0)
    private val operationSeq = AtomicLong(0L)
    private val switchLock = Any()
    private var pendingSwitch: PendingSwitch? = null
    private val probeLock = Any()
    private var queuedProbe: ProbeRequest? = null
    private var probeScheduled = false
    private val statusLock = Any()
    private var snapshotSeq = 0L
    private var currentMeta = StatusSnapshot(serviceInstanceId = serviceInstanceId)

    // Worker-owned session state (mirrored into currentMeta under statusLock for snapshots).
    private var running = false
    private var blocked = false
    private var connecting = false
    private var switching = false
    private var sessionGeneration = 0L
    private var activeOperationId = 0L
    private var lastOpId = 0L
    private var lastOpKind = ""
    private var lastOpSuccess = false
    private var lastOpStaged = false
    private var targetProfileId = ""
    private var targetProfileRevision = -1L
    private var appliedProfileId = ""
    private var appliedProfileRevision = -1L
    private var appliedSessionId = 0L
    private var ackedPrefRevision = 0L
    private var ackedRulesRevision = 0L
    private var stagedPrefRevision = -1L
    private var ackedIpv6 = true
    private var ackedMode = ""
    private var ackedTier = ""
    @Volatile private var serviceLastError = ""
    @Volatile private var serviceLastErrorOpId = 0L
    private var hasCdn = false
    private var applied: VpnPreferences? = null
    private var appliedProfileLink: String? = null
    private var networkCallback: DefaultNetworkCallback? = null

    @Volatile private var networkState = "{}"

    private val messenger = Messenger(Handler(Looper.getMainLooper()) { message ->
        if (message.sendingUid != Process.myUid()) return@Handler true
        val reply = message.replyTo
        when (message.what) {
            VpnControl.SUBSCRIBE -> if (reply != null) {
                if (VpnControl.send(reply, VpnControl.STATUS, status = latestStatus.toString())) {
                    subscribers.add(reply)
                }
            }
            VpnControl.UNSUBSCRIBE -> subscribers.remove(reply)
            VpnControl.LOGS_REQUEST -> if (reply != null) {
                val data = message.data
                val after = data?.getLong(VpnControl.AFTER, 0L) ?: 0L
                val logsGen = data?.getLong(VpnControl.LOGS_GEN, -1L) ?: -1L
                aux.execute {
                    val json = runCatching { Mobile.logs(after) }.getOrDefault("""{"next":$after,"entries":[]}""")
                    VpnControl.send(
                        reply,
                        VpnControl.LOGS,
                        payload = json,
                        logsGen = logsGen,
                        serviceInstanceId = serviceInstanceId,
                    )
                }
            }
            VpnControl.CLEAR_LOGS -> {
                val logsGen = message.data?.getLong(VpnControl.LOGS_GEN, -1L) ?: -1L
                aux.execute {
                    val ok = runCatching { Mobile.clearLogs() }.isSuccess
                    if (reply != null) {
                        VpnControl.send(
                            reply,
                            VpnControl.CLEAR_LOGS_DONE,
                            flags = if (ok) 1 else 0,
                            logsGen = logsGen,
                            serviceInstanceId = serviceInstanceId,
                        )
                    }
                }
            }
            VpnControl.TEST_ROUTES -> {
                val data = message.data
                val reqId = data?.getLong(VpnControl.REQUEST_ID, 0L) ?: 0L
                val requestedProfileId = data?.getString(VpnControl.PROFILE_ID).orEmpty()
                val requestedProfileRev = data?.getLong(VpnControl.PROFILE_REVISION, -1L) ?: -1L
                val requestedSessionId = data?.getLong(VpnControl.SESSION_ID, 0L) ?: 0L
                val meta = synchronized(statusLock) { currentMeta }
                val mismatch = !meta.running || meta.appliedSessionId <= 0L ||
                    (requestedProfileId.isNotEmpty() && requestedProfileId != meta.appliedProfileId) ||
                    (requestedProfileRev >= 0L && requestedProfileRev != meta.appliedProfileRevision) ||
                    (requestedSessionId > 0L && requestedSessionId != meta.appliedSessionId)
                if (mismatch) {
                    sendTestDone(reply, requestedProfileId, requestedProfileRev, requestedSessionId, reqId)
                } else {
                    enqueueProbe(
                        ProbeRequest(
                            requestId = reqId,
                            profileId = meta.appliedProfileId,
                            profileRevision = meta.appliedProfileRevision,
                            sessionId = meta.appliedSessionId,
                            generation = meta.generation,
                            reply = reply,
                        )
                    )
                }
            }
            VpnControl.APPLY_PREFS -> {
                val epoch = disconnectEpoch.get()
                val data = message.data
                val reqId = data?.getLong(VpnControl.REQUEST_ID, 0L)?.takeIf { it > 0L } ?: nextOperationId()
                val reqPrefRev = data?.getLong(VpnControl.PREF_REVISION, -1L) ?: -1L
                worker.execute {
                    if (!destroyed.get() && epoch == disconnectEpoch.get()) {
                        handleApplyPreferences(reqId, reqPrefRev, epoch)
                    }
                }
            }
            VpnControl.SWITCH_PROFILE, VpnControl.RETRY -> {
                val data = message.data
                val profileId = data?.getString(VpnControl.PROFILE_ID).orEmpty()
                val profileRev = data?.getLong(VpnControl.PROFILE_REVISION, -1L) ?: -1L
                val reqId = data?.getLong(VpnControl.REQUEST_ID, 0L)?.takeIf { it > 0L } ?: nextOperationId()
                val isRetry = message.what == VpnControl.RETRY
                val epoch = disconnectEpoch.get()
                val startId = latestStartId
                synchronized(switchLock) {
                    // Coalesce queued switches to the newest accepted request without scheduling
                    // a separate supersession task that could overwrite a newer terminal result.
                    pendingSwitch = PendingSwitch(profileId, profileRev, reqId, epoch, isRetry, startId)
                }
                worker.execute { drainPendingSwitch() }
            }
            VpnControl.UPDATE_POLL -> sendUpdateStatus(reply, updates.status())
            VpnControl.UPDATE_CHECK, VpnControl.UPDATE_DOWNLOAD -> if (reply != null) {
                val what = message.what
                val flags = message.arg1
                // Capture tunnel routing requirement at acceptance time (including pending connects).
                val acceptedMeta = synchronized(statusLock) { currentMeta }
                val tunneled = (flags and VpnControl.UPDATE_VIA_TUNNEL) != 0 ||
                    acceptedMeta.running || acceptedMeta.blocked ||
                    acceptedMeta.phase == VpnControl.PHASE_CONNECTING ||
                    acceptedMeta.phase == VpnControl.PHASE_SWITCHING ||
                    pendingConnectCount.get() > 0
                val automatic = (flags and VpnControl.UPDATE_AUTOMATIC) != 0
                worker.execute {
                    if (!destroyed.get()) {
                        val status = if (what == VpnControl.UPDATE_CHECK) updates.check(tunneled, automatic)
                        else updates.download(tunneled)
                        sendUpdateStatus(reply, status)
                    }
                }
            }
            VpnControl.UPDATE_INSTALL -> if (reply != null) {
                val artifact = message.data?.getString(VpnControl.PAYLOAD).orEmpty()
                installer.execute {
                    if (!destroyed.get()) installUpdate(artifact, reply)
                }
            }
        }
        true
    })

    private inner class DefaultNetworkCallback(
        private val generation: Long,
        private val epoch: Long,
        initialPhysical: Network?,
        snapshot: AndroidNetworkSnapshot,
    ) : ConnectivityManager.NetworkCallback() {
        private val changes = DefaultNetworkChanges(initialPhysical?.networkHandle, snapshot)
        private var properties: LinkProperties? = null

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            onWorker {
                val handle = network.networkHandle
                val sameNetwork = changes.physical == handle
                val isVpn = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                if (!changes.onCapabilities(handle, isVpn)) return@onWorker
                if (!sameNetwork) {
                    properties = null
                } else {
                    properties?.let { update(network, it) }
                }
            }
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            onWorker {
                if (network.networkHandle == changes.physical) {
                    properties = linkProperties
                    update(network, linkProperties)
                }
            }
        }

        override fun onLost(network: Network) {
            onWorker {
                if (changes.onLost(network.networkHandle)) {
                    properties = null
                    update(null, null)
                }
            }
        }

        private fun update(network: Network?, linkProperties: LinkProperties?) {
            val snapshot = connectivity.networkSnapshot(network, linkProperties)
            val reset = changes.update(snapshot) ?: return
            networkState = snapshot.json
            // Keep physical network state fresh while blocked so recovery uses the active network.
            if (!running) return
            if (reset) Mobile.networkChanged() else Mobile.refreshNetwork()
            val status = JSONObject(Mobile.status())
            if (!status.optBoolean("running")) {
                reportTunnelFailure(
                    status,
                    "Pipe could not restart on the new network",
                    latestStartId,
                    generation,
                    nextOperationId(),
                    epoch,
                    "network",
                )
            } else {
                appliedSessionId = status.optLong("sessionId", appliedSessionId)
                val goError = status.optString("lastError")
                synchronized(statusLock) {
                    if (goError.isNotEmpty()) {
                        serviceLastError = sanitizeError(goError, "Could not refresh the VPN network")
                        serviceLastErrorOpId = 0L
                    } else if (serviceLastErrorOpId == 0L) {
                        serviceLastError = ""
                    }
                }
                publishFromWorker(status.toString(), epoch)
            }
        }

        private fun onWorker(update: () -> Unit) {
            worker.execute {
                if (!destroyed.get() && (running || blocked) && ownsSession(generation) && epoch == disconnectEpoch.get()) {
                    update()
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        connectivity = getSystemService(ConnectivityManager::class.java)
        updates = updateManager ?: Mobile.newUpdates(File(noBackupFilesDir, "updates").absolutePath, updateAbi())
            .also { updateManager = it }
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "Pipe VPN", NotificationManager.IMPORTANCE_LOW)
        )
    }

    // Exported strictly with BIND_VPN_SERVICE permission; Messenger handler verifies sendingUid == myUid().
    override fun onBind(intent: Intent): IBinder? {
        if (intent.action != VpnControl.BIND) return super.onBind(intent)
        return messenger.binder
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: VpnControl.CONNECT
        if (action == VpnControl.DISCONNECT) {
            val disconnectFlags = intent?.getIntExtra(VpnControl.DISCONNECT_FLAGS, 0) ?: 0
            val disconnectProfileId = intent?.getStringExtra(VpnControl.PROFILE_ID).orEmpty()
            val allowReleaseBlockedGuard = (disconnectFlags and VpnControl.FLAG_ALLOW_RELEASE_BLOCKED_GUARD) != 0
            val requireAppliedMatch = (disconnectFlags and VpnControl.FLAG_REQUIRE_APPLIED_MATCH) != 0
            synchronized(lifecycleLock) {
                latestStartId = startId
                val cmdSeq = ++commandSeq
                if (allowReleaseBlockedGuard && !requireAppliedMatch) {
                    val epoch = disconnectEpoch.incrementAndGet()
                    minConnectSeq.updateAndGet { maxOf(it, cmdSeq) }
                    synchronized(switchLock) {
                        if (pendingSwitch?.let { it.epoch < epoch } == true) pendingSwitch = null
                    }
                    worker.execute {
                        if (!destroyed.get()) handleDisconnect(startId, epoch)
                    }
                } else {
                    val acceptedEpoch = disconnectEpoch.get()
                    worker.execute {
                        if (!destroyed.get()) {
                            handleConditionalDisconnect(
                                startId = startId,
                                acceptedEpoch = acceptedEpoch,
                                cmdSeq = cmdSeq,
                                disconnectFlags = disconnectFlags,
                                profileId = disconnectProfileId,
                            )
                        }
                    }
                }
            }
            return START_NOT_STICKY
        }

        if (!foreground) {
            try {
                val notification = notification("Connecting")
                if (Build.VERSION.SDK_INT >= 34) {
                    startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
                } else {
                    startForeground(NOTIFICATION_ID, notification)
                }
                foreground = true
            } catch (_: Exception) {
                val epoch = synchronized(lifecycleLock) {
                    latestStartId = startId
                    disconnectEpoch.get()
                }
                val opId = nextOperationId()
                val snap = synchronized(statusLock) {
                    snapshotSeq++
                    StatusSnapshot(
                        phase = VpnControl.PHASE_OFF,
                        lastOpId = opId,
                        lastOpKind = "connect",
                        lastOpSuccess = false,
                        lastError = "Android could not start the VPN service",
                        lastErrorOpId = opId,
                        serviceInstanceId = serviceInstanceId,
                        epoch = epoch,
                        seq = snapshotSeq,
                    ).also { currentMeta = it }
                }
                publishSnapshot(
                    snap,
                    JSONObject().put("running", false).put("blocked", false)
                        .put("lastError", snap.lastError).toString(),
                )
                stopServiceStart(startId, epoch)
                return START_NOT_STICKY
            }
        }

        // Serialize every CONNECT intention on worker; synchronize acceptance with onRevoke().
        synchronized(lifecycleLock) {
            latestStartId = startId
            val cmdSeq = ++commandSeq
            val epoch = disconnectEpoch.get()
            val opId = nextOperationId()
            pendingConnectCount.incrementAndGet()
            worker.execute {
                try {
                    val allowed = !destroyed.get() && (epoch == disconnectEpoch.get() || cmdSeq > minConnectSeq.get())
                    if (allowed) {
                        handleConnect(startId, opId, disconnectEpoch.get())
                    }
                } finally {
                    pendingConnectCount.decrementAndGet()
                }
            }
        }
        return START_STICKY
    }

    private fun handleConnect(startId: Int, opId: Long, epoch: Long) {
        if (running || blocked) {
            // Deduplicate redundant CONNECT commands cleanly without rebuilding or stranding in CONNECTING.
            val current = runCatching { Mobile.status() }.getOrDefault(JSONObject().put("running", running).put("blocked", blocked).toString())
            publishFromWorker(current, epoch)
            drainPendingSwitch()
            return
        }
        try {
            val profile = ProfileStore(this).read().current
                ?: throw IllegalStateException("Import a server profile first")
            connecting = true
            switching = false
            targetProfileId = profile.id
            targetProfileRevision = profile.revision
            activeOperationId = opId
            serviceLastError = ""
            serviceLastErrorOpId = 0L
            publishFromWorker(Mobile.status(), epoch)
            val profileCdn = profileHasCdn(profile.link)
            val prefs = VpnPreferences.read(this).withAvailableTier(profileCdn)
            startVPN(profile, profileCdn, prefs.copy(relay = profile.relay.enabledCode), opId, epoch, opKind = "connect")
            if (epoch == disconnectEpoch.get() && !destroyed.get()) {
                reconcileAfterHandover(opId, epoch)
                drainPendingSwitch()
            }
        } catch (error: Exception) {
            connecting = false
            targetProfileId = ""
            targetProfileRevision = -1L
            if (epoch != disconnectEpoch.get() || destroyed.get()) return
            val message = sanitizeError((error as? IllegalStateException)?.message, "VPN could not start")
            // Preserve a newer valid switch intention queued while initial CONNECT failed.
            val queued = synchronized(switchLock) {
                pendingSwitch?.takeIf { it.epoch == epoch }.also {
                    if (it != null) pendingSwitch = null
                }
            }
            if (queued != null) {
                if (blocked) {
                    executeSwitchOrRetry(queued)
                } else {
                    connectFromPendingSwitch(queued)
                }
                drainPendingSwitch()
                return
            }
            stopVPN(sessionGeneration, forceLocalReset = true)
            publishStopped(message, startId, opId, epoch, opKind = "connect", opSuccess = false)
            stopServiceStart(startId, epoch)
        }
    }

    private fun connectFromPendingSwitch(req: PendingSwitch) {
        if (destroyed.get() || req.epoch != disconnectEpoch.get()) return
        val opKind = if (req.isRetry) "retry" else "switch"
        try {
            val profiles = ProfileStore(this).read()
            val target = (
                if (req.profileId.isNotEmpty()) profiles.findIncludingStaged(req.profileId)
                else profiles.current
                ) ?: throw IllegalStateException("Profile not found")
            if (req.profileRevision >= 0L && target.revision != req.profileRevision) {
                throw IllegalStateException("Selected profile changed. Try again.")
            }
            connecting = true
            switching = false
            targetProfileId = target.id
            targetProfileRevision = target.revision
            activeOperationId = req.requestId
            serviceLastError = ""
            serviceLastErrorOpId = 0L
            publishFromWorker(Mobile.status(), req.epoch)
            val profileCdn = profileHasCdn(target.link)
            val prefs = VpnPreferences.read(this).withAvailableTier(profileCdn)
            startVPN(target, profileCdn, prefs.copy(relay = target.relay.enabledCode), req.requestId, req.epoch, opKind = opKind)
            if (req.epoch == disconnectEpoch.get() && !destroyed.get()) {
                reconcileAfterHandover(req.requestId, req.epoch)
            }
        } catch (error: Exception) {
            connecting = false
            targetProfileId = ""
            targetProfileRevision = -1L
            if (req.epoch != disconnectEpoch.get() || destroyed.get()) return
            stopVPN(sessionGeneration, forceLocalReset = true)
            val message = sanitizeError((error as? IllegalStateException)?.message, "VPN could not start")
            publishStopped(message, req.startId, req.requestId, req.epoch, opKind = opKind, opSuccess = false)
            stopServiceStart(req.startId, req.epoch)
        }
    }

    private fun startVPN(
        profile: SavedProfile,
        profileCdn: Boolean,
        prefs: VpnPreferences,
        opId: Long,
        epoch: Long,
        opKind: String,
    ) {
        check(prepare(this) == null) { "Android VPN consent is required" }
        if (destroyed.get() || epoch != disconnectEpoch.get()) {
            stopVPN(sessionGeneration, forceLocalReset = true, clearBeforeEpoch = epoch)
            return
        }
        activeService?.let { previous -> previous.stopVPN(previous.sessionGeneration, forceLocalReset = true) }
        val generation = ++nextGeneration
        sessionGeneration = generation
        activeService = this
        val physical = connectivity.activeNetwork?.takeIf {
            connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
        }
        val snapshot = connectivity.networkSnapshot(physical)
        networkState = snapshot.json
        Mobile.start(profile.link, prefs.forEngine(this), this)
        if (destroyed.get() || epoch != disconnectEpoch.get()) {
            stopVPN(generation, forceLocalReset = true, clearBeforeEpoch = epoch)
            return
        }
        val goStatus = JSONObject(Mobile.status())
        hasCdn = profileCdn
        applied = prefs.copy(
            mode = goStatus.optString("mode", prefs.mode),
            tier = goStatus.optString("tierPreference", prefs.tier),
        )
        appliedProfileId = profile.id
        appliedProfileRevision = profile.revision
        appliedProfileLink = profile.link
        appliedSessionId = goStatus.optLong("sessionId", 0L)
        ackedPrefRevision = prefs.prefRevision
        ackedRulesRevision = prefs.rulesRevision
        stagedPrefRevision = -1L
        ackedIpv6 = prefs.ipv6
        ackedMode = applied!!.mode
        ackedTier = applied!!.tier
        targetProfileId = ""
        targetProfileRevision = -1L
        activeOperationId = opId
        lastOpId = opId
        lastOpKind = opKind
        lastOpSuccess = true
        lastOpStaged = false
        serviceLastError = ""
        serviceLastErrorOpId = 0L
        connecting = false
        switching = false
        blocked = false
        running = true
        val callback = DefaultNetworkCallback(generation, epoch, physical, snapshot)
        connectivity.registerDefaultNetworkCallback(callback, main)
        networkCallback = callback
        publishFromWorker(goStatus.toString(), epoch)
    }

    private fun drainPendingSwitch() {
        while (!destroyed.get()) {
            val req = synchronized(switchLock) {
                pendingSwitch.also { pendingSwitch = null }
            } ?: return
            if (req.epoch != disconnectEpoch.get()) return
            if (!running && !blocked) {
                switching = false
                targetProfileId = ""
                targetProfileRevision = -1L
                val opKind = if (req.isRetry) "retry" else "switch"
                lastOpId = req.requestId
                lastOpKind = opKind
                lastOpSuccess = false
                lastOpStaged = false
                serviceLastError = "VPN is not running"
                serviceLastErrorOpId = req.requestId
                publishFromWorker(
                    JSONObject().put("running", false).put("blocked", false)
                        .put("lastError", serviceLastError).toString(),
                    req.epoch,
                )
                return
            }
            executeSwitchOrRetry(req)
        }
    }

    private fun executeSwitchOrRetry(req: PendingSwitch) {
        val generation = sessionGeneration
        if (!ownsSession(generation) || req.epoch != disconnectEpoch.get() || destroyed.get()) return
        val wasBlocked = blocked && !running
        val opKind = if (req.isRetry) "retry" else "switch"
        activeOperationId = req.requestId
        targetProfileId = req.profileId
        targetProfileRevision = req.profileRevision
        switching = true
        try {
            val profiles = ProfileStore(this).read()
            val target = if (req.profileId.isNotEmpty()) {
                profiles.findIncludingStaged(req.profileId)
            } else {
                profiles.current
            } ?: throw IllegalStateException("Profile not found")
            if (req.profileRevision >= 0L && target.revision != req.profileRevision) {
                throw IllegalStateException("Selected profile changed. Try again.")
            }
            val savedPrefs = VpnPreferences.read(this)
            // Deduplicate identical running target without rebuilding the engine.
            if (!wasBlocked && running && appliedProfileId == target.id &&
                appliedProfileRevision == target.revision &&
                savedPrefs.prefRevision == ackedPrefRevision
            ) {
                switching = false
                targetProfileId = ""
                targetProfileRevision = -1L
                lastOpId = req.requestId
                lastOpKind = opKind
                lastOpSuccess = true
                lastOpStaged = false
                serviceLastError = ""
                serviceLastErrorOpId = 0L
                publishFromWorker(Mobile.status(), req.epoch)
                return
            }

            targetProfileId = target.id
            targetProfileRevision = target.revision
            publishFromWorker(Mobile.status(), req.epoch)

            val targetCdn = profileHasCdn(target.link)
            val nextPrefs = savedPrefs.withAvailableTier(targetCdn).copy(relay = target.relay.enabledCode)
            Mobile.switchProfile(target.link, nextPrefs.forEngine(this))
            if (req.epoch != disconnectEpoch.get() || destroyed.get()) return

            val goStatus = JSONObject(Mobile.status())
            hasCdn = targetCdn
            applied = nextPrefs.copy(
                mode = goStatus.optString("mode", nextPrefs.mode),
                tier = goStatus.optString("tierPreference", nextPrefs.tier),
            )
            appliedProfileId = target.id
            appliedProfileRevision = target.revision
            appliedProfileLink = target.link
            appliedSessionId = goStatus.optLong("sessionId", 0L)
            ackedPrefRevision = nextPrefs.prefRevision
            ackedRulesRevision = nextPrefs.rulesRevision
            stagedPrefRevision = -1L
            ackedIpv6 = nextPrefs.ipv6
            ackedMode = applied!!.mode
            ackedTier = applied!!.tier
            lastOpId = req.requestId
            lastOpKind = opKind
            lastOpSuccess = true
            lastOpStaged = false
            serviceLastError = ""
            serviceLastErrorOpId = 0L
            switching = false
            connecting = false
            blocked = false
            running = true
            targetProfileId = ""
            targetProfileRevision = -1L
            publishFromWorker(goStatus.toString(), req.epoch)
            reconcileAfterHandover(req.requestId, req.epoch)
        } catch (error: Exception) {
            switching = false
            targetProfileId = ""
            targetProfileRevision = -1L
            if (req.epoch != disconnectEpoch.get() || destroyed.get()) return
            val fallback = if (wasBlocked) "Could not recover the VPN" else "Could not switch profile"
            val message = sanitizeError(error.message, fallback)
            val status = JSONObject(Mobile.status())
            if (status.optBoolean("running")) {
                appliedSessionId = status.optLong("sessionId", appliedSessionId)
                lastOpId = req.requestId
                lastOpKind = opKind
                lastOpSuccess = false
                lastOpStaged = false
                serviceLastError = message
                serviceLastErrorOpId = req.requestId
                publishFromWorker(status.toString(), req.epoch)
            } else {
                reportTunnelFailure(status, message, req.startId, generation, req.requestId, req.epoch, opKind)
            }
        }
    }

    // Reconcile relay or preference edits that landed on disk during an in-flight handover.
    private fun reconcileAfterHandover(opId: Long, epoch: Long) {
        if (!running || destroyed.get() || epoch != disconnectEpoch.get()) return
        val latestProfile = runCatching {
            ProfileStore(this).read().findIncludingStaged(appliedProfileId)
        }.getOrNull()
        val latestPrefs = runCatching { VpnPreferences.read(this) }.getOrNull()
        val relayChanged = latestProfile != null && latestProfile.link == appliedProfileLink &&
            latestProfile.revision > appliedProfileRevision
        val prefsChanged = latestPrefs != null && latestPrefs.prefRevision > ackedPrefRevision
        if (relayChanged || prefsChanged) {
            handleApplyPreferences(opId, latestPrefs?.prefRevision ?: ackedPrefRevision, epoch, updateTerminalOp = false)
        }
    }

    private fun enqueueProbe(req: ProbeRequest) {
        var superseded: ProbeRequest? = null
        synchronized(probeLock) {
            superseded = queuedProbe
            queuedProbe = req
            if (probeScheduled) {
                // Keep only the latest queued probe.
            } else {
                probeScheduled = true
                prober.execute { runQueuedProbes() }
            }
        }
        superseded?.let {
            sendTestDone(it.reply, it.profileId, it.profileRevision, it.sessionId, it.requestId)
        }
    }

    private fun runQueuedProbes() {
        while (true) {
            val req = synchronized(probeLock) {
                val next = queuedProbe
                queuedProbe = null
                if (next == null) {
                    probeScheduled = false
                    return
                }
                next
            }
            try {
                val meta = synchronized(statusLock) { currentMeta }
                if (!destroyed.get() && meta.running && meta.generation == req.generation &&
                    meta.appliedProfileId == req.profileId &&
                    meta.appliedProfileRevision == req.profileRevision &&
                    meta.appliedSessionId == req.sessionId && req.sessionId > 0L
                ) {
                    // Bind the route probe directly to the expected Go session under b.mu.
                    Mobile.testRoutesFor(req.sessionId)
                }
            } catch (_: Exception) {
                // Latency is optional.
            }
            sendTestDone(req.reply, req.profileId, req.profileRevision, req.sessionId, req.requestId)
        }
    }

    private fun sendTestDone(
        reply: Messenger?,
        profileId: String,
        profileRevision: Long,
        sessionId: Long,
        requestId: Long,
    ) {
        if (reply == null) return
        VpnControl.send(
            reply,
            VpnControl.TEST_DONE,
            profileId = profileId.takeIf { it.isNotEmpty() },
            profileRevision = profileRevision,
            sessionId = sessionId,
            requestId = requestId,
        )
    }

    private fun handleApplyPreferences(
        reqId: Long,
        reqPrefRev: Long,
        epoch: Long,
        updateTerminalOp: Boolean = true,
    ) {
        val generation = sessionGeneration
        if (destroyed.get() || epoch != disconnectEpoch.get()) return
        if (!running || !ownsSession(generation) || applied == null) {
            // Never hang the UI waiting 15s when BLOCKED or OFF: acknowledge as staged.
            if (reqPrefRev >= 0L) stagedPrefRevision = maxOf(stagedPrefRevision, reqPrefRev)
            if (updateTerminalOp) {
                activeOperationId = reqId
                lastOpId = reqId
                lastOpKind = "prefs"
                lastOpSuccess = true
                lastOpStaged = true
                serviceLastError = if (blocked) serviceLastError else ""
                if (!blocked) serviceLastErrorOpId = 0L
            }
            val current = runCatching { Mobile.status() }
                .getOrDefault(JSONObject().put("running", false).put("blocked", blocked).toString())
            publishFromWorker(current, epoch)
            return
        }

        var current = applied!!
        if (updateTerminalOp) activeOperationId = reqId
        try {
            val profiles = ProfileStore(this).read()
            val profile = if (appliedProfileId.isNotEmpty()) profiles.findIncludingStaged(appliedProfileId) else profiles.current
            val relay = profile?.takeIf { it.link == appliedProfileLink }?.relay?.enabledCode ?: current.relay
            val savedPrefs = VpnPreferences.read(this)
            val next = savedPrefs.withAvailableTier(hasCdn).copy(relay = relay)
            val needsRebuild = next.ipv6 != current.ipv6 || next.perApp != current.perApp ||
                next.packages != current.packages || next.rules != current.rules ||
                next.logLevel != current.logLevel || next.relay != current.relay

            if (needsRebuild) {
                // Pass next (including mode and tier) in a single atomic Go rebuild.
                Mobile.applyPreferences(next.forEngine(this))
                val goStatus = JSONObject(Mobile.status())
                current = next.copy(
                    mode = goStatus.optString("mode", next.mode),
                    tier = goStatus.optString("tierPreference", next.tier),
                )
                applied = current
                appliedSessionId = goStatus.optLong("sessionId", appliedSessionId)
            } else {
                if (next.mode != current.mode) {
                    Mobile.setMode(next.mode)
                    val goStatus = JSONObject(Mobile.status())
                    current = current.copy(mode = goStatus.optString("mode", next.mode))
                    applied = current
                    appliedSessionId = goStatus.optLong("sessionId", appliedSessionId)
                    ackedMode = current.mode
                }
                if (next.tier != current.tier) {
                    Mobile.setTier(next.tier)
                    val goStatus = JSONObject(Mobile.status())
                    current = current.copy(tier = goStatus.optString("tierPreference", next.tier))
                    applied = current
                    ackedTier = current.tier
                }
                applied = current.copy(
                    prefRevision = next.prefRevision,
                    rulesRevision = next.rulesRevision,
                )
            }

            // Acknowledge strictly the snapshot revision actually read from disk and applied.
            ackedPrefRevision = next.prefRevision
            ackedRulesRevision = next.rulesRevision
            stagedPrefRevision = -1L
            ackedIpv6 = current.ipv6
            ackedMode = current.mode
            ackedTier = current.tier
            if (profile != null && profile.link == appliedProfileLink) {
                appliedProfileRevision = profile.revision
            }
            if (reqPrefRev >= 0L && reqPrefRev > next.prefRevision) {
                if (updateTerminalOp) {
                    lastOpId = reqId
                    lastOpKind = "prefs"
                    lastOpSuccess = false
                    lastOpStaged = false
                    serviceLastError = "Saved settings changed or could not be read. Please retry."
                    serviceLastErrorOpId = reqId
                } else {
                    serviceLastError = "Saved settings changed or could not be read. Please retry."
                    serviceLastErrorOpId = 0L
                }
                publishFromWorker(Mobile.status(), epoch)
                return
            }
            if (updateTerminalOp) {
                lastOpId = reqId
                lastOpKind = "prefs"
                lastOpSuccess = true
                lastOpStaged = false
            }
            serviceLastError = ""
            serviceLastErrorOpId = 0L
            publishFromWorker(Mobile.status(), epoch)
        } catch (_: Exception) {
            if (epoch != disconnectEpoch.get() || destroyed.get()) return
            val status = JSONObject(Mobile.status())
            if (status.optBoolean("running")) {
                appliedSessionId = status.optLong("sessionId", appliedSessionId)
                // Keep acked* aligned with the actual engine state (e.g., mode changed before tier failed).
                ackedIpv6 = applied?.ipv6 ?: ackedIpv6
                ackedMode = status.optString("mode", applied?.mode ?: ackedMode)
                ackedTier = status.optString("tierPreference", applied?.tier ?: ackedTier)
                if (updateTerminalOp) {
                    lastOpId = reqId
                    lastOpKind = "prefs"
                    lastOpSuccess = false
                    lastOpStaged = false
                    serviceLastError = "Could not apply VPN settings"
                    serviceLastErrorOpId = reqId
                } else {
                    serviceLastError = "Could not apply updated VPN settings"
                    serviceLastErrorOpId = 0L
                }
                publishFromWorker(status.toString(), epoch)
            } else {
                reportTunnelFailure(status, "Could not apply VPN settings", latestStartId, generation, reqId, epoch, "prefs")
            }
        }
    }

    private fun reportTunnelFailure(
        status: JSONObject,
        error: String,
        startId: Int,
        generation: Long,
        opId: Long,
        epoch: Long,
        opKind: String,
    ) {
        if (epoch != disconnectEpoch.get() || destroyed.get()) return
        if (status.optBoolean("blocked")) {
            blocked = true
            running = false
            connecting = false
            switching = false
            appliedSessionId = 0L
            targetProfileId = ""
            targetProfileRevision = -1L
            activeOperationId = opId
            lastOpId = opId
            lastOpKind = opKind
            lastOpSuccess = false
            lastOpStaged = false
            serviceLastError = error
            serviceLastErrorOpId = opId
            publishFromWorker(status.toString(), epoch)
        } else {
            stopVPN(generation, forceLocalReset = true)
            publishStopped(error, startId, opId, epoch, opKind = opKind, opSuccess = false)
            stopServiceStart(startId, epoch)
        }
    }

    private fun sendUpdateStatus(reply: Messenger?, status: String) {
        if (destroyed.get() || !VpnControl.send(reply, VpnControl.UPDATE_STATUS, payload = status)) return
        val snapshot = JSONObject(status)
        if (snapshot.optString("state") == "available" && snapshot.optBoolean("verifying")) {
            waitForStagedUpdate(reply)
        }
    }

    private fun waitForStagedUpdate(reply: Messenger?) {
        main.postDelayed({
            if (!destroyed.get()) {
                val status = updates.status()
                if (JSONObject(status).optBoolean("verifying")) waitForStagedUpdate(reply)
                else VpnControl.send(reply, VpnControl.UPDATE_STATUS, payload = status)
            }
        }, 750)
    }

    private fun installUpdate(artifact: String, reply: Messenger) {
        val error = try {
            val path = updates.artifact(artifact)
            val version = JSONObject(updates.status()).optString("version")
            submitVerifiedApk(this, File(path), version, updateAbi())
            return
        } catch (error: UpdateInstallException) {
            error.message ?: "Android could not prepare the update."
        } catch (_: Exception) {
            "Android could not prepare the verified update."
        }
        VpnControl.send(reply, VpnControl.UPDATE_INSTALL_ERROR, payload = error)
    }

    override fun openTun(optionsJSON: String): Int {
        check(!destroyed.get())
        val options = JSONObject(optionsJSON)
        val builder = Builder()
            .setSession("Pipe")
            .setMtu(options.getInt("mtu"))
            .setBlocking(false)
            .setConfigureIntent(openActivity())
        options.getJSONArray("addresses").strings().forEach { value ->
            builder.addAddress(value.substringBeforeLast('/'), value.substringAfterLast('/').toInt())
        }
        options.getJSONArray("routes").strings().forEach { value ->
            builder.addRoute(value.substringBeforeLast('/'), value.substringAfterLast('/').toInt())
        }
        options.getJSONArray("dns").strings().forEach { builder.addDnsServer(it) }
        val selected = options.optJSONArray("packages")?.strings().orEmpty().toSet() - packageName
        if (options.getString("perApp") == "only") {
            var allowed = 0
            for (app in selected) {
                try {
                    builder.addAllowedApplication(app)
                    allowed++
                } catch (_: PackageManager.NameNotFoundException) {
                    // A saved app may have been uninstalled.
                }
            }
            check(allowed > 0) { "No selected apps are installed" }
        } else {
            builder.addDisallowedApplication(packageName)
            if (options.getString("perApp") == "bypass") {
                for (app in selected) {
                    try {
                        builder.addDisallowedApplication(app)
                    } catch (_: PackageManager.NameNotFoundException) {
                        // A saved app may have been uninstalled.
                    }
                }
            }
        }
        return builder.establish()?.detachFd() ?: error("Android could not establish the VPN")
    }

    override fun protect(fd: Int): Boolean = super.protect(fd)

    override fun networkState(): String = networkState

    override fun onStatus(statusJSON: String) {
        if (destroyed.get()) return
        val parsed = runCatching { JSONObject(statusJSON) }.getOrNull()
        val goRunning = parsed?.optBoolean("running") == true
        val goError = parsed?.optString("lastError")
        val snap = synchronized(statusLock) {
            if (!running && !blocked) return
            val clearNetworkError = running && goRunning && goError == "" &&
                serviceLastErrorOpId == 0L && serviceLastError.isNotEmpty()
            if (clearNetworkError) {
                serviceLastError = ""
            }
            snapshotSeq++
            currentMeta.copy(
                lastError = if (clearNetworkError) "" else currentMeta.lastError,
                seq = snapshotSeq,
            ).also { currentMeta = it }
        }
        publishSnapshot(snap, statusJSON)
    }

    override fun onRevoke() {
        synchronized(lifecycleLock) {
            val epoch = disconnectEpoch.incrementAndGet()
            minConnectSeq.updateAndGet { maxOf(it, commandSeq) }
            val capturedStartId = latestStartId
            synchronized(switchLock) {
                if (pendingSwitch?.let { it.epoch < epoch } == true) pendingSwitch = null
            }
            worker.execute {
                if (!destroyed.get()) handleRevoke(epoch, capturedStartId)
            }
        }
    }

    override fun onDestroy() {
        destroyed.set(true)
        synchronized(lifecycleLock) {
            val epoch = disconnectEpoch.incrementAndGet()
            minConnectSeq.updateAndGet { maxOf(it, commandSeq) }
            synchronized(switchLock) {
                if (pendingSwitch?.let { it.epoch < epoch } == true) pendingSwitch = null
            }
            worker.execute { stopVPN(sessionGeneration, forceLocalReset = true, clearBeforeEpoch = epoch) }
        }
        super.onDestroy()
    }

    private fun ownsSession(generation: Long): Boolean =
        generation != 0L && generation == sessionGeneration && activeService === this

    private fun stopVPN(
        generation: Long,
        forceLocalReset: Boolean = false,
        clearBeforeEpoch: Long? = null,
    ) {
        val owns = generation != 0L && ownsSession(generation)
        if (forceLocalReset || owns || (generation == 0L && activeService === this)) {
            running = false
            blocked = false
            connecting = false
            switching = false
            if (clearBeforeEpoch != null) {
                synchronized(switchLock) {
                    if (pendingSwitch?.let { it.epoch < clearBeforeEpoch } == true) {
                        pendingSwitch = null
                    }
                }
            }
            networkCallback?.let { callback ->
                runCatching { connectivity.unregisterNetworkCallback(callback) }
            }
            networkCallback = null
            networkState = "{}"
            applied = null
            appliedProfileLink = null
            appliedProfileId = ""
            appliedProfileRevision = -1L
            appliedSessionId = 0L
            targetProfileId = ""
            targetProfileRevision = -1L
            ackedPrefRevision = 0L
            ackedRulesRevision = 0L
            stagedPrefRevision = -1L
            ackedMode = ""
            ackedTier = ""
        }
        // Restrict only the process-wide Mobile.stop() and active ownership clear.
        if (owns || (generation == 0L && activeService === this)) {
            if (owns) Mobile.stop()
            if (activeService === this) {
                activeService = null
                sessionGeneration = 0L
            }
        }
    }

    private fun handleConditionalDisconnect(
        startId: Int,
        acceptedEpoch: Long,
        cmdSeq: Long,
        disconnectFlags: Int,
        profileId: String,
    ) {
        if (acceptedEpoch != disconnectEpoch.get()) return
        val allowReleaseBlockedGuard = (disconnectFlags and VpnControl.FLAG_ALLOW_RELEASE_BLOCKED_GUARD) != 0
        val requireAppliedMatch = (disconnectFlags and VpnControl.FLAG_REQUIRE_APPLIED_MATCH) != 0
        if (blocked && !allowReleaseBlockedGuard) {
            // Preserve the blocking guard and publish authoritative BLOCKED state immediately.
            val current = runCatching { Mobile.status() }
                .getOrDefault(JSONObject().put("running", false).put("blocked", true).toString())
            publishFromWorker(current, disconnectEpoch.get())
            return
        }
        if (requireAppliedMatch && appliedProfileId != profileId && targetProfileId != profileId) {
            // Do not disconnect an unrelated active profile.
            return
        }
        val epoch = synchronized(lifecycleLock) {
            if (acceptedEpoch != disconnectEpoch.get()) return@synchronized -1L
            val next = disconnectEpoch.incrementAndGet()
            minConnectSeq.updateAndGet { maxOf(it, cmdSeq) }
            synchronized(switchLock) {
                if (pendingSwitch?.let { it.epoch < next } == true) pendingSwitch = null
            }
            next
        }
        if (epoch < 0L) return
        handleDisconnect(startId, epoch)
    }

    private fun handleDisconnect(startId: Int, epoch: Long) {
        serviceLastError = ""
        serviceLastErrorOpId = 0L
        stopVPN(sessionGeneration, forceLocalReset = true, clearBeforeEpoch = epoch)
        publishStopped("", startId, 0L, epoch, opKind = "disconnect", opSuccess = true)
        stopServiceStart(startId, epoch)
    }

    private fun handleRevoke(epoch: Long, capturedStartId: Int) {
        serviceLastError = ""
        serviceLastErrorOpId = 0L
        stopVPN(sessionGeneration, forceLocalReset = true, clearBeforeEpoch = epoch)
        publishStopped("", capturedStartId, 0L, epoch, opKind = "revoke", opSuccess = true)
        if (capturedStartId > 0) {
            stopServiceStart(capturedStartId, epoch)
        }
    }

    private fun stopServiceStart(startId: Int, epoch: Long) {
        main.post {
            if (!destroyed.get() && epoch == disconnectEpoch.get() &&
                startId == latestStartId && pendingConnectCount.get() == 0
            ) {
                if (foreground) stopForeground(STOP_FOREGROUND_REMOVE)
                foreground = false
                stopSelfResult(startId)
            }
        }
    }

    private fun publishStopped(
        error: String,
        startId: Int?,
        opId: Long,
        epoch: Long,
        opKind: String,
        opSuccess: Boolean,
    ) {
        running = false
        blocked = false
        connecting = false
        switching = false
        targetProfileId = ""
        targetProfileRevision = -1L
        appliedProfileId = ""
        appliedProfileRevision = -1L
        appliedSessionId = 0L
        serviceLastError = error
        serviceLastErrorOpId = if (error.isNotEmpty()) opId else 0L
        activeOperationId = opId
        lastOpId = opId
        lastOpKind = opKind
        lastOpSuccess = opSuccess
        lastOpStaged = false
        publishFromWorker(
            JSONObject().put("running", false).put("blocked", false)
                .put("lastError", error).toString(),
            epoch,
        )
    }

    private fun captureMetaLocked(epoch: Long, modeOverride: String = ""): StatusSnapshot {
        val phase = when {
            switching && (running || blocked) -> VpnControl.PHASE_SWITCHING
            connecting && !running && !blocked -> VpnControl.PHASE_CONNECTING
            blocked -> VpnControl.PHASE_BLOCKED
            running && (modeOverride.ifEmpty { ackedMode }) == "direct" -> VpnControl.PHASE_DIRECT
            running -> VpnControl.PHASE_CONNECTED
            else -> VpnControl.PHASE_OFF
        }
        snapshotSeq++
        return StatusSnapshot(
            phase = phase,
            running = running,
            blocked = blocked,
            appliedProfileId = if (running || blocked) appliedProfileId else "",
            appliedProfileRevision = if (running || blocked) appliedProfileRevision else -1L,
            appliedSessionId = if (running) appliedSessionId else 0L,
            targetProfileId = if (phase == VpnControl.PHASE_SWITCHING || phase == VpnControl.PHASE_CONNECTING) targetProfileId else "",
            targetProfileRevision = if (phase == VpnControl.PHASE_SWITCHING || phase == VpnControl.PHASE_CONNECTING) targetProfileRevision else -1L,
            operationId = activeOperationId,
            lastOpId = lastOpId,
            lastOpKind = lastOpKind,
            lastOpSuccess = lastOpSuccess,
            lastOpStaged = lastOpStaged,
            lastError = serviceLastError,
            lastErrorOpId = serviceLastErrorOpId,
            ackedPrefRevision = ackedPrefRevision,
            ackedRulesRevision = ackedRulesRevision,
            stagedPrefRevision = stagedPrefRevision,
            ackedIpv6 = ackedIpv6,
            ackedMode = ackedMode,
            ackedTier = ackedTier,
            serviceInstanceId = serviceInstanceId,
            epoch = epoch,
            generation = sessionGeneration,
            seq = snapshotSeq,
        ).also { currentMeta = it }
    }

    private fun publishFromWorker(json: String, epoch: Long) {
        val mode = runCatching { JSONObject(json).optString("mode") }.getOrDefault("")
        val snap = synchronized(statusLock) { captureMetaLocked(epoch, mode) }
        publishSnapshot(snap, json)
    }

    private fun enrichStatus(raw: JSONObject, snap: StatusSnapshot): JSONObject {
        val status = JSONObject(raw.toString())
        val isRunning = status.optBoolean("running") && snap.running
        val isBlocked = (status.optBoolean("blocked") || snap.blocked) && !isRunning
        val mode = status.optString("mode").ifEmpty { snap.ackedMode }
        val phase = when {
            snap.phase == VpnControl.PHASE_SWITCHING && (isRunning || isBlocked) -> VpnControl.PHASE_SWITCHING
            snap.phase == VpnControl.PHASE_CONNECTING && !isRunning && !isBlocked -> VpnControl.PHASE_CONNECTING
            isBlocked -> VpnControl.PHASE_BLOCKED
            isRunning && mode == "direct" -> VpnControl.PHASE_DIRECT
            isRunning -> VpnControl.PHASE_CONNECTED
            else -> VpnControl.PHASE_OFF
        }
        val goError = status.optString("lastError")
        val effectiveError = snap.lastError.ifEmpty { goError }
        val effectiveErrorOpId = when {
            snap.lastError.isNotEmpty() -> snap.lastErrorOpId
            goError.isNotEmpty() -> snap.operationId
            else -> 0L
        }
        val connectedSinceMs = if (isRunning) status.optLong("connectedSince", 0L) else 0L
        val measuredAtMs = if (isRunning) parseIsoMillis(status.optString("measurementAt")) else 0L
        val measuredProfileId = if (measuredAtMs > 0L && snap.appliedProfileId.isNotEmpty()) snap.appliedProfileId else ""
        val usingRelay = status.optString("relayState") == "via"

        return status
            .put("running", isRunning)
            .put("blocked", isBlocked)
            .put("phase", phase)
            .put("appliedProfileId", if (isRunning || isBlocked) snap.appliedProfileId else "")
            .put("appliedProfileRevision", if (isRunning || isBlocked) snap.appliedProfileRevision else -1L)
            .put("appliedSessionId", if (isRunning) snap.appliedSessionId else 0L)
            .put("targetProfileId", snap.targetProfileId)
            .put("targetProfileRevision", snap.targetProfileRevision)
            .put("operationId", snap.operationId)
            .put("lastOpId", snap.lastOpId)
            .put("lastOpKind", snap.lastOpKind)
            .put("lastOpSuccess", snap.lastOpSuccess)
            .put("lastOpStaged", snap.lastOpStaged)
            .put("lastError", effectiveError)
            .put("lastErrorOpId", effectiveErrorOpId)
            .put("ackedPrefRevision", snap.ackedPrefRevision)
            .put("ackedRulesRevision", snap.ackedRulesRevision)
            .put("stagedPrefRevision", snap.stagedPrefRevision)
            .put("ackedIpv6", snap.ackedIpv6)
            .put("ackedMode", snap.ackedMode)
            .put("ackedTier", snap.ackedTier)
            .put("serviceInstanceId", snap.serviceInstanceId)
            .put("statusEpoch", snap.epoch)
            .put("statusSeq", snap.seq)
            .put("usingRelay", usingRelay)
            .put("connectedSinceMs", connectedSinceMs)
            .put("measuredAtMs", measuredAtMs)
            .put("measuredProfileId", measuredProfileId)
    }

    private fun publishSnapshot(snap: StatusSnapshot, json: String) {
        main.post {
            if (destroyed.get()) return@post
            if (snap.epoch < latestPublishedEpoch) return@post
            if (snap.epoch == latestPublishedEpoch && snap.seq < latestPublishedSeq) return@post
            val raw = runCatching { JSONObject(json) }.getOrNull() ?: return@post
            val rawSessionId = raw.optLong("sessionId", 0L)
            if (raw.optBoolean("running") && rawSessionId != 0L && snap.appliedSessionId != 0L &&
                rawSessionId != snap.appliedSessionId
            ) {
                return@post
            }
            latestPublishedEpoch = snap.epoch
            latestPublishedSeq = snap.seq
            val status = enrichStatus(raw, snap)
            val prevPhase = latestStatus.optString("phase")
            val phase = status.optString("phase")
            val changed = latestStatus.optBoolean("running") != status.optBoolean("running") ||
                latestStatus.optBoolean("blocked") != status.optBoolean("blocked") ||
                prevPhase != phase
            val tier = status.optString("tier")
            val tierChanged = latestStatus.optString("tier") != tier
            latestStatus = status
            if (changed) TileService.requestListeningState(this, ComponentName(this, PipeTileService::class.java))
            if (foreground && (changed || tierChanged)) {
                val text = when (phase) {
                    VpnControl.PHASE_CONNECTING -> "Connecting"
                    VpnControl.PHASE_SWITCHING -> "Switching…"
                    VpnControl.PHASE_BLOCKED -> "Traffic blocked"
                    VpnControl.PHASE_DIRECT -> "Direct · rules paused"
                    VpnControl.PHASE_CONNECTED -> "Connected · $tier"
                    else -> null
                }
                if (text != null) getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(text))
            }
            val encoded = status.toString()
            val iterator = subscribers.iterator()
            while (iterator.hasNext()) {
                if (!VpnControl.send(iterator.next(), VpnControl.STATUS, status = encoded)) iterator.remove()
            }
        }
    }

    private fun nextOperationId(): Long {
        while (true) {
            val next = operationSeq.incrementAndGet()
            if (next in 1L until VpnCoordinator.CLIENT_OP_BASE) return next
            operationSeq.set(0L)
        }
    }

    private fun sanitizeError(message: String?, fallback: String): String {
        val clean = message?.trim().orEmpty()
        if (clean.isEmpty() || hasCredentialUri(clean)) return fallback
        return clean
    }

    private fun parseIsoMillis(value: String): Long =
        if (value.isBlank()) 0L else runCatching { Instant.parse(value).toEpochMilli() }.getOrDefault(0L)

    private fun openActivity(): PendingIntent = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    private fun notification(text: String): Notification {
        val disconnect = PendingIntent.getService(
            this,
            1,
            VpnControl.disconnectIntent(this, flags = VpnControl.FLAG_ALLOW_RELEASE_BLOCKED_GUARD),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_pipe)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(openActivity())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, "Disconnect", disconnect).build())
            .build()
    }

    private fun JSONArray.strings(): List<String> = List(length()) { getString(it) }

    private companion object {
        const val CHANNEL = "pipe-vpn"
        const val NOTIFICATION_ID = 1
        // The Go tunnel is process-wide, including across service recreation.
        val worker = Executors.newSingleThreadExecutor { task -> Thread(task, "Pipe VPN") }
        val aux = Executors.newSingleThreadExecutor { task -> Thread(task, "Pipe logs").apply { isDaemon = true } }
        val prober = Executors.newSingleThreadExecutor { task -> Thread(task, "Pipe probe").apply { isDaemon = true } }
        val installer = Executors.newSingleThreadExecutor { task -> Thread(task, "Pipe installer").apply { isDaemon = true } }
        var nextGeneration = 0L
        var activeService: PipeVpnService? = null
        // Preserve a verified download while the activity visits Android's installer settings.
        var updateManager: Updates? = null
    }
}
