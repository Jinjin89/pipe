// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Messenger
import android.os.SystemClock
import mobile.Mobile
import org.json.JSONObject
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

/**
 * Process-scoped coordinator in the UI process that owns:
 * - the single serialized IO executor (never shut down on Activity destruction),
 * - the reference-counted live Messenger binding to [PipeVpnService],
 * - ordered STATUS reconciliation and connection-generation authority tracking,
 * - staged replacement transactions, preference/rule/relay/IPv6 persistence + IPC dispatch,
 * - rebind revision reconciliation, and process-owned operation timeout deadlines.
 */
internal object VpnCoordinator {
    const val CLIENT_OP_BASE = 1L shl 60
    private const val UNBIND_GRACE_MS = 2_000L
    private const val IPV6_TIMEOUT_MS = 15_000L
    private const val TEST_TIMEOUT_MS = 20_000L
    private const val LOCAL_CONNECT_TIMEOUT_MS = 12_000L

    private val ACTIVE_OR_BUSY_PHASES = setOf(
        VpnControl.PHASE_CONNECTING,
        VpnControl.PHASE_SWITCHING,
        VpnControl.PHASE_CONNECTED,
        VpnControl.PHASE_DIRECT,
        VpnControl.PHASE_BLOCKED,
    )

    data class PendingSwitchOp(
        val requestId: Long,
        val targetId: String,
        val targetRevision: Long,
        val replacingId: String = "",
        val replacingRevision: Long = -1L,
        val rollbackStagedId: String = "",
        val rollbackStagedRevision: Long = -1L,
        val isRetry: Boolean = false,
        var dispatched: Boolean = false,
    )

    data class PendingIpv6Op(
        val requestId: Long,
        val targetPrefRevision: Long,
        val previousValue: Boolean,
        val targetValue: Boolean,
        val deadlineMs: Long,
        var dispatched: Boolean = false,
        var dispatchedConnGen: Long = -1L,
        var timedOut: Boolean = false,
    )

    data class PendingPrefsOp(
        val requestId: Long,
        val targetPrefRevision: Long,
        var dispatched: Boolean = false,
        var dispatchedConnGen: Long = -1L,
    )

    data class PendingTestOp(
        val requestId: Long,
        val profileId: String,
        val profileRevision: Long,
        val sessionId: Long,
        val deadlineMs: Long,
    )

    sealed class DeleteOutcome {
        data object Deleted : DeleteOutcome()
        data class NeedsConfirmation(val isBlocked: Boolean, val isActive: Boolean) : DeleteOutcome()
        data class Failed(val message: String) : DeleteOutcome()
    }

    sealed class ReplaceUnreadableOutcome {
        data object Replaced : ReplaceUnreadableOutcome()
        data class NeedsConfirmation(val isBlocked: Boolean, val isActive: Boolean) : ReplaceUnreadableOutcome()
        data class Conflict(val message: String) : ReplaceUnreadableOutcome()
        data class Failed(val message: String) : ReplaceUnreadableOutcome()
    }

    private val lock = Any()
    private val main = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor { task ->
        Thread(task, "Pipe coordinator IO").apply { isDaemon = true }
    }
    private val requestSeq = AtomicLong(CLIENT_OP_BASE + ((System.currentTimeMillis() and 0x0FFF_FFFFL) shl 20))
    private val logsGenSeq = AtomicLong(1L)
    private val statusListeners = CopyOnWriteArraySet<(JSONObject) -> Unit>()
    private val stateListeners = CopyOnWriteArraySet<() -> Unit>()

    @Volatile var logsListener: ((what: Int, payload: String?, serviceId: String, gen: Long, ok: Boolean) -> Unit)? = null
    @Volatile var updateListener: ((what: Int, payload: String) -> Unit)? = null
    @Volatile var onBindingReady: (() -> Unit)? = null
    @Volatile var onBinderLost: (() -> Unit)? = null

    private var appContext: Context? = null
    private var clientCount = 0
    private var inFlightIoOps = 0
    private var bound = false
    private var unbindScheduled = false
    private var service: Messenger? = null
    private var activeReplyMessenger: Messenger? = null
    private var connectionGen = 0L
    private var reconciledConnectionGen = -1L
    private var lastStatusEpoch = -1L
    private var lastStatusSeq = -1L
    private var pendingPrefsDispatch = false
    private var pendingSwitchDispatch: PendingSwitchOp? = null
    private var applyPending = false
    private val failedCommitRollbackTried = HashSet<String>()

    private var localConnectStartedAt = 0L
    private var localConnectMinEpoch = -1L
    private var localConnectMinSeq = -1L
    private var lastIpv6ErrorRev = -1L

    @Volatile var latestStatus: JSONObject = JSONObject().put("phase", VpnControl.PHASE_UNKNOWN)
        private set

    @Volatile var hasAuthoritativeStatus: Boolean = false
        private set

    @Volatile var serviceInstanceId: String = ""
        private set

    @Volatile var latestPrefs: VpnPreferences? = null
        private set

    @Volatile var localConnectPending: Boolean = false
        private set

    @Volatile var pendingSwitch: PendingSwitchOp? = null
        private set

    @Volatile var pendingIpv6: PendingIpv6Op? = null
        private set

    @Volatile var ipv6Submitting: Boolean = false
        private set

    private var ipv6SubmittingTarget: Boolean? = null

    @Volatile var failedTargetIpv6: Boolean? = null
        private set

    @Volatile var pendingPrefs: PendingPrefsOp? = null
        private set

    @Volatile var pendingTest: PendingTestOp? = null
        private set

    @Volatile var lastSwitchFailedProfileId: String = ""
        private set

    @Volatile var lastSwitchFailedMessage: String = ""
        private set

    @Volatile var lastPrefsError: String = ""
        private set

    @Volatile var lastPrefsErrorRev: Long = -1L
        private set

    @Volatile var ipv6Error: String = ""
        private set

    @Volatile var ipv6Uncertain: Boolean = false
        private set

    private fun hasActiveTransactionsLocked(): Boolean =
        inFlightIoOps > 0 ||
            pendingSwitch != null ||
            pendingSwitchDispatch != null ||
            pendingPrefs != null ||
            pendingPrefsDispatch ||
            pendingIpv6 != null ||
            ipv6Submitting ||
            pendingTest != null ||
            applyPending

    private fun scheduleUnbindIfIdleLocked() {
        if (clientCount == 0 && bound && !hasActiveTransactionsLocked()) {
            if (!unbindScheduled) {
                unbindScheduled = true
                main.postDelayed(unbindRunnable, UNBIND_GRACE_MS)
            }
        } else if (unbindScheduled) {
            unbindScheduled = false
            main.removeCallbacks(unbindRunnable)
        }
    }

    private fun runTrackedIo(block: () -> Unit) {
        synchronized(lock) {
            inFlightIoOps++
            if (unbindScheduled) {
                unbindScheduled = false
                main.removeCallbacks(unbindRunnable)
            }
        }
        io.execute {
            try {
                block()
            } finally {
                synchronized(lock) {
                    if (inFlightIoOps > 0) inFlightIoOps--
                    scheduleUnbindIfIdleLocked()
                }
            }
        }
    }

    private val unbindRunnable = object : Runnable {
        override fun run() {
            val (toUnbind, prevReply) = synchronized(lock) {
                unbindScheduled = false
                if (clientCount > 0 || !bound) return
                if (hasActiveTransactionsLocked()) {
                    return
                }
                bound = false
                connectionGen++
                val prevService = service
                val reply = activeReplyMessenger
                service = null
                activeReplyMessenger = null
                hasAuthoritativeStatus = false
                lastStatusEpoch = -1L
                lastStatusSeq = -1L
                reconciledConnectionGen = -1L
                latestStatus = JSONObject().put("phase", VpnControl.PHASE_UNKNOWN)
                prevService to reply
            }
            if (toUnbind != null) VpnControl.send(toUnbind, VpnControl.UNSUBSCRIBE, prevReply)
            val ctx = appContext
            if (ctx != null) runCatching { ctx.unbindService(connection) }
            onBinderLost?.invoke()
            notifyListeners(latestStatus)
        }
    }

    private val applyLaterRunnable = Runnable {
        val ctx = appContext ?: return@Runnable
        synchronized(lock) { applyPending = false }
        applyPreferences(ctx)
    }

    private val ipv6TimeoutRunnable: Runnable = object : Runnable {
        override fun run() {
            val op = synchronized(lock) {
                val current = pendingIpv6 ?: return
                if (SystemClock.elapsedRealtime() < current.deadlineMs) {
                    val remain = (current.deadlineMs - SystemClock.elapsedRealtime()).coerceAtLeast(50L)
                    main.postDelayed(this, remain)
                    return
                }
                current.timedOut = true
                ipv6Uncertain = true
                ipv6Error = "Still waiting for confirmation from the VPN"
                current
            }
            if (op.timedOut) notifyListeners(latestStatus)
        }
    }

    private val testTimeoutRunnable: Runnable = object : Runnable {
        override fun run() {
            val cleared = synchronized(lock) {
                val current = pendingTest ?: return
                if (SystemClock.elapsedRealtime() < current.deadlineMs) {
                    val remain = (current.deadlineMs - SystemClock.elapsedRealtime()).coerceAtLeast(50L)
                    main.postDelayed(this, remain)
                    return
                }
                pendingTest = null
                scheduleUnbindIfIdleLocked()
                true
            }
            if (cleared) notifyListeners(latestStatus)
        }
    }

    private val localConnectTimeoutRunnable: Runnable = object : Runnable {
        override fun run() {
            val changed = synchronized(lock) {
                if (!localConnectPending) return
                if (SystemClock.elapsedRealtime() - localConnectStartedAt < LOCAL_CONNECT_TIMEOUT_MS) {
                    val remain = LOCAL_CONNECT_TIMEOUT_MS - (SystemClock.elapsedRealtime() - localConnectStartedAt)
                    main.postDelayed(this, remain.coerceAtLeast(50L))
                    return
                }
                localConnectPending = false
                true
            }
            if (changed) notifyListeners(latestStatus)
        }
    }

    private fun createBindingMessenger(bindingGen: Long): Messenger =
        Messenger(Handler(Looper.getMainLooper()) { message ->
            if (!synchronized(lock) { bindingGen == connectionGen }) return@Handler true
            when (message.what) {
                VpnControl.STATUS -> {
                    val raw = message.data.getString(VpnControl.STATUS_JSON) ?: return@Handler true
                    val ctx = appContext ?: return@Handler true
                    io.execute {
                        reconcileStatus(ctx, raw, ProfileRepository.get(ctx), bindingGen)
                    }
                }
                VpnControl.LOGS -> {
                    val data = message.data
                    val gen = data?.getLong(VpnControl.LOGS_GEN, -1L) ?: -1L
                    val serviceId = data?.getString(VpnControl.SERVICE_INSTANCE_ID).orEmpty()
                    val payload = data?.getString(VpnControl.PAYLOAD)
                    logsListener?.invoke(VpnControl.LOGS, payload, serviceId, gen, payload != null)
                }
                VpnControl.CLEAR_LOGS_DONE -> {
                    val data = message.data
                    val gen = data?.getLong(VpnControl.LOGS_GEN, -1L) ?: -1L
                    val serviceId = data?.getString(VpnControl.SERVICE_INSTANCE_ID).orEmpty()
                    val ok = message.arg1 == 1
                    logsListener?.invoke(VpnControl.CLEAR_LOGS_DONE, null, serviceId, gen, ok)
                }
                VpnControl.TEST_DONE -> {
                    val data = message.data
                    val reqId = data?.getLong(VpnControl.REQUEST_ID, 0L) ?: 0L
                    val pId = data?.getString(VpnControl.PROFILE_ID).orEmpty()
                    val pRev = data?.getLong(VpnControl.PROFILE_REVISION, -1L) ?: -1L
                    val sessionId = data?.getLong(VpnControl.SESSION_ID, 0L) ?: 0L
                    if (completeTest(reqId, pId, pRev, sessionId)) {
                        notifyListeners(latestStatus)
                    }
                }
                VpnControl.UPDATE_STATUS -> {
                    val payload = message.data.getString(VpnControl.PAYLOAD) ?: return@Handler true
                    updateListener?.invoke(VpnControl.UPDATE_STATUS, payload)
                }
                VpnControl.UPDATE_INSTALL_ERROR -> {
                    val payload = message.data.getString(VpnControl.PAYLOAD).orEmpty()
                    updateListener?.invoke(VpnControl.UPDATE_INSTALL_ERROR, payload)
                }
            }
            true
        })

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            val messenger = Messenger(binder)
            val snapshot: JSONObject
            val switchToSend: PendingSwitchOp?
            val replyMessenger: Messenger
            synchronized(lock) {
                service = messenger
                connectionGen++
                val newGen = connectionGen
                replyMessenger = createBindingMessenger(newGen)
                activeReplyMessenger = replyMessenger
                reconciledConnectionGen = -1L
                hasAuthoritativeStatus = false
                lastStatusEpoch = -1L
                lastStatusSeq = -1L
                snapshot = JSONObject().put("phase", VpnControl.PHASE_UNKNOWN)
                latestStatus = snapshot
                switchToSend = pendingSwitchDispatch ?: pendingSwitch?.takeIf { !it.dispatched }
                pendingSwitchDispatch = null
            }
            VpnControl.send(messenger, VpnControl.SUBSCRIBE, replyMessenger)
            if (switchToSend != null) dispatchSwitchOrRetry(switchToSend)
            // Do NOT call applyPreferences() before fresh authoritative STATUS arrives;
            // unresolved mutations are replayed inside reconcileStatus().
            onBindingReady?.invoke()
            notifyListeners(snapshot)
        }

        override fun onServiceDisconnected(name: ComponentName) {
            val snapshot = synchronized(lock) {
                service = null
                activeReplyMessenger = null
                connectionGen++
                reconciledConnectionGen = -1L
                hasAuthoritativeStatus = false
                lastStatusEpoch = -1L
                lastStatusSeq = -1L
                localConnectPending = false
                pendingTest = null
                pendingSwitchDispatch = null
                scheduleUnbindIfIdleLocked()
                JSONObject().put("phase", VpnControl.PHASE_UNKNOWN).also { latestStatus = it }
            }
            main.removeCallbacks(testTimeoutRunnable)
            main.removeCallbacks(localConnectTimeoutRunnable)
            onBinderLost?.invoke()
            notifyListeners(snapshot)
        }
    }

    fun attachClient(context: Context) {
        val ctx = context.applicationContext
        val needsBind: Boolean
        synchronized(lock) {
            appContext = ctx
            clientCount++
            if (unbindScheduled) {
                unbindScheduled = false
                main.removeCallbacks(unbindRunnable)
            }
            needsBind = !bound
            if (needsBind) {
                hasAuthoritativeStatus = false
                lastStatusEpoch = -1L
                lastStatusSeq = -1L
                reconciledConnectionGen = -1L
                latestStatus = JSONObject().put("phase", VpnControl.PHASE_UNKNOWN)
            }
        }
        if (needsBind) {
            val ok = runCatching {
                ctx.bindService(VpnControl.intent(ctx, VpnControl.BIND), connection, Context.BIND_AUTO_CREATE)
            }.getOrDefault(false)
            synchronized(lock) { bound = ok }
        }
    }

    fun detachClient() {
        synchronized(lock) {
            if (clientCount > 0) clientCount--
            scheduleUnbindIfIdleLocked()
        }
    }

    fun ensureBound(context: Context) {
        val ctx = context.applicationContext
        val needsBind = synchronized(lock) {
            appContext = ctx
            !bound
        }
        if (needsBind) {
            val ok = runCatching {
                ctx.bindService(VpnControl.intent(ctx, VpnControl.BIND), connection, Context.BIND_AUTO_CREATE)
            }.getOrDefault(false)
            synchronized(lock) { bound = ok }
        }
    }

    fun postIo(block: () -> Unit) {
        io.execute(block)
    }

    fun nextRequestId(): Long {
        while (true) {
            val next = requestSeq.incrementAndGet()
            if (next >= CLIENT_OP_BASE) return next
            requestSeq.compareAndSet(next, CLIENT_OP_BASE + 1L)
        }
    }

    fun nextLogsGen(): Long = logsGenSeq.incrementAndGet()

    fun addStatusListener(listener: (JSONObject) -> Unit) {
        statusListeners.add(listener)
    }

    fun removeStatusListener(listener: (JSONObject) -> Unit) {
        statusListeners.remove(listener)
    }

    fun addStateListener(listener: () -> Unit) {
        stateListeners.add(listener)
    }

    fun removeStateListener(listener: () -> Unit) {
        stateListeners.remove(listener)
    }

    private fun notifyListeners(status: JSONObject) {
        val dispatch = {
            statusListeners.forEach { it(status) }
            stateListeners.forEach { it() }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) dispatch()
        else main.post(dispatch)
    }

    fun sendLogsRequest(after: Long, logsGen: Long): Boolean {
        val (messenger, reply) = synchronized(lock) { service to activeReplyMessenger }
        if (messenger == null || reply == null) return false
        return VpnControl.send(messenger, VpnControl.LOGS_REQUEST, reply, after = after, logsGen = logsGen)
    }

    fun sendClearLogs(logsGen: Long): Boolean {
        val (messenger, reply) = synchronized(lock) { service to activeReplyMessenger }
        if (messenger == null || reply == null) return false
        return VpnControl.send(messenger, VpnControl.CLEAR_LOGS, reply, logsGen = logsGen)
    }

    fun sendUpdateMessage(what: Int, flags: Int = 0, payload: String? = null): Boolean {
        val (messenger, reply) = synchronized(lock) { service to activeReplyMessenger }
        if (messenger == null || reply == null) return false
        return VpnControl.send(messenger, what, reply, payload = payload, flags = flags)
    }

    fun currentPhase(): String {
        val explicit = latestStatus.optString("phase")
        if (localConnectPending && (explicit.isEmpty() || explicit == VpnControl.PHASE_OFF)) {
            return VpnControl.PHASE_CONNECTING
        }
        return explicit.ifEmpty { VpnControl.PHASE_UNKNOWN }
    }

    fun connectVpn(context: Context): Boolean {
        val ctx = context.applicationContext
        synchronized(lock) {
            appContext = ctx
            localConnectPending = true
            localConnectStartedAt = SystemClock.elapsedRealtime()
            localConnectMinEpoch = lastStatusEpoch
            localConnectMinSeq = lastStatusSeq
            lastSwitchFailedProfileId = ""
            lastSwitchFailedMessage = ""
            lastPrefsError = ""
            lastPrefsErrorRev = -1L
            ipv6Error = ""
            ipv6Uncertain = false
            failedTargetIpv6 = null
            lastIpv6ErrorRev = -1L
        }
        main.removeCallbacks(localConnectTimeoutRunnable)
        main.postDelayed(localConnectTimeoutRunnable, LOCAL_CONNECT_TIMEOUT_MS)
        notifyListeners(latestStatus)
        return try {
            ctx.startForegroundService(VpnControl.intent(ctx, VpnControl.CONNECT))
            true
        } catch (_: Exception) {
            synchronized(lock) {
                localConnectPending = false
                latestStatus = JSONObject()
                    .put("phase", VpnControl.PHASE_OFF)
                    .put("lastError", "Android could not start the VPN")
            }
            main.removeCallbacks(localConnectTimeoutRunnable)
            notifyListeners(latestStatus)
            false
        }
    }

    fun disconnectVpn(
        context: Context,
        allowReleaseBlockedGuard: Boolean = true,
        requireAppliedMatchProfileId: String = "",
    ) {
        val ctx = context.applicationContext
        var flags = 0
        if (allowReleaseBlockedGuard) flags = flags or VpnControl.FLAG_ALLOW_RELEASE_BLOCKED_GUARD
        if (requireAppliedMatchProfileId.isNotEmpty()) flags = flags or VpnControl.FLAG_REQUIRE_APPLIED_MATCH
        val isExplicitDisconnect = allowReleaseBlockedGuard && requireAppliedMatchProfileId.isEmpty()
        var abortOp: Pair<String, Long>? = null
        if (isExplicitDisconnect) {
            abortOp = synchronized(lock) {
                appContext = ctx
                localConnectPending = false
                val current = pendingSwitch
                pendingSwitch = null
                pendingSwitchDispatch = null
                lastSwitchFailedProfileId = ""
                lastSwitchFailedMessage = ""
                pendingIpv6 = null
                ipv6Submitting = false
                ipv6SubmittingTarget = null
                failedTargetIpv6 = null
                ipv6Error = ""
                ipv6Uncertain = false
                lastIpv6ErrorRev = -1L
                pendingPrefs = null
                pendingPrefsDispatch = false
                pendingTest = null
                applyPending = false
                scheduleUnbindIfIdleLocked()
                when {
                    current != null && current.replacingId.isNotEmpty() -> current.targetId to current.targetRevision
                    current != null && current.rollbackStagedId.isNotEmpty() ->
                        current.rollbackStagedId to current.rollbackStagedRevision
                    else -> null
                }
            }
            main.removeCallbacks(ipv6TimeoutRunnable)
            main.removeCallbacks(testTimeoutRunnable)
            main.removeCallbacks(localConnectTimeoutRunnable)
            main.removeCallbacks(applyLaterRunnable)
            if (abortOp != null) {
                val (stagedId, stagedRev) = abortOp
                runTrackedIo {
                    ProfileRepository.get(ctx).abortReplacement(stagedId, stagedRev)
                    synchronized(lock) { failedCommitRollbackTried.remove(stagedId) }
                }
            }
        }
        runCatching {
            ctx.startService(VpnControl.disconnectIntent(ctx, flags, requireAppliedMatchProfileId))
        }
        if (isExplicitDisconnect) notifyListeners(latestStatus)
    }

    fun beginSwitch(
        targetId: String,
        targetRevision: Long,
        isRetry: Boolean,
        replacingId: String = "",
        replacingRevision: Long = -1L,
        rollbackStagedId: String = "",
        rollbackStagedRevision: Long = -1L,
        clearFailure: Boolean = true,
    ): PendingSwitchOp = synchronized(lock) {
        val op = PendingSwitchOp(
            requestId = nextRequestId(),
            targetId = targetId,
            targetRevision = targetRevision,
            replacingId = replacingId,
            replacingRevision = replacingRevision,
            rollbackStagedId = rollbackStagedId,
            rollbackStagedRevision = rollbackStagedRevision,
            isRetry = isRetry,
        )
        pendingSwitch = op
        if (clearFailure) {
            lastSwitchFailedProfileId = ""
            lastSwitchFailedMessage = ""
        }
        main.removeCallbacks(unbindRunnable)
        op
    }

    private fun dispatchSwitchOrRetry(cmd: PendingSwitchOp) {
        val (messenger, reply) = synchronized(lock) { service to activeReplyMessenger }
        val sent = if (messenger == null || reply == null) {
            false
        } else if (cmd.isRetry) {
            VpnControl.retry(messenger, cmd.targetId, cmd.targetRevision, cmd.requestId, reply)
        } else {
            VpnControl.switchProfile(messenger, cmd.targetId, cmd.targetRevision, cmd.requestId, reply)
        }
        synchronized(lock) {
            pendingSwitch?.takeIf { it.requestId == cmd.requestId }?.dispatched = sent
            if (!sent) pendingSwitchDispatch = cmd
            else if (pendingSwitchDispatch?.requestId == cmd.requestId) pendingSwitchDispatch = null
        }
        if (!sent) appContext?.let(::ensureBound)
    }

    fun retryConnection(
        context: Context,
        explicitProfileId: String = "",
        explicitProfileRevision: Long = -1L,
        onError: ((String) -> Unit)? = null,
    ) {
        val ctx = context.applicationContext
        runTrackedIo {
            val repo = ProfileRepository.get(ctx)
            val profiles = (repo.readState() as? ProfileLoadState.Ok)?.profiles ?: run {
                onError?.let { cb -> main.post { cb("Saved profiles are unavailable") } }
                return@runTrackedIo
            }
            val target = when {
                explicitProfileId.isNotEmpty() -> profiles.findById(explicitProfileId)
                else -> {
                    val phase = latestStatus.optString("phase")
                    val appliedId = latestStatus.optString("appliedProfileId")
                    if (phase == VpnControl.PHASE_BLOCKED && appliedId.isNotEmpty()) {
                        profiles.findById(appliedId) ?: profiles.current
                    } else {
                        profiles.current ?: profiles.findById(appliedId)
                    }
                }
            } ?: run {
                onError?.let { cb -> main.post { cb("Profile not found") } }
                return@runTrackedIo
            }
            if (explicitProfileRevision >= 0L && target.revision != explicitProfileRevision) {
                onError?.let { cb -> main.post { cb("This profile changed. Try again.") } }
                return@runTrackedIo
            }
            val op = beginSwitch(target.id, target.revision, isRetry = true)
            dispatchSwitchOrRetry(op)
            notifyListeners(latestStatus)
        }
    }

    fun selectOrSwitchProfile(
        context: Context,
        profileId: String,
        onError: ((String) -> Unit)? = null,
    ) {
        val ctx = context.applicationContext
        runTrackedIo {
            val repo = ProfileRepository.get(ctx)
            val profiles = (repo.readState() as? ProfileLoadState.Ok)?.profiles ?: return@runTrackedIo
            val target = profiles.findById(profileId) ?: return@runTrackedIo
            val phase = currentPhase()
            val appliedId = latestStatus.optString("appliedProfileId")
            when (phase) {
                VpnControl.PHASE_UNKNOWN -> {
                    onError?.let { cb -> main.post { cb("Checking VPN status. Try again in a moment.") } }
                }
                VpnControl.PHASE_OFF -> {
                    if (target.id != profiles.selectedId) {
                        val res = repo.selectById(target.id)
                        if (res !is ProfileMutationResult.Success) {
                            onError?.let { cb -> main.post { cb("Could not select profile") } }
                        }
                    }
                }
                VpnControl.PHASE_BLOCKED -> {
                    val sel = repo.selectById(target.id)
                    if (sel !is ProfileMutationResult.Success) {
                        onError?.let { cb -> main.post { cb("Could not select profile") } }
                        return@runTrackedIo
                    }
                    // Always target the explicitly tapped (profile.id, profile.revision).
                    val op = beginSwitch(target.id, target.revision, isRetry = target.id == appliedId)
                    dispatchSwitchOrRetry(op)
                    notifyListeners(latestStatus)
                }
                VpnControl.PHASE_CONNECTING, VpnControl.PHASE_SWITCHING,
                VpnControl.PHASE_CONNECTED, VpnControl.PHASE_DIRECT, -> {
                    if (target.id == appliedId && target.id == profiles.selectedId &&
                        phase != VpnControl.PHASE_SWITCHING && phase != VpnControl.PHASE_CONNECTING
                    ) {
                        return@runTrackedIo
                    }
                    val sel = repo.selectById(target.id)
                    if (sel !is ProfileMutationResult.Success) {
                        onError?.let { cb -> main.post { cb("Could not select profile") } }
                        return@runTrackedIo
                    }
                    val op = beginSwitch(target.id, target.revision, isRetry = false)
                    dispatchSwitchOrRetry(op)
                    notifyListeners(latestStatus)
                }
            }
        }
    }

    /**
     * Stages replacement, registers [pendingSwitch], and dispatches SWITCH_PROFILE
     * as one serialized transaction on [io] so an in-flight STATUS reconciliation
     * can never delete a freshly staged candidate before dispatch.
     */
    fun replaceProfile(
        context: Context,
        targetId: String,
        targetRevision: Long,
        raw: String,
        onResult: (ProfileMutationResult, Boolean) -> Unit,
    ) {
        val ctx = context.applicationContext
        runTrackedIo {
            val repo = ProfileRepository.get(ctx)
            val phase = currentPhase()
            if (phase == VpnControl.PHASE_UNKNOWN) {
                main.post { onResult(ProfileMutationResult.Conflict("Checking VPN status. Try again in a moment."), false) }
                return@runTrackedIo
            }
            val appliedId = latestStatus.optString("appliedProfileId")
            val statusTargetId = latestStatus.optString("targetProfileId")
            val currentPending = pendingSwitch
            val activeTarget = phase in ACTIVE_OR_BUSY_PHASES && (
                targetId == appliedId ||
                    targetId == statusTargetId ||
                    targetId == currentPending?.targetId ||
                    targetId == currentPending?.replacingId
                )
            val res = if (activeTarget) {
                repo.stageReplacement(targetId, targetRevision, raw)
            } else {
                repo.replaceProfile(targetId, targetRevision, raw)
            }
            if (res is ProfileMutationResult.Success && activeTarget && res.changed && res.stagedProfile != null) {
                val staged = res.stagedProfile
                val op = beginSwitch(
                    targetId = staged.id,
                    targetRevision = staged.revision,
                    isRetry = false,
                    replacingId = targetId,
                    replacingRevision = targetRevision,
                )
                dispatchSwitchOrRetry(op)
                notifyListeners(latestStatus)
            }
            main.post { onResult(res, activeTarget) }
        }
    }

    fun replaceUnreadable(
        context: Context,
        raw: String,
        allowDisconnect: Boolean,
        allowReleaseBlockedGuard: Boolean,
        onResult: (ReplaceUnreadableOutcome) -> Unit,
    ) {
        val ctx = context.applicationContext
        runTrackedIo {
            val phase = currentPhase()
            if (phase == VpnControl.PHASE_UNKNOWN) {
                main.post { onResult(ReplaceUnreadableOutcome.Failed("Checking VPN status. Try again in a moment.")) }
                return@runTrackedIo
            }
            val isBlockedNow = phase == VpnControl.PHASE_BLOCKED
            val isActiveNow = phase in ACTIVE_OR_BUSY_PHASES
            if ((isBlockedNow && !allowReleaseBlockedGuard) || (isActiveNow && !allowDisconnect)) {
                main.post { onResult(ReplaceUnreadableOutcome.NeedsConfirmation(isBlockedNow, isActiveNow)) }
                return@runTrackedIo
            }
            when (val res = ProfileRepository.get(ctx).replaceUnreadable(raw)) {
                is ProfileMutationResult.Success -> {
                    if (isActiveNow || isBlockedNow) {
                        disconnectVpn(ctx, allowReleaseBlockedGuard = allowReleaseBlockedGuard)
                    }
                    main.post { onResult(ReplaceUnreadableOutcome.Replaced) }
                }
                is ProfileMutationResult.Conflict -> {
                    main.post { onResult(ReplaceUnreadableOutcome.Conflict(res.message)) }
                }
                else -> {
                    main.post { onResult(ReplaceUnreadableOutcome.Failed("Could not replace the unreadable profile store")) }
                }
            }
        }
    }

    fun deleteProfile(
        context: Context,
        profileId: String,
        expectedRevision: Long,
        allowDisconnect: Boolean,
        allowReleaseBlockedGuard: Boolean,
        onResult: (DeleteOutcome) -> Unit,
    ) {
        val ctx = context.applicationContext
        runTrackedIo {
            val repo = ProfileRepository.get(ctx)
            val state = repo.readState()
            val profiles = (state as? ProfileLoadState.Ok)?.profiles ?: run {
                main.post { onResult(DeleteOutcome.Failed("Could not read saved profiles")) }
                return@runTrackedIo
            }
            val target = profiles.findById(profileId) ?: run {
                main.post { onResult(DeleteOutcome.Failed("Profile no longer exists")) }
                return@runTrackedIo
            }
            if (target.revision != expectedRevision) {
                main.post { onResult(DeleteOutcome.Failed("This profile changed. Review before deleting.")) }
                return@runTrackedIo
            }
            val phase = currentPhase()
            if (phase == VpnControl.PHASE_UNKNOWN) {
                main.post { onResult(DeleteOutcome.Failed("Checking VPN status. Try again in a moment.")) }
                return@runTrackedIo
            }
            val appliedId = latestStatus.optString("appliedProfileId")
            val targetId = latestStatus.optString("targetProfileId")
            val pending = pendingSwitch
            val isTargeted = profileId == appliedId ||
                profileId == targetId ||
                profileId == pending?.targetId ||
                profileId == pending?.replacingId
            val willBeEmpty = profiles.entries.size <= 1
            val isBlockedNow = phase == VpnControl.PHASE_BLOCKED && (isTargeted || willBeEmpty)
            val isActiveNow = phase in ACTIVE_OR_BUSY_PHASES && !isBlockedNow && (isTargeted || willBeEmpty)
            if ((isBlockedNow && !allowReleaseBlockedGuard) || (isActiveNow && !allowDisconnect)) {
                main.post { onResult(DeleteOutcome.NeedsConfirmation(isBlockedNow, isActiveNow)) }
                return@runTrackedIo
            }
            when (val res = repo.deleteById(profileId, expectedRevision)) {
                is ProfileMutationResult.Success -> {
                    if (isBlockedNow || isActiveNow || (phase in ACTIVE_OR_BUSY_PHASES && res.profiles.entries.isEmpty())) {
                        val requireMatchId = if (isTargeted || res.profiles.entries.isNotEmpty()) profileId else ""
                        disconnectVpn(
                            ctx,
                            allowReleaseBlockedGuard = allowReleaseBlockedGuard,
                            requireAppliedMatchProfileId = requireMatchId,
                        )
                    }
                    main.post { onResult(DeleteOutcome.Deleted) }
                }
                is ProfileMutationResult.Conflict -> main.post { onResult(DeleteOutcome.Failed(res.message)) }
                ProfileMutationResult.NotFound -> main.post { onResult(DeleteOutcome.Failed("Profile no longer exists")) }
                else -> main.post { onResult(DeleteOutcome.Failed("Could not delete profile")) }
            }
        }
    }

    fun saveProfileAlias(
        context: Context,
        profileId: String,
        alias: String,
        expectedRevision: Long,
        expectedMetaRevision: Long,
        onResult: (SavedProfile?, String?) -> Unit,
    ) {
        val ctx = context.applicationContext
        runTrackedIo {
            val res = ProfileRepository.get(ctx).setAlias(profileId, alias, expectedRevision, expectedMetaRevision)
            main.post {
                when (res) {
                    is ProfileMutationResult.Success -> onResult(res.profiles.findById(profileId), null)
                    is ProfileMutationResult.Conflict -> onResult(null, res.message)
                    ProfileMutationResult.NotFound -> onResult(null, "Profile no longer exists")
                    else -> onResult(null, "Could not save display name")
                }
            }
        }
    }

    fun saveProfileRelay(
        context: Context,
        profileId: String,
        expectedLink: String,
        expectedRevision: Long,
        code: String,
        on: Boolean,
        onResult: (SavedProfile?, String?) -> Unit,
    ) {
        val cleanCode = code.trim()
        if (on && cleanCode.isEmpty()) {
            onResult(null, "Enter a relay IP, name, or code")
            return
        }
        val ctx = context.applicationContext
        runTrackedIo {
            if (cleanCode.isNotEmpty()) {
                if (isCredentialBearingRelay(expectedLink, cleanCode)) {
                    main.post { onResult(null, "Relay cannot contain links or credentials") }
                    return@runTrackedIo
                }
                val validationError = Mobile.validateRelay(expectedLink, cleanCode)
                if (validationError.isNotEmpty()) {
                    main.post { onResult(null, validationError) }
                    return@runTrackedIo
                }
            }
            val res = ProfileRepository.get(ctx).setRelay(profileId, expectedLink, ProfileRelay(cleanCode, on), expectedRevision)
            when (res) {
                is ProfileMutationResult.Success -> {
                    val updated = res.profiles.findById(profileId)
                    val appliedId = latestStatus.optString("appliedProfileId")
                    val statusTargetId = latestStatus.optString("targetProfileId")
                    val isRelevant = updated != null && (
                        updated.id == appliedId ||
                            updated.id == statusTargetId ||
                            updated.id == pendingSwitch?.targetId
                        )
                    // Permit explicit reapplication even when the saved relay string is unchanged.
                    if (isRelevant) {
                        when (currentPhase()) {
                            VpnControl.PHASE_CONNECTED, VpnControl.PHASE_DIRECT,
                            VpnControl.PHASE_CONNECTING, VpnControl.PHASE_SWITCHING, -> {
                                applyPreferencesNow(ctx)
                            }
                            VpnControl.PHASE_BLOCKED -> {
                                val op = beginSwitch(updated!!.id, updated.revision, isRetry = false)
                                dispatchSwitchOrRetry(op)
                                notifyListeners(latestStatus)
                            }
                        }
                    }
                    main.post { onResult(updated, null) }
                }
                is ProfileMutationResult.Conflict -> main.post { onResult(null, res.message) }
                ProfileMutationResult.NotFound -> main.post { onResult(null, "Profile no longer exists") }
                else -> main.post { onResult(null, "Could not save relay") }
            }
        }
    }

    fun updatePrefs(
        context: Context,
        debounce: Boolean = false,
        edit: (VpnPreferences) -> VpnPreferences,
        onComplete: ((Boolean) -> Unit)? = null,
    ) {
        val ctx = context.applicationContext
        synchronized(lock) { appContext = ctx }
        runTrackedIo {
            try {
                val updated = VpnPreferences.update(ctx, edit)
                latestPrefs = updated
                scheduleApplyPrefsLocked(ctx, debounce)
                notifyListeners(latestStatus)
                onComplete?.let { cb -> main.post { cb(true) } }
            } catch (_: Exception) {
                onComplete?.let { cb -> main.post { cb(false) } }
            }
        }
    }

    fun addRule(
        context: Context,
        rule: Rule,
        expectedRulesRevision: Long,
        onResult: (String?) -> Unit,
    ) {
        val ctx = context.applicationContext
        synchronized(lock) { appContext = ctx }
        runTrackedIo {
            when (val result = VpnPreferences.addRule(ctx, expectedRulesRevision, rule, RoutingView.MAX_RULES)) {
                is RuleEditResult.Success -> {
                    latestPrefs = result.prefs
                    scheduleApplyPrefsLocked(ctx, debounce = true)
                    notifyListeners(latestStatus)
                    main.post { onResult(null) }
                }
                is RuleEditResult.Conflict -> main.post { onResult(result.message) }
                is RuleEditResult.Error -> main.post { onResult("Could not save rule") }
            }
        }
    }

    fun editRule(
        context: Context,
        index: Int,
        expectedRule: Rule,
        expectedRulesRevision: Long,
        replacement: Rule,
        onResult: (String?) -> Unit,
    ) {
        val ctx = context.applicationContext
        synchronized(lock) { appContext = ctx }
        runTrackedIo {
            when (val result = VpnPreferences.editRuleInPlace(ctx, index, expectedRule, expectedRulesRevision, replacement)) {
                is RuleEditResult.Success -> {
                    latestPrefs = result.prefs
                    scheduleApplyPrefsLocked(ctx, debounce = true)
                    notifyListeners(latestStatus)
                    main.post { onResult(null) }
                }
                is RuleEditResult.Conflict -> main.post { onResult(result.message) }
                is RuleEditResult.Error -> main.post { onResult("Could not save rule") }
            }
        }
    }

    fun moveRule(
        context: Context,
        index: Int,
        delta: Int,
        expectedRule: Rule,
        expectedRulesRevision: Long,
        onError: ((String) -> Unit)? = null,
    ) {
        val ctx = context.applicationContext
        synchronized(lock) { appContext = ctx }
        runTrackedIo {
            when (val result = VpnPreferences.moveRule(ctx, index, delta, expectedRule, expectedRulesRevision)) {
                is RuleEditResult.Success -> {
                    latestPrefs = result.prefs
                    scheduleApplyPrefsLocked(ctx, debounce = true)
                    notifyListeners(latestStatus)
                }
                is RuleEditResult.Conflict -> {
                    runCatching { VpnPreferences.read(ctx) }.getOrNull()?.let { latestPrefs = it }
                    notifyListeners(latestStatus)
                    onError?.let { cb -> main.post { cb(result.message) } }
                }
                is RuleEditResult.Error -> onError?.let { cb -> main.post { cb("Could not move rule") } }
            }
        }
    }

    fun deleteRule(
        context: Context,
        index: Int,
        expectedRule: Rule,
        expectedRulesRevision: Long,
        onError: ((String) -> Unit)? = null,
    ) {
        val ctx = context.applicationContext
        synchronized(lock) { appContext = ctx }
        runTrackedIo {
            when (val result = VpnPreferences.deleteRule(ctx, index, expectedRule, expectedRulesRevision)) {
                is RuleEditResult.Success -> {
                    latestPrefs = result.prefs
                    scheduleApplyPrefsLocked(ctx, debounce = true)
                    notifyListeners(latestStatus)
                }
                is RuleEditResult.Conflict -> {
                    runCatching { VpnPreferences.read(ctx) }.getOrNull()?.let { latestPrefs = it }
                    notifyListeners(latestStatus)
                    onError?.let { cb -> main.post { cb(result.message) } }
                }
                is RuleEditResult.Error -> onError?.let { cb -> main.post { cb("Could not delete rule") } }
            }
        }
    }

    fun setIpv6(context: Context, enabled: Boolean, onError: ((String) -> Unit)? = null) {
        val ctx = context.applicationContext
        val currentOp: PendingIpv6Op?
        synchronized(lock) {
            appContext = ctx
            if (ipv6Submitting) return
            currentOp = pendingIpv6
            if (currentOp != null && !ipv6Uncertain) return
            ipv6Submitting = true
            ipv6SubmittingTarget = enabled
            main.removeCallbacks(unbindRunnable)
        }
        notifyListeners(latestStatus)
        runTrackedIo {
            val previous = runCatching { VpnPreferences.read(ctx) }.getOrNull()
            if (previous == null) {
                synchronized(lock) {
                    ipv6Submitting = false
                    ipv6SubmittingTarget = null
                    ipv6Error = "Could not save IPv6 setting"
                    failedTargetIpv6 = enabled
                    scheduleUnbindIfIdleLocked()
                }
                notifyListeners(latestStatus)
                onError?.let { cb -> main.post { cb("Could not save IPv6 setting") } }
                return@runTrackedIo
            }
            if (previous.ipv6 == enabled && !ipv6Uncertain && failedTargetIpv6 == null) {
                synchronized(lock) {
                    ipv6Submitting = false
                    ipv6SubmittingTarget = null
                    scheduleUnbindIfIdleLocked()
                }
                notifyListeners(latestStatus)
                return@runTrackedIo
            }
            try {
                val updated = VpnPreferences.update(ctx) { it.copy(ipv6 = enabled) }
                latestPrefs = updated
                val phase = currentPhase()
                if (phase in ACTIVE_OR_BUSY_PHASES || phase == VpnControl.PHASE_UNKNOWN) {
                    val priorValue = currentOp?.previousValue ?: previous.ipv6
                    val op = beginIpv6(updated.prefRevision, priorValue, enabled)
                    synchronized(lock) {
                        ipv6Submitting = false
                        ipv6SubmittingTarget = null
                    }
                    scheduleIpv6Timeout(op.deadlineMs)
                    if (phase in ACTIVE_OR_BUSY_PHASES) {
                        val sentGen = sendApplyPrefs(op.requestId, updated.prefRevision)
                        synchronized(lock) {
                            pendingIpv6?.takeIf { it.requestId == op.requestId }?.apply {
                                dispatched = sentGen >= 0L
                                dispatchedConnGen = sentGen
                            }
                            pendingPrefsDispatch = sentGen < 0L
                        }
                        if (sentGen < 0L) ensureBound(ctx)
                    } else {
                        synchronized(lock) { pendingPrefsDispatch = true }
                        ensureBound(ctx)
                    }
                } else {
                    synchronized(lock) {
                        ipv6Submitting = false
                        ipv6SubmittingTarget = null
                        pendingIpv6 = null
                        failedTargetIpv6 = null
                        ipv6Error = ""
                        ipv6Uncertain = false
                        lastIpv6ErrorRev = -1L
                        scheduleUnbindIfIdleLocked()
                    }
                    main.removeCallbacks(ipv6TimeoutRunnable)
                }
                notifyListeners(latestStatus)
            } catch (_: Exception) {
                synchronized(lock) {
                    ipv6Submitting = false
                    ipv6SubmittingTarget = null
                    ipv6Error = "Could not save IPv6 setting"
                    failedTargetIpv6 = enabled
                    scheduleUnbindIfIdleLocked()
                }
                notifyListeners(latestStatus)
                onError?.let { cb -> main.post { cb("Could not save IPv6 setting") } }
            }
        }
    }

    fun retryPrefs(context: Context, onError: ((String) -> Unit)? = null) {
        val ctx = context.applicationContext
        val retryTargetIpv6: Boolean?
        val uncertainOp: PendingIpv6Op?
        synchronized(lock) {
            appContext = ctx
            retryTargetIpv6 = failedTargetIpv6
            uncertainOp = pendingIpv6?.takeIf { ipv6Uncertain }
        }
        if (retryTargetIpv6 != null && uncertainOp == null) {
            // Retry the user's intended target IPv6 value, not the rolled-back disk value.
            setIpv6(ctx, retryTargetIpv6, onError)
            return
        }
        if (uncertainOp != null) {
            val op = beginIpv6(uncertainOp.targetPrefRevision, uncertainOp.previousValue, uncertainOp.targetValue)
            scheduleIpv6Timeout(op.deadlineMs)
            val sentGen = sendApplyPrefs(op.requestId, op.targetPrefRevision)
            synchronized(lock) {
                pendingIpv6?.takeIf { it.requestId == op.requestId }?.apply {
                    dispatched = sentGen >= 0L
                    dispatchedConnGen = sentGen
                }
                pendingPrefsDispatch = sentGen < 0L
            }
            if (sentGen < 0L) ensureBound(ctx)
            notifyListeners(latestStatus)
            return
        }
        applyPreferences(ctx)
        notifyListeners(latestStatus)
    }

    private fun scheduleApplyPrefsLocked(context: Context, debounce: Boolean) {
        main.removeCallbacks(applyLaterRunnable)
        val phase = currentPhase()
        synchronized(lock) { applyPending = false }
        if (phase in ACTIVE_OR_BUSY_PHASES) {
            if (debounce) {
                synchronized(lock) {
                    applyPending = true
                    main.removeCallbacks(unbindRunnable)
                }
                main.postDelayed(applyLaterRunnable, 500L)
            } else {
                applyPreferencesNow(context)
            }
        }
    }

    fun flushPendingPrefs(context: Context) {
        val ctx = context.applicationContext
        val shouldFlush = synchronized(lock) {
            if (!applyPending) return@synchronized false
            applyPending = false
            true
        }
        main.removeCallbacks(applyLaterRunnable)
        if (shouldFlush) applyPreferences(ctx)
    }

    fun applyPreferences(context: Context) {
        val ctx = context.applicationContext
        runTrackedIo {
            applyPreferencesNow(ctx)
        }
    }

    private fun applyPreferencesNow(context: Context) {
        val prefs = runCatching { VpnPreferences.read(context) }.getOrNull() ?: return
        latestPrefs = prefs
        val phase = currentPhase()
        if (phase !in ACTIVE_OR_BUSY_PHASES) return
        val opReqId: Long
        val isIpv6Op: Boolean
        synchronized(lock) {
            val ipv6Op = pendingIpv6
            val existingPrefsOp = pendingPrefs
            if (ipv6Op != null && ipv6Op.targetPrefRevision == prefs.prefRevision) {
                opReqId = ipv6Op.requestId
                isIpv6Op = true
            } else if (existingPrefsOp != null && existingPrefsOp.targetPrefRevision == prefs.prefRevision) {
                opReqId = existingPrefsOp.requestId
                isIpv6Op = false
            } else {
                opReqId = beginPrefs(prefs.prefRevision).requestId
                isIpv6Op = false
            }
        }
        val sentGen = sendApplyPrefs(opReqId, prefs.prefRevision)
        synchronized(lock) {
            if (isIpv6Op) {
                pendingIpv6?.takeIf { it.requestId == opReqId }?.apply {
                    dispatched = sentGen >= 0L
                    dispatchedConnGen = sentGen
                }
            } else {
                pendingPrefs?.takeIf { it.requestId == opReqId }?.apply {
                    dispatched = sentGen >= 0L
                    dispatchedConnGen = sentGen
                }
            }
            pendingPrefsDispatch = sentGen < 0L
        }
        if (sentGen < 0L) ensureBound(context)
        notifyListeners(latestStatus)
    }

    private fun sendApplyPrefs(requestId: Long, prefRevision: Long): Long {
        val (messenger, connGen) = synchronized(lock) { service to connectionGen }
        val sent = VpnControl.send(
            messenger,
            VpnControl.APPLY_PREFS,
            requestId = requestId,
            prefRevision = prefRevision,
        )
        return if (sent) connGen else -1L
    }

    private fun beginIpv6(targetPrefRevision: Long, previousValue: Boolean, targetValue: Boolean): PendingIpv6Op =
        synchronized(lock) {
            val op = PendingIpv6Op(
                requestId = nextRequestId(),
                targetPrefRevision = targetPrefRevision,
                previousValue = previousValue,
                targetValue = targetValue,
                deadlineMs = SystemClock.elapsedRealtime() + IPV6_TIMEOUT_MS,
            )
            pendingIpv6 = op
            failedTargetIpv6 = null
            ipv6Error = ""
            ipv6Uncertain = false
            lastIpv6ErrorRev = -1L
            op
        }

    private fun scheduleIpv6Timeout(deadlineMs: Long) {
        main.removeCallbacks(ipv6TimeoutRunnable)
        val delay = (deadlineMs - SystemClock.elapsedRealtime()).coerceAtLeast(50L)
        main.postDelayed(ipv6TimeoutRunnable, delay)
    }

    private fun beginPrefs(targetPrefRevision: Long): PendingPrefsOp = synchronized(lock) {
        val op = PendingPrefsOp(requestId = nextRequestId(), targetPrefRevision = targetPrefRevision)
        pendingPrefs = op
        lastPrefsError = ""
        lastPrefsErrorRev = -1L
        op
    }

    fun testRoutes(context: Context): Boolean {
        val ctx = context.applicationContext
        val status = latestStatus
        val phase = currentPhase()
        val sessionId = status.optLong("appliedSessionId", 0L)
        if (phase != VpnControl.PHASE_CONNECTED || pendingTest != null || sessionId <= 0L) return false
        val profileId = status.optString("appliedProfileId")
        val profileRev = status.optLong("appliedProfileRevision", -1L)
        val op = synchronized(lock) {
            appContext = ctx
            PendingTestOp(
                requestId = nextRequestId(),
                profileId = profileId,
                profileRevision = profileRev,
                sessionId = sessionId,
                deadlineMs = SystemClock.elapsedRealtime() + TEST_TIMEOUT_MS,
            ).also { pendingTest = it }
        }
        main.removeCallbacks(testTimeoutRunnable)
        main.postDelayed(testTimeoutRunnable, TEST_TIMEOUT_MS)
        val (messenger, reply) = synchronized(lock) { service to activeReplyMessenger }
        val sent = if (messenger != null && reply != null) {
            VpnControl.send(
                messenger,
                VpnControl.TEST_ROUTES,
                reply = reply,
                profileId = op.profileId.takeIf { it.isNotEmpty() },
                profileRevision = op.profileRevision,
                sessionId = op.sessionId,
                requestId = op.requestId,
            )
        } else {
            false
        }
        if (!sent) {
            clearTest(op.requestId)
        }
        notifyListeners(latestStatus)
        return sent
    }

    fun clearTest(requestId: Long = 0L) {
        val removed = synchronized(lock) {
            if (requestId == 0L || pendingTest?.requestId == requestId) {
                pendingTest = null
                scheduleUnbindIfIdleLocked()
                true
            } else {
                false
            }
        }
        if (removed) main.removeCallbacks(testTimeoutRunnable)
    }

    fun completeTest(
        requestId: Long,
        profileId: String,
        profileRevision: Long,
        sessionId: Long,
    ): Boolean {
        val ok = synchronized(lock) {
            val current = pendingTest ?: return@synchronized false
            if (requestId != current.requestId) return@synchronized false
            if (profileId.isNotEmpty() && current.profileId.isNotEmpty() && profileId != current.profileId) {
                return@synchronized false
            }
            if (profileRevision >= 0L && current.profileRevision >= 0L && profileRevision != current.profileRevision) {
                return@synchronized false
            }
            if (sessionId > 0L && current.sessionId > 0L && sessionId != current.sessionId) {
                return@synchronized false
            }
            pendingTest = null
            true
        }
        if (ok) main.removeCallbacks(testTimeoutRunnable)
        return ok
    }

    private data class StagedCommitRequest(
        val ownerRequestId: Long,
        val replacingId: String,
        val replacingExpectedRevision: Long,
        val stagedId: String,
        val stagedRevision: Long,
    )

    private data class Ipv6RollbackRequest(
        val targetPrefRev: Long,
        val previousValue: Boolean,
        val ackedPrefRev: Long,
        val ackedIpv6: Boolean,
    )

    private fun handleFailedStagedCommit(
        context: Context,
        repository: ProfileRepository,
        req: StagedCommitRequest,
        phase: String,
        appliedId: String,
        message: String,
    ) {
        synchronized(lock) {
            lastSwitchFailedProfileId = req.replacingId
            lastSwitchFailedMessage = message
        }
        if (appliedId != req.stagedId) {
            repository.abortReplacement(req.stagedId, req.stagedRevision)
            synchronized(lock) {
                failedCommitRollbackTried.remove(req.stagedId)
                if (req.ownerRequestId != 0L && pendingSwitch?.requestId == req.ownerRequestId) {
                    pendingSwitch = null
                }
            }
            return
        }
        val alreadyTried = synchronized(lock) { failedCommitRollbackTried.contains(req.stagedId) }
        val profiles = (repository.readState() as? ProfileLoadState.Ok)?.profiles
        val fallback = profiles?.findById(req.replacingId) ?: profiles?.current
        when {
            fallback != null && !alreadyTried -> {
                synchronized(lock) { failedCommitRollbackTried.add(req.stagedId) }
                val op = beginSwitch(
                    targetId = fallback.id,
                    targetRevision = fallback.revision,
                    isRetry = false,
                    rollbackStagedId = req.stagedId,
                    rollbackStagedRevision = req.stagedRevision,
                    clearFailure = false,
                )
                dispatchSwitchOrRetry(op)
            }
            fallback == null && phase != VpnControl.PHASE_BLOCKED && phase != VpnControl.PHASE_OFF -> {
                synchronized(lock) {
                    failedCommitRollbackTried.add(req.stagedId)
                    if (req.ownerRequestId != 0L && pendingSwitch?.requestId == req.ownerRequestId) {
                        pendingSwitch = null
                    }
                }
                disconnectVpn(
                    context,
                    allowReleaseBlockedGuard = false,
                    requireAppliedMatchProfileId = req.stagedId,
                )
            }
            else -> {
                // Keep staged entry visible so Home/service stay consistent and never release BLOCKED silently.
                synchronized(lock) {
                    failedCommitRollbackTried.add(req.stagedId)
                    if (req.ownerRequestId != 0L && pendingSwitch?.requestId == req.ownerRequestId) {
                        pendingSwitch = null
                    }
                }
            }
        }
    }

    fun reconcileStatus(
        context: Context,
        raw: String,
        repository: ProfileRepository,
        connGen: Long = -1L,
    ): JSONObject? {
        val status = runCatching { JSONObject(raw) }.getOrNull() ?: return null
        val phase = status.optString("phase").ifEmpty { VpnControl.PHASE_UNKNOWN }
        val instanceId = status.optString("serviceInstanceId")
        val statusEpoch = status.optLong("statusEpoch", -1L)
        val statusSeq = status.optLong("statusSeq", -1L)
        val appliedId = status.optString("appliedProfileId")
        val appliedRev = status.optLong("appliedProfileRevision", -1L)
        val targetId = status.optString("targetProfileId")
        val lastOpId = status.optLong("lastOpId", 0L)
        val lastOpKind = status.optString("lastOpKind")
        val lastOpSuccess = status.optBoolean("lastOpSuccess", false)
        val lastOpStaged = status.optBoolean("lastOpStaged", false)
        val lastError = status.optString("lastError")
        val ackedPrefRev = status.optLong("ackedPrefRevision", 0L)
        val ackedIpv6 = status.optBoolean("ackedIpv6", true)

        var commitStaged: StagedCommitRequest? = null
        var abortStaged: Pair<String, Long>? = null
        var rollbackSelectionTo: String? = null
        var rollbackIpv6: Ipv6RollbackRequest? = null
        var replayIpv6Op: PendingIpv6Op? = null
        var replayPrefsOp: PendingPrefsOp? = null
        var needRebindReconcile = false
        var cancelIpv6Timer = false
        var cancelTestTimer = false
        var cancelConnectTimer = false

        synchronized(lock) {
            if (connGen >= 0L && connGen != connectionGen) return null
            val restarted = instanceId.isNotEmpty() && serviceInstanceId.isNotEmpty() && instanceId != serviceInstanceId
            if (restarted) {
                pendingTest = null
                cancelTestTimer = true
                lastStatusEpoch = -1L
                lastStatusSeq = -1L
                reconciledConnectionGen = -1L
            }
            // Drop out-of-order STATUS snapshots for the current service instance.
            if (!restarted && statusEpoch >= 0L && statusSeq >= 0L) {
                if (statusEpoch < lastStatusEpoch) return null
                if (statusEpoch == lastStatusEpoch && statusSeq <= lastStatusSeq) return null
            }
            if (statusEpoch >= 0L) lastStatusEpoch = statusEpoch
            if (statusSeq >= 0L) lastStatusSeq = statusSeq
            if (instanceId.isNotEmpty()) serviceInstanceId = instanceId
            latestStatus = status
            hasAuthoritativeStatus = phase != VpnControl.PHASE_UNKNOWN

            if (localConnectPending) {
                val advanced = phase != VpnControl.PHASE_OFF && phase != VpnControl.PHASE_UNKNOWN
                val connectFailed = phase == VpnControl.PHASE_OFF &&
                    lastOpKind == "connect" && !lastOpSuccess &&
                    (statusEpoch > localConnectMinEpoch || statusSeq > localConnectMinSeq || restarted)
                val stoppedAfter = phase == VpnControl.PHASE_OFF &&
                    lastOpKind in setOf("disconnect", "revoke") &&
                    (statusEpoch > localConnectMinEpoch || restarted)
                if (advanced || connectFailed || stoppedAfter) {
                    localConnectPending = false
                    cancelConnectTimer = true
                }
            }

            // Expire resolved preference/IPv6 errors upon confirmed fresh connect/switch or newer ACK.
            if (phase == VpnControl.PHASE_CONNECTED || phase == VpnControl.PHASE_DIRECT) {
                if (lastPrefsErrorRev >= 0L && ackedPrefRev >= lastPrefsErrorRev) {
                    lastPrefsError = ""
                    lastPrefsErrorRev = -1L
                }
                if (lastOpSuccess && lastOpKind in setOf("connect", "switch", "retry") &&
                    pendingSwitch?.rollbackStagedId.isNullOrEmpty()
                ) {
                    lastPrefsError = ""
                    lastPrefsErrorRev = -1L
                    if (pendingIpv6 == null) {
                        ipv6Error = ""
                        ipv6Uncertain = false
                        failedTargetIpv6 = null
                        lastIpv6ErrorRev = -1L
                    }
                }
            }

            // Reconcile pending profile switch / retry / staged replacement / rollback.
            pendingSwitch?.let { op ->
                val isTerminalForOp = lastOpId != 0L && lastOpId == op.requestId &&
                    (lastOpKind == "switch" || lastOpKind == "retry")
                val matchedApplied = appliedId == op.targetId && appliedRev == op.targetRevision &&
                    (phase == VpnControl.PHASE_CONNECTED || phase == VpnControl.PHASE_DIRECT)
                when {
                    op.rollbackStagedId.isNotEmpty() -> when {
                        (isTerminalForOp && lastOpSuccess) || matchedApplied -> {
                            abortStaged = op.rollbackStagedId to op.rollbackStagedRevision
                            pendingSwitch = null
                        }
                        isTerminalForOp && !lastOpSuccess -> {
                            if (appliedId != op.rollbackStagedId) {
                                abortStaged = op.rollbackStagedId to op.rollbackStagedRevision
                            }
                            pendingSwitch = null
                        }
                        phase == VpnControl.PHASE_OFF && op.dispatched -> {
                            abortStaged = op.rollbackStagedId to op.rollbackStagedRevision
                            pendingSwitch = null
                        }
                    }
                    isTerminalForOp && lastOpSuccess -> {
                        if (op.replacingId.isNotEmpty()) {
                            if (matchedApplied) {
                                // Retain pendingSwitch ownership until commitReplacement persists or rollback begins.
                                commitStaged = StagedCommitRequest(
                                    ownerRequestId = op.requestId,
                                    replacingId = op.replacingId,
                                    replacingExpectedRevision = op.replacingRevision,
                                    stagedId = op.targetId,
                                    stagedRevision = op.targetRevision,
                                )
                            } else {
                                // Do not commit unless STATUS confirms the staged ID & revision are applied.
                                lastSwitchFailedProfileId = op.replacingId
                                lastSwitchFailedMessage = "Could not verify replacement profile"
                                abortStaged = op.targetId to op.targetRevision
                                pendingSwitch = null
                            }
                        } else {
                            lastSwitchFailedProfileId = ""
                            lastSwitchFailedMessage = ""
                            pendingSwitch = null
                        }
                    }
                    isTerminalForOp && !lastOpSuccess -> {
                        val fallbackMsg = if (phase == VpnControl.PHASE_BLOCKED) {
                            "Could not recover the VPN"
                        } else {
                            "Could not switch profile"
                        }
                        lastSwitchFailedProfileId = op.replacingId.ifEmpty { op.targetId }
                        lastSwitchFailedMessage = lastError.ifEmpty { fallbackMsg }
                        if (op.replacingId.isNotEmpty()) {
                            abortStaged = op.targetId to op.targetRevision
                        } else if (phase != VpnControl.PHASE_BLOCKED && appliedId.isNotEmpty() && appliedId != op.targetId) {
                            rollbackSelectionTo = appliedId
                        }
                        pendingSwitch = null
                    }
                    matchedApplied -> {
                        if (op.replacingId.isNotEmpty()) {
                            // Retain pendingSwitch ownership until commitReplacement persists or rollback begins.
                            commitStaged = StagedCommitRequest(
                                ownerRequestId = op.requestId,
                                replacingId = op.replacingId,
                                replacingExpectedRevision = op.replacingRevision,
                                stagedId = op.targetId,
                                stagedRevision = op.targetRevision,
                            )
                        } else {
                            lastSwitchFailedProfileId = ""
                            lastSwitchFailedMessage = ""
                            pendingSwitch = null
                        }
                    }
                    phase == VpnControl.PHASE_OFF && op.dispatched -> {
                        if (op.replacingId.isNotEmpty()) {
                            abortStaged = op.targetId to op.targetRevision
                        }
                        pendingSwitch = null
                    }
                }
            }

            // Reconcile pending IPv6 change.
            pendingIpv6?.let { op ->
                val isTerminalForOp = lastOpId != 0L && lastOpId == op.requestId && lastOpKind == "prefs"
                when {
                    isTerminalForOp && lastOpSuccess -> {
                        if (lastOpStaged || ackedPrefRev >= op.targetPrefRevision) {
                            pendingIpv6 = null
                            failedTargetIpv6 = null
                            ipv6Error = ""
                            ipv6Uncertain = false
                            lastIpv6ErrorRev = -1L
                            cancelIpv6Timer = true
                        }
                    }
                    isTerminalForOp && !lastOpSuccess -> {
                        rollbackIpv6 = Ipv6RollbackRequest(op.targetPrefRevision, op.previousValue, ackedPrefRev, ackedIpv6)
                        failedTargetIpv6 = op.targetValue
                        ipv6Error = lastError.ifEmpty { "Could not apply IPv6 change" }
                        lastIpv6ErrorRev = op.targetPrefRevision
                        ipv6Uncertain = false
                        pendingIpv6 = null
                        cancelIpv6Timer = true
                    }
                    ackedPrefRev >= op.targetPrefRevision && ackedIpv6 == op.targetValue &&
                        (phase == VpnControl.PHASE_CONNECTED || phase == VpnControl.PHASE_DIRECT) -> {
                        pendingIpv6 = null
                        failedTargetIpv6 = null
                        ipv6Error = ""
                        ipv6Uncertain = false
                        lastIpv6ErrorRev = -1L
                        cancelIpv6Timer = true
                    }
                    phase == VpnControl.PHASE_OFF -> {
                        pendingIpv6 = null
                        ipv6Uncertain = false
                        cancelIpv6Timer = true
                    }
                }
            }

            // Reconcile pending general preference application.
            pendingPrefs?.let { op ->
                val isTerminalForOp = lastOpId != 0L && lastOpId == op.requestId && lastOpKind == "prefs"
                when {
                    isTerminalForOp && lastOpSuccess -> {
                        lastPrefsError = ""
                        lastPrefsErrorRev = -1L
                        pendingPrefs = null
                    }
                    isTerminalForOp && !lastOpSuccess -> {
                        lastPrefsError = lastError.ifEmpty { "Could not apply VPN settings" }
                        lastPrefsErrorRev = op.targetPrefRevision
                        pendingPrefs = null
                    }
                    ackedPrefRev >= op.targetPrefRevision -> {
                        lastPrefsError = ""
                        lastPrefsErrorRev = -1L
                        pendingPrefs = null
                    }
                    phase == VpnControl.PHASE_OFF -> {
                        pendingPrefs = null
                    }
                }
            }
            if (pendingPrefs == null && pendingIpv6 == null) {
                pendingPrefsDispatch = false
            }

            // Replay unresolved preference / IPv6 mutations once authoritative STATUS arrives for this binding.
            if (connGen >= 0L && (phase == VpnControl.PHASE_CONNECTED || phase == VpnControl.PHASE_DIRECT ||
                    phase == VpnControl.PHASE_BLOCKED)
            ) {
                val ipv6Op = pendingIpv6
                val prefsOp = pendingPrefs
                if (ipv6Op != null && (!ipv6Op.dispatched || ipv6Op.dispatchedConnGen != connGen)) {
                    replayIpv6Op = ipv6Op
                } else if (prefsOp != null && (!prefsOp.dispatched || prefsOp.dispatchedConnGen != connGen)) {
                    replayPrefsOp = prefsOp
                }
            }

            // Check once per connection generation whether disk revisions exceed acknowledged revisions.
            if (connGen >= 0L && reconciledConnectionGen != connGen &&
                (phase == VpnControl.PHASE_CONNECTED || phase == VpnControl.PHASE_DIRECT)
            ) {
                reconciledConnectionGen = connGen
                needRebindReconcile = true
            }
        }

        if (cancelIpv6Timer) main.removeCallbacks(ipv6TimeoutRunnable)
        if (cancelTestTimer) main.removeCallbacks(testTimeoutRunnable)
        if (cancelConnectTimer) main.removeCallbacks(localConnectTimeoutRunnable)

        // Perform repository mutations outside coordinator lock (still serialized on io).
        commitStaged?.let { req ->
            when (val res = repository.commitReplacement(req.replacingId, req.replacingExpectedRevision, req.stagedId, req.stagedRevision)) {
                is ProfileMutationResult.Success -> {
                    if (phase == VpnControl.PHASE_CONNECTED || phase == VpnControl.PHASE_DIRECT) {
                        repository.selectById(req.stagedId)
                    }
                    synchronized(lock) {
                        failedCommitRollbackTried.remove(req.stagedId)
                        lastSwitchFailedProfileId = ""
                        lastSwitchFailedMessage = ""
                        if (pendingSwitch?.requestId == req.ownerRequestId) pendingSwitch = null
                    }
                }
                is ProfileMutationResult.Conflict -> {
                    handleFailedStagedCommit(context, repository, req, phase, appliedId, res.message)
                }
                ProfileMutationResult.NotFound -> {
                    handleFailedStagedCommit(context, repository, req, phase, appliedId, "Staged replacement could not be committed")
                }
                else -> {
                    handleFailedStagedCommit(context, repository, req, phase, appliedId, "Could not save replacement profile")
                }
            }
        }
        abortStaged?.let { (stagedId, stagedRev) ->
            repository.abortReplacement(stagedId, stagedRev)
            synchronized(lock) { failedCommitRollbackTried.remove(stagedId) }
        }
        rollbackSelectionTo?.let { fallbackId ->
            val currentProfiles = (repository.readState() as? ProfileLoadState.Ok)?.profiles
            if (currentProfiles != null && currentProfiles.selectedId != fallbackId &&
                currentProfiles.findById(fallbackId) != null
            ) {
                repository.selectById(fallbackId)
            }
        }
        var needApplyAfterRollback = false
        rollbackIpv6?.let { req ->
            runCatching {
                val restoredRev = if (req.ackedIpv6 == req.previousValue && req.targetPrefRev == req.ackedPrefRev + 1L) {
                    req.ackedPrefRev
                } else {
                    -1L
                }
                val rolledBack = VpnPreferences.rollbackIpv6(context, req.targetPrefRev, req.previousValue, restoredRev)
                if (rolledBack != null) {
                    latestPrefs = rolledBack
                    if (rolledBack.prefRevision > req.ackedPrefRev &&
                        (phase == VpnControl.PHASE_CONNECTED || phase == VpnControl.PHASE_DIRECT)
                    ) {
                        needApplyAfterRollback = true
                    }
                }
            }
        }

        val freshPrefs = runCatching { VpnPreferences.read(context) }.getOrNull()
        if (freshPrefs != null) latestPrefs = freshPrefs

        // Recover or clean up orphaned staged replacement entries (still serialized on io).
        if (commitStaged == null && abortStaged == null && pendingSwitch == null) {
            val state = repository.readState()
            if (state is ProfileLoadState.Ok) {
                val activeStagedIds = state.profiles.staged.map { it.id }.toSet()
                synchronized(lock) { failedCommitRollbackTried.retainAll(activeStagedIds) }
                for (entry in state.profiles.staged) {
                    when {
                        entry.id == appliedId && entry.revision == appliedRev &&
                            (phase == VpnControl.PHASE_CONNECTED || phase == VpnControl.PHASE_DIRECT ||
                                phase == VpnControl.PHASE_BLOCKED) -> {
                            val skipped = synchronized(lock) { failedCommitRollbackTried.contains(entry.id) }
                            if (skipped) continue
                            val orphanReq = StagedCommitRequest(
                                ownerRequestId = 0L,
                                replacingId = entry.replacingId,
                                replacingExpectedRevision = entry.replacingExpectedRevision,
                                stagedId = entry.id,
                                stagedRevision = entry.revision,
                            )
                            when (val res = repository.commitReplacement(
                                entry.replacingId,
                                entry.replacingExpectedRevision,
                                entry.id,
                                entry.revision,
                            )) {
                                is ProfileMutationResult.Success -> {
                                    if (phase == VpnControl.PHASE_CONNECTED || phase == VpnControl.PHASE_DIRECT) {
                                        repository.selectById(entry.id)
                                    }
                                    synchronized(lock) { failedCommitRollbackTried.remove(entry.id) }
                                }
                                is ProfileMutationResult.Conflict -> {
                                    handleFailedStagedCommit(context, repository, orphanReq, phase, appliedId, res.message)
                                }
                                ProfileMutationResult.NotFound -> {
                                    handleFailedStagedCommit(context, repository, orphanReq, phase, appliedId, "Staged replacement could not be committed")
                                }
                                is ProfileMutationResult.Error, is ProfileMutationResult.Unreadable -> {
                                    handleFailedStagedCommit(context, repository, orphanReq, phase, appliedId, "Could not save replacement profile")
                                }
                            }
                        }
                        entry.id != appliedId && entry.id != targetId &&
                            phase != VpnControl.PHASE_SWITCHING && phase != VpnControl.PHASE_CONNECTING &&
                            phase != VpnControl.PHASE_UNKNOWN -> {
                            repository.abortReplacement(entry.id, entry.revision)
                            synchronized(lock) { failedCommitRollbackTried.remove(entry.id) }
                        }
                    }
                }
            }
        }

        // Replay unresolved preference/IPv6 mutations or reconcile saved disk revisions after bind/rebind.
        when {
            replayIpv6Op != null -> {
                val targetRev = maxOf(replayIpv6Op.targetPrefRevision, freshPrefs?.prefRevision ?: 0L)
                val sentGen = sendApplyPrefs(replayIpv6Op.requestId, targetRev)
                synchronized(lock) {
                    pendingIpv6?.takeIf { it.requestId == replayIpv6Op.requestId }?.apply {
                        dispatched = sentGen >= 0L
                        dispatchedConnGen = sentGen
                    }
                    pendingPrefsDispatch = sentGen < 0L
                }
            }
            replayPrefsOp != null || needApplyAfterRollback -> {
                applyPreferencesNow(context)
            }
            needRebindReconcile && freshPrefs != null && pendingSwitch == null && !applyPending -> {
                val appliedProfile = if (appliedId.isNotEmpty()) {
                    (repository.readState() as? ProfileLoadState.Ok)?.profiles?.findIncludingStaged(appliedId)
                } else null
                val maxPendingRev = maxOf(
                    pendingPrefs?.targetPrefRevision ?: -1L,
                    pendingIpv6?.targetPrefRevision ?: -1L,
                )
                val prefsBehind = freshPrefs.prefRevision > ackedPrefRev &&
                    freshPrefs.prefRevision > maxPendingRev &&
                    lastPrefsErrorRev != freshPrefs.prefRevision
                val relayBehind = appliedProfile != null && appliedProfile.revision > appliedRev
                if (prefsBehind || relayBehind) {
                    applyPreferencesNow(context)
                }
            }
        }

        synchronized(lock) { scheduleUnbindIfIdleLocked() }
        notifyListeners(status)
        return status
    }

    fun syncModel(model: Model) {
        val status = latestStatus
        model.status = status
        model.connected = status.optBoolean("running")
        model.hasAuthoritativeStatus = hasAuthoritativeStatus
        model.localConnectPending = localConnectPending
        latestPrefs?.let { model.prefs = it }
        val ipv6Op = pendingIpv6
        model.pendingIpv6Rev = ipv6Op?.targetPrefRevision ?: 0L
        model.pendingIpv6Target = ipv6Op?.targetValue ?: ipv6SubmittingTarget ?: failedTargetIpv6 ?: model.prefs.ipv6
        model.ipv6Submitting = ipv6Submitting
        model.ipv6Error = ipv6Error
        model.ipv6Uncertain = ipv6Uncertain
        model.lastPrefsError = lastPrefsError
        model.lastPrefsErrorRev = lastPrefsErrorRev
        model.ackedPrefRevision = status.optLong("ackedPrefRevision", 0L)
        model.ackedRulesRevision = status.optLong("ackedRulesRevision", 0L)
        model.stagedPrefRevision = status.optLong("stagedPrefRevision", -1L)
        model.ackedIpv6 = status.optBoolean("ackedIpv6", true)
        model.ackedMode = status.optString("ackedMode")
        model.ackedTier = status.optString("ackedTier")
        model.lastSwitchFailedProfileId = lastSwitchFailedProfileId
        model.lastSwitchFailedMessage = lastSwitchFailedMessage
        model.testing = pendingTest != null
    }
}
