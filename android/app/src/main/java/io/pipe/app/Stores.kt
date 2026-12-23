// SPDX-License-Identifier: GPL-3.0-or-later

package io.pipe.app

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import mobile.Mobile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.RandomAccessFile
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.CopyOnWriteArraySet
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private val CREDENTIAL_URI_REGEX =
    Regex("(?i)(?:pipe|vless|vmess|hy2|hysteria2|socks5?)://|[a-z][a-z0-9+.-]*://[^\\s]*@|\\b[a-z0-9._%+-]+:[^\\s@]+@[a-z0-9.-]+")

internal fun hasCredentialUri(text: String): Boolean = CREDENTIAL_URI_REGEX.containsMatchIn(text)

internal fun sanitizePersistedAlias(link: String, alias: String): String {
    val clean = alias.trim()
    if (clean.isEmpty()) return ""
    if (hasCredentialUri(clean)) return ""
    val contains = runCatching { Mobile.containsSecret(link, clean) }.getOrDefault(true)
    return if (contains) "" else clean
}

internal fun isCredentialBearingRelay(link: String, code: String): Boolean {
    val clean = code.trim()
    if (clean.isEmpty()) return false
    if (hasCredentialUri(clean)) return true
    return runCatching { Mobile.containsSecret(link, clean) }.getOrDefault(true)
}

internal fun sanitizePersistedRelay(link: String, relay: ProfileRelay): ProfileRelay =
    if (isCredentialBearingRelay(link, relay.code)) ProfileRelay() else relay

data class ProfileRelay(val code: String = "", val on: Boolean = false) {
    val enabledCode: String get() = if (on) code else ""
}

data class SavedProfile(
    val link: String,
    val relay: ProfileRelay = ProfileRelay(),
    val id: String = "",
    val alias: String = "",
    val revision: Long = 0L,
    val metaRevision: Long = 0L,
    val replacingId: String = "",
    val replacingExpectedRevision: Long = -1L,
) {
    fun displayName(linkName: String): String =
        sanitizePersistedAlias(link, alias).ifEmpty { linkName }
}

internal data class Profiles(
    val entries: List<SavedProfile> = emptyList(),
    val selected: Int = 0,
    val revision: Long = 0L,
    val staged: List<SavedProfile> = emptyList(),
) {
    val current: SavedProfile? get() = entries.getOrNull(selected)
    val selectedId: String? get() = current?.id?.takeIf { it.isNotEmpty() }

    fun findById(id: String): SavedProfile? =
        if (id.isEmpty()) null else entries.firstOrNull { it.id == id }

    fun findStagedById(id: String): SavedProfile? =
        if (id.isEmpty()) null else staged.firstOrNull { it.id == id }

    fun findIncludingStaged(id: String): SavedProfile? =
        if (id.isEmpty()) null else entries.firstOrNull { it.id == id } ?: staged.firstOrNull { it.id == id }

    fun indexOfId(id: String): Int =
        if (id.isEmpty()) -1 else entries.indexOfFirst { it.id == id }

    fun maxRevision(): Long = maxOf(
        revision,
        entries.maxOfOrNull { it.revision } ?: 0L,
        staged.maxOfOrNull { it.revision } ?: 0L,
    )
}

internal sealed class ProfileLoadState {
    data class Ok(val profiles: Profiles) : ProfileLoadState()
    data class Unreadable(val cause: Throwable) : ProfileLoadState()
}

internal sealed class ProfileMutationResult {
    data class Success(
        val profiles: Profiles,
        val changed: Boolean,
        val stagedProfile: SavedProfile? = null,
    ) : ProfileMutationResult()
    data object NotFound : ProfileMutationResult()
    data class Conflict(val message: String) : ProfileMutationResult()
    data class Unreadable(val cause: Throwable) : ProfileMutationResult()
    data class Error(val cause: Throwable) : ProfileMutationResult()
}

internal class ProfileStore(context: Context) {
    private val dir = context.noBackupFilesDir
    private val file = AtomicFile(File(dir, "profiles.enc"))
    private val lockFile = File(dir, "profiles.lock")

    fun readState(): ProfileLoadState = try {
        withCrossProcessLock(PROCESS_LOCK, lockFile) {
            readStateUnlocked()
        }
    } catch (error: Exception) {
        ProfileLoadState.Unreadable(error)
    }

    fun read(): Profiles = when (val state = readState()) {
        is ProfileLoadState.Ok -> state.profiles
        is ProfileLoadState.Unreadable -> throw state.cause
    }

    fun mutate(transform: (Profiles) -> Pair<Profiles, Boolean>): ProfileMutationResult = try {
        withCrossProcessLock(PROCESS_LOCK, lockFile) {
            val current = when (val state = readStateUnlocked()) {
                is ProfileLoadState.Ok -> state.profiles
                is ProfileLoadState.Unreadable -> return@withCrossProcessLock ProfileMutationResult.Unreadable(state.cause)
            }
            val (candidate, changed) = try {
                transform(current)
            } catch (error: Exception) {
                return@withCrossProcessLock ProfileMutationResult.Error(error)
            }
            if (!changed) return@withCrossProcessLock ProfileMutationResult.Success(current, changed = false)
            val nextRevision = maxOf(current.maxRevision(), candidate.maxRevision()) + 1L
            val normalized = normalize(candidate.copy(revision = nextRevision))
            try {
                val version = storedVersionUnlocked()
                encryptUnlocked(normalized, version, key(version, create = true))
                ProfileMutationResult.Success(normalized, changed = true)
            } catch (error: Exception) {
                ProfileMutationResult.Error(error)
            }
        }
    } catch (error: Exception) {
        ProfileMutationResult.Error(error)
    }

    fun replaceUnreadable(raw: String): ProfileMutationResult = try {
        withCrossProcessLock(PROCESS_LOCK, lockFile) {
            // Revalidate under the exclusive lock so we never overwrite a store
            // that another Activity already repaired.
            if (readStateUnlocked() is ProfileLoadState.Ok) {
                return@withCrossProcessLock ProfileMutationResult.Conflict(
                    "Saved profiles are readable again. Reload to review them."
                )
            }
            val oldVersion = runCatching { storedVersionUnlocked() }.getOrDefault(ORIGINAL)
            val version = if (oldVersion == ORIGINAL) REPLACEMENT else ORIGINAL
            val store = keystore()
            // Prepare the new key independently so a failed write leaves the old
            // file and its key in place.
            runCatching { store.deleteEntry(KEY_ALIASES.getValue(version)) }
            val newId = UUID.randomUUID().toString()
            val replacement = Profiles(
                entries = listOf(SavedProfile(raw, id = newId, revision = 1L)),
                selected = 0,
                revision = 1L,
            )
            val newKey = key(version, create = true)
            encryptUnlocked(replacement, version, newKey)
            // Verify the actual committed base file decrypts cleanly with the new
            // key before retiring the previous KeyStore alias.
            if (!verifyCommittedStore(version, raw, newId)) {
                throw IOException("Could not verify replaced profile store")
            }
            runCatching { store.deleteEntry(KEY_ALIASES.getValue(oldVersion)) }
            ProfileMutationResult.Success(replacement, changed = true)
        }
    } catch (error: Exception) {
        ProfileMutationResult.Error(error)
    }

    private fun verifyCommittedStore(version: Byte, expectedLink: String, expectedId: String): Boolean {
        val base = file.baseFile
        if (!base.isFile || File(base.path + ".bak").exists()) return false
        val bytes = base.readBytes()
        val parsed = decryptAndParse(bytes, expectedVersion = version) ?: return false
        val entry = parsed.entries.singleOrNull() ?: return false
        return entry.link == expectedLink && entry.id == expectedId && entry.revision == 1L
    }

    private fun readStateUnlocked(): ProfileLoadState {
        val bytes = try {
            file.readFully()
        } catch (_: FileNotFoundException) {
            return ProfileLoadState.Ok(Profiles())
        } catch (error: Exception) {
            return ProfileLoadState.Unreadable(error)
        }
        return try {
            val parsed = decryptAndParse(bytes) ?: throw IOException("Invalid encrypted profile store")
            ProfileLoadState.Ok(parsed)
        } catch (error: Exception) {
            ProfileLoadState.Unreadable(error)
        }
    }

    private fun decryptAndParse(bytes: ByteArray, expectedVersion: Byte? = null): Profiles? {
        if (bytes.size <= 2 || bytes[0] !in KEY_ALIASES) return null
        if (expectedVersion != null && bytes[0] != expectedVersion) return null
        val ivSize = bytes[1].toInt() and 0xff
        if (ivSize != 12 || bytes.size < 2 + ivSize + 16) return null
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.DECRYPT_MODE, key(bytes[0], create = false), GCMParameterSpec(128, bytes, 2, ivSize))
        val plain = cipher.doFinal(bytes, 2 + ivSize, bytes.size - 2 - ivSize)
        return try {
            val json = JSONObject(String(plain, Charsets.UTF_8))
            val saved = json.getJSONArray("profiles")
            val relays = json.optJSONArray("relays")
            val ids = json.optJSONArray("ids")
            val aliases = json.optJSONArray("aliases")
            val revisions = json.optJSONArray("revisions")
            val metaRevisions = json.optJSONArray("metaRevisions")
            val revision = json.optLong("revision", 0L).coerceAtLeast(0L)
            val seenIds = HashSet<String>(saved.length())
            val entries = List(saved.length()) { index ->
                val link = saved.getString(index)
                val rawRelay = relays?.optJSONObject(index)?.let {
                    ProfileRelay(it.optString("host"), it.optBoolean("on"))
                } ?: ProfileRelay()
                val relay = sanitizePersistedRelay(link, rawRelay)
                val rawId = ids?.optString(index).orEmpty().takeIf { it.isNotBlank() }
                var id = rawId ?: legacyProfileId(index, link)
                if (!seenIds.add(id)) {
                    id = legacyProfileId(index, "$link#$index")
                    if (!seenIds.add(id)) id = UUID.randomUUID().toString()
                    seenIds.add(id)
                }
                val alias = sanitizePersistedAlias(link, aliases?.optString(index).orEmpty())
                val entryRev = revisions?.optLong(index, 0L)?.coerceAtLeast(0L) ?: 0L
                val metaRev = metaRevisions?.optLong(index, 0L)?.coerceAtLeast(0L) ?: 0L
                SavedProfile(
                    link = link,
                    relay = relay,
                    id = id,
                    alias = alias,
                    revision = entryRev,
                    metaRevision = metaRev,
                )
            }
            val stagedArray = json.optJSONArray("staged")
            val staged = if (stagedArray == null) emptyList() else {
                buildList(stagedArray.length()) {
                    for (i in 0 until stagedArray.length()) {
                        val obj = stagedArray.optJSONObject(i) ?: continue
                        val id = obj.optString("id").takeIf { it.isNotBlank() } ?: continue
                        val link = obj.optString("link").takeIf { it.isNotBlank() } ?: continue
                        val replacingId = obj.optString("replacingId")
                        if (replacingId.isBlank() || !seenIds.add(id)) continue
                        val relayObj = obj.optJSONObject("relay")
                        val rawRelay = relayObj?.let {
                            ProfileRelay(it.optString("host"), it.optBoolean("on"))
                        } ?: ProfileRelay()
                        val relay = sanitizePersistedRelay(link, rawRelay)
                        val entryRev = obj.optLong("revision", 0L).coerceAtLeast(0L)
                        val metaRev = obj.optLong("metaRevision", 0L).coerceAtLeast(0L)
                        val replacingExpectedRev = obj.optLong("replacingExpectedRevision", -1L)
                        add(
                            SavedProfile(
                                link = link,
                                relay = relay,
                                id = id,
                                alias = sanitizePersistedAlias(link, obj.optString("alias")),
                                revision = entryRev,
                                metaRevision = metaRev,
                                replacingId = replacingId,
                                replacingExpectedRevision = replacingExpectedRev,
                            )
                        )
                    }
                }
            }
            val selected = if (entries.isEmpty()) 0 else json.getInt("selected").coerceIn(0, entries.lastIndex)
            Profiles(entries, selected, revision, staged)
        } finally {
            plain.fill(0)
        }
    }

    private fun normalize(profiles: Profiles): Profiles {
        val seenIds = HashSet<String>(profiles.entries.size + profiles.staged.size)
        val entries = profiles.entries.map { entry ->
            var id = entry.id.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
            if (!seenIds.add(id)) {
                id = UUID.randomUUID().toString()
                seenIds.add(id)
            }
            entry.copy(
                id = id,
                revision = entry.revision.coerceAtLeast(0L),
                metaRevision = entry.metaRevision.coerceAtLeast(0L),
                replacingId = "",
                replacingExpectedRevision = -1L,
            )
        }
        val staged = profiles.staged.mapNotNull { entry ->
            if (entry.replacingId.isBlank() || entry.link.isBlank()) return@mapNotNull null
            var id = entry.id.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
            if (!seenIds.add(id)) {
                id = UUID.randomUUID().toString()
                seenIds.add(id)
            }
            entry.copy(
                id = id,
                revision = entry.revision.coerceAtLeast(0L),
                metaRevision = entry.metaRevision.coerceAtLeast(0L),
            )
        }
        val selected = if (entries.isEmpty()) 0 else profiles.selected.coerceIn(0, entries.lastIndex)
        return Profiles(entries, selected, profiles.revision.coerceAtLeast(0L), staged)
    }

    private fun storedVersionUnlocked(): Byte = try {
        file.openRead().use { it.read().toByte() }.takeIf { it in KEY_ALIASES } ?: ORIGINAL
    } catch (_: FileNotFoundException) {
        ORIGINAL
    }

    private fun encryptUnlocked(profiles: Profiles, version: Byte, key: SecretKey) {
        // Keep the link, selected, and relay arrays readable by older app versions.
        val relays = profiles.entries.map { JSONObject().put("host", it.relay.code).put("on", it.relay.on) }
        val json = JSONObject()
            .put("profiles", JSONArray(profiles.entries.map { it.link }))
            .put("selected", profiles.selected)
            .put("relays", JSONArray(relays))
            .put("ids", JSONArray(profiles.entries.map { it.id }))
            .put("aliases", JSONArray(profiles.entries.map { it.alias }))
            .put("revisions", JSONArray(profiles.entries.map { it.revision }))
            .put("metaRevisions", JSONArray(profiles.entries.map { it.metaRevision }))
            .put("revision", profiles.revision)
        if (profiles.staged.isNotEmpty()) {
            val stagedJson = JSONArray()
            profiles.staged.forEach { entry ->
                stagedJson.put(
                    JSONObject()
                        .put("id", entry.id)
                        .put("link", entry.link)
                        .put("relay", JSONObject().put("host", entry.relay.code).put("on", entry.relay.on))
                        .put("alias", entry.alias)
                        .put("revision", entry.revision)
                        .put("metaRevision", entry.metaRevision)
                        .put("replacingId", entry.replacingId)
                        .put("replacingExpectedRevision", entry.replacingExpectedRevision)
                )
            }
            json.put("staged", stagedJson)
        }
        val plain = json.toString().toByteArray(Charsets.UTF_8)
        try {
            val cipher = Cipher.getInstance(CIPHER)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            file.write(byteArrayOf(version, iv.size.toByte()) + iv + cipher.doFinal(plain))
        } finally {
            plain.fill(0)
        }
    }

    private fun keystore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun key(version: Byte, create: Boolean): SecretKey {
        val alias = KEY_ALIASES.getValue(version)
        (keystore().getKey(alias, null) as? SecretKey)?.let { return it }
        check(create)
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    private companion object {
        val PROCESS_LOCK = Any()
        const val ORIGINAL: Byte = 1
        const val REPLACEMENT: Byte = 2
        val KEY_ALIASES = mapOf(ORIGINAL to "pipe-profile-v1", REPLACEMENT to "pipe-profile-v2")
        const val CIPHER = "AES/GCM/NoPadding"

        fun legacyProfileId(index: Int, link: String): String =
            UUID.nameUUIDFromBytes("pipe-legacy-profile:$index:$link".toByteArray(Charsets.UTF_8)).toString()
    }
}

/**
 * In-process observable repository wrapping [ProfileStore].
 * UI process acts as the single writer in Milestone 1; :vpn reads committed snapshots via [ProfileStore].
 */
internal class ProfileRepository private constructor(context: Context) {
    private val store = ProfileStore(context.applicationContext)
    private val main = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArraySet<(ProfileLoadState) -> Unit>()

    fun addListener(listener: (ProfileLoadState) -> Unit) {
        listeners.add(listener)
    }

    fun removeListener(listener: (ProfileLoadState) -> Unit) {
        listeners.remove(listener)
    }

    fun readState(): ProfileLoadState = store.readState()

    fun reload(): ProfileLoadState = readState().also { notifyListeners(it) }

    fun addOrSelect(raw: String): ProfileMutationResult = mutateAndNotify { current ->
        val existing = current.entries.indexOfFirst { it.link == raw }
        if (existing >= 0) {
            if (existing == current.selected) current to false
            else current.copy(selected = existing) to true
        } else {
            val nextRev = current.maxRevision() + 1L
            val entries = current.entries + SavedProfile(
                link = raw,
                id = UUID.randomUUID().toString(),
                revision = nextRev,
            )
            current.copy(entries = entries, selected = entries.lastIndex) to true
        }
    }

    /** Adds a profile without stealing selection when another profile is already saved. */
    fun addProfile(raw: String): ProfileMutationResult = mutateAndNotify { current ->
        val existing = current.entries.indexOfFirst { it.link == raw }
        if (existing >= 0) {
            current to false
        } else {
            val nextRev = current.maxRevision() + 1L
            val hadProfiles = current.entries.isNotEmpty()
            val entries = current.entries + SavedProfile(
                link = raw,
                id = UUID.randomUUID().toString(),
                revision = nextRev,
            )
            val selected = if (hadProfiles) current.selected else 0
            current.copy(entries = entries, selected = selected) to true
        }
    }

    /** Compare-and-swap replacement for an inactive profile. */
    fun replaceProfile(id: String, expectedRevision: Long, raw: String): ProfileMutationResult {
        var missing = false
        var conflict: String? = null
        val result = mutateAndNotify { current ->
            val index = current.indexOfId(id)
            if (index < 0) {
                missing = true
                return@mutateAndNotify current to false
            }
            val existing = current.entries[index]
            if (current.staged.any { it.replacingId == id }) {
                conflict = "Replacement in progress"
                return@mutateAndNotify current to false
            }
            if (existing.revision != expectedRevision) {
                conflict = "This profile changed. Review before replacing."
                return@mutateAndNotify current to false
            }
            if (existing.link == raw) return@mutateAndNotify current to false
            val nextRev = current.maxRevision() + 1L
            val entries = current.entries.toMutableList()
            entries[index] = existing.copy(
                link = raw,
                relay = ProfileRelay(),
                alias = "",
                revision = nextRev,
                metaRevision = existing.metaRevision + 1L,
            )
            current.copy(entries = entries) to true
        }
        if (missing) return ProfileMutationResult.NotFound
        conflict?.let { return ProfileMutationResult.Conflict(it) }
        return result
    }

    /**
     * Stages a replacement candidate under a new ID without touching the original profile.
     * Used when replacing a profile involved in an active/blocked/pending VPN session so
     * rollback credentials remain intact even across UI process crashes.
     * Refuses to overwrite an existing in-flight staged replacement for the same profile.
     */
    fun stageReplacement(replacingId: String, expectedRevision: Long, raw: String): ProfileMutationResult {
        var missing = false
        var conflict: String? = null
        var created: SavedProfile? = null
        val result = mutateAndNotify { current ->
            val index = current.indexOfId(replacingId)
            if (index < 0) {
                missing = true
                return@mutateAndNotify current to false
            }
            val existing = current.entries[index]
            if (existing.revision != expectedRevision) {
                conflict = "This profile changed. Review before replacing."
                return@mutateAndNotify current to false
            }
            if (current.staged.any { it.replacingId == replacingId }) {
                conflict = "A replacement is already in progress for this profile."
                return@mutateAndNotify current to false
            }
            if (existing.link == raw) return@mutateAndNotify current to false
            val nextRev = current.maxRevision() + 1L
            val candidate = SavedProfile(
                link = raw,
                relay = ProfileRelay(),
                id = UUID.randomUUID().toString(),
                alias = "",
                revision = nextRev,
                metaRevision = existing.metaRevision + 1L,
                replacingId = replacingId,
                replacingExpectedRevision = expectedRevision,
            )
            created = candidate
            current.copy(staged = current.staged + candidate) to true
        }
        if (missing) return ProfileMutationResult.NotFound
        conflict?.let { return ProfileMutationResult.Conflict(it) }
        return if (result is ProfileMutationResult.Success && result.changed) {
            result.copy(stagedProfile = created)
        } else {
            result
        }
    }

    /**
     * Commits a staged replacement once STATUS confirms the VPN switched to (stagedId, stagedRevision),
     * verifying both the candidate and the original profile's expected revision under the exclusive lock.
     * Refuses to overwrite newer edits or resurrect a deleted profile.
     */
    fun commitReplacement(
        replacingId: String,
        replacingExpectedRevision: Long,
        stagedId: String,
        stagedRevision: Long,
    ): ProfileMutationResult {
        var missing = false
        var conflict: String? = null
        val result = mutateAndNotify { current ->
            val candidate = current.staged.firstOrNull {
                it.id == stagedId && it.revision == stagedRevision && it.replacingId == replacingId
            } ?: run {
                missing = true
                return@mutateAndNotify current to false
            }
            val expectedOrigRev = if (replacingExpectedRevision >= 0L) {
                replacingExpectedRevision
            } else {
                candidate.replacingExpectedRevision
            }
            val oldIndex = current.indexOfId(replacingId)
            if (oldIndex < 0) {
                conflict = "The original profile was deleted before replacement completed."
                return@mutateAndNotify current to false
            }
            val existing = current.entries[oldIndex]
            if (expectedOrigRev >= 0L && existing.revision != expectedOrigRev) {
                conflict = "This profile changed while switching. Replacement was not saved."
                return@mutateAndNotify current to false
            }
            val committed = candidate.copy(
                metaRevision = maxOf(existing.metaRevision, candidate.metaRevision) + 1L,
                replacingId = "",
                replacingExpectedRevision = -1L,
            )
            val entries = current.entries.toMutableList()
            entries[oldIndex] = committed
            val remainingStaged = current.staged.filterNot { it.id == stagedId }
            current.copy(entries = entries, selected = current.selected, staged = remainingStaged) to true
        }
        if (missing) return ProfileMutationResult.NotFound
        conflict?.let { return ProfileMutationResult.Conflict(it) }
        return result
    }

    /** Removes a failed or abandoned staged replacement candidate without touching the original profile. */
    fun abortReplacement(stagedId: String, stagedRevision: Long): ProfileMutationResult =
        mutateAndNotify { current ->
            val remaining = current.staged.filterNot { it.id == stagedId && it.revision == stagedRevision }
            if (remaining.size == current.staged.size) current to false
            else current.copy(staged = remaining) to true
        }

    fun replaceUnreadable(raw: String): ProfileMutationResult {
        val result = store.replaceUnreadable(raw)
        if (result is ProfileMutationResult.Success && result.changed) {
            notifyListeners(ProfileLoadState.Ok(result.profiles))
        }
        return result
    }

    fun selectById(id: String): ProfileMutationResult {
        var missing = false
        val result = mutateAndNotify { current ->
            val index = current.indexOfId(id)
            if (index < 0) {
                missing = true
                return@mutateAndNotify current to false
            }
            if (index == current.selected) current to false
            else current.copy(selected = index) to true
        }
        return if (missing) ProfileMutationResult.NotFound else result
    }

    /**
     * Updates the local display alias after rejecting credential-bearing text and checking
     * both credential revision and metadata CAS revision so competing alias drafts never overwrite each other.
     */
    fun setAlias(
        id: String,
        alias: String,
        expectedRevision: Long = -1L,
        expectedMetaRevision: Long = -1L,
    ): ProfileMutationResult {
        var missing = false
        var conflict: String? = null
        val clean = alias.trim()
        val result = mutateAndNotify { current ->
            val index = current.indexOfId(id)
            if (index < 0) {
                missing = true
                return@mutateAndNotify current to false
            }
            val existing = current.entries[index]
            if (current.staged.any { it.replacingId == id }) {
                conflict = "Replacement in progress"
                return@mutateAndNotify current to false
            }
            if (expectedRevision >= 0L && existing.revision != expectedRevision) {
                conflict = "This profile changed. Reopen to edit."
                return@mutateAndNotify current to false
            }
            if (expectedMetaRevision >= 0L && existing.metaRevision != expectedMetaRevision) {
                conflict = "Display name changed. Reopen to edit."
                return@mutateAndNotify current to false
            }
            if (clean.isNotEmpty() && (hasCredentialUri(clean) || Mobile.containsSecret(existing.link, clean))) {
                conflict = "Display name cannot contain links or credentials"
                return@mutateAndNotify current to false
            }
            if (existing.alias == clean) return@mutateAndNotify current to false
            val entries = current.entries.toMutableList()
            entries[index] = existing.copy(alias = clean, metaRevision = existing.metaRevision + 1L)
            current.copy(entries = entries) to true
        }
        if (missing) return ProfileMutationResult.NotFound
        conflict?.let { return ProfileMutationResult.Conflict(it) }
        return result
    }

    /** Updates a profile's relay configuration after validating identity, link, and optional revision match. */
    fun setRelay(
        id: String,
        expectedLink: String,
        relay: ProfileRelay,
        expectedRevision: Long = -1L,
    ): ProfileMutationResult {
        var missing = false
        var conflict: String? = null
        val result = mutateAndNotify { current ->
            val index = current.indexOfId(id)
            if (index < 0) {
                missing = true
                return@mutateAndNotify current to false
            }
            val existing = current.entries[index]
            if (current.staged.any { it.replacingId == id }) {
                conflict = "Replacement in progress"
                return@mutateAndNotify current to false
            }
            if (existing.link != expectedLink || (expectedRevision >= 0L && existing.revision != expectedRevision)) {
                conflict = "This profile changed"
                return@mutateAndNotify current to false
            }
            if (relay.code.isNotEmpty() && isCredentialBearingRelay(existing.link, relay.code)) {
                conflict = "Relay cannot contain links or credentials"
                return@mutateAndNotify current to false
            }
            if (existing.relay == relay) return@mutateAndNotify current to false
            val nextRev = current.maxRevision() + 1L
            val entries = current.entries.toMutableList()
            entries[index] = existing.copy(relay = relay, revision = nextRev)
            current.copy(entries = entries) to true
        }
        if (missing) return ProfileMutationResult.NotFound
        conflict?.let { return ProfileMutationResult.Conflict(it) }
        return result
    }

    /** Compare-and-swap deletion verifying the profile ID and expected revision under the exclusive lock. */
    fun deleteById(id: String, expectedRevision: Long): ProfileMutationResult {
        var missing = false
        var conflict: String? = null
        val result = mutateAndNotify { current ->
            val index = current.indexOfId(id)
            if (index < 0) {
                missing = true
                return@mutateAndNotify current to false
            }
            val existing = current.entries[index]
            if (current.staged.any { it.replacingId == id }) {
                conflict = "Replacement in progress"
                return@mutateAndNotify current to false
            }
            if (existing.revision != expectedRevision) {
                conflict = "This profile changed. Review before deleting."
                return@mutateAndNotify current to false
            }
            val entries = current.entries.toMutableList()
            entries.removeAt(index)
            val selected = when {
                entries.isEmpty() -> 0
                current.selected > index -> current.selected - 1
                else -> current.selected
            }.coerceIn(0, maxOf(0, entries.lastIndex))
            current.copy(entries = entries, selected = selected) to true
        }
        if (missing) return ProfileMutationResult.NotFound
        conflict?.let { return ProfileMutationResult.Conflict(it) }
        return result
    }

    private fun mutateAndNotify(transform: (Profiles) -> Pair<Profiles, Boolean>): ProfileMutationResult {
        val result = store.mutate(transform)
        if (result is ProfileMutationResult.Success && result.changed) {
            notifyListeners(ProfileLoadState.Ok(result.profiles))
        } else if (result is ProfileMutationResult.Unreadable) {
            notifyListeners(ProfileLoadState.Unreadable(result.cause))
        }
        return result
    }

    private fun notifyListeners(state: ProfileLoadState) {
        val dispatch = { listeners.forEach { it(state) } }
        if (Looper.myLooper() == Looper.getMainLooper()) dispatch()
        else main.post(dispatch)
    }

    companion object {
        @Volatile
        private var instance: ProfileRepository? = null

        fun get(context: Context): ProfileRepository =
            instance ?: synchronized(this) {
                instance ?: ProfileRepository(context.applicationContext).also { instance = it }
            }
    }
}

data class Rule(val type: String, val value: String, val action: String)

internal sealed class RuleEditResult {
    data class Success(val prefs: VpnPreferences) : RuleEditResult()
    data class Conflict(val message: String) : RuleEditResult()
    data class Error(val cause: Throwable) : RuleEditResult()
}

internal data class VpnPreferences(
    val mode: String = "smart",
    val tier: String = "auto",
    val ipv6: Boolean = true,
    val perApp: String = "all",
    val packages: List<String> = emptyList(),
    val rules: List<Rule> = emptyList(),
    val logLevel: String = "warn",
    // The service gets the enabled relay code from the encrypted profile store.
    val relay: String = "",
    val prefRevision: Long = 0L,
    val rulesRevision: Long = 0L,
) {
    fun withAvailableTier(hasCdn: Boolean): VpnPreferences =
        if (tier == "rescue" && !hasCdn) copy(tier = "auto") else this

    private fun json(): JSONObject = JSONObject()
        .put("mode", mode)
        .put("tier", tier)
        .put("ipv6", ipv6)
        .put("perApp", JSONObject().put("mode", perApp).put("packages", JSONArray(packages)))
        .put("rules", JSONArray(rules.map { JSONObject().put("type", it.type).put("value", it.value).put("action", it.action) }))
        .put("logLevel", logLevel)

    fun forEngine(context: Context): String {
        val options = json().put("relay", relay)
        if (BuildConfig.DEBUG) {
            val ca = File(context.noBackupFilesDir, "test-ca.pem")
            val address = File(context.noBackupFilesDir, "test-address")
            if (ca.isFile && address.isFile && address.length() in 1..128) {
                options.put("test", JSONObject().put("caFile", ca.path).put("address", address.readText().trim()))
            }
        }
        return options.toString()
    }

    fun save(context: Context) {
        withCrossProcessLock(PREF_LOCK, lockFile(context)) {
            writeUnlocked(context, this)
        }
    }

    companion object {
        private val PREF_LOCK = Any()

        private fun preferenceFile(context: Context) =
            AtomicFile(File(context.noBackupFilesDir, "preferences.json"))

        private fun lockFile(context: Context) =
            File(context.noBackupFilesDir, "preferences.lock")

        fun read(context: Context): VpnPreferences =
            withCrossProcessLock(PREF_LOCK, lockFile(context)) {
                readUnlocked(context)
            }

        /** Atomically reads, transforms, bumps [prefRevision] (and [rulesRevision] when rules change), and writes. */
        fun update(context: Context, edit: (VpnPreferences) -> VpnPreferences): VpnPreferences =
            withCrossProcessLock(PREF_LOCK, lockFile(context)) {
                val current = readUnlocked(context)
                val edited = edit(current)
                val nextPrefRev = maxOf(current.prefRevision, edited.prefRevision) + 1L
                val nextRulesRev = if (edited.rules != current.rules) {
                    maxOf(current.rulesRevision, edited.rulesRevision) + 1L
                } else {
                    current.rulesRevision
                }
                val updated = edited.copy(prefRevision = nextPrefRev, rulesRevision = nextRulesRev)
                writeUnlocked(context, updated)
                updated
            }

        /**
         * Atomically rolls back IPv6 under the exclusive lock only if [prefRevision] still matches.
         * When [targetRevisionAfterRollback] is in [0, expectedPrefRevision), restores that revision
         * so a reverted toggle does not remain stuck ahead of the running engine's acked revision.
         */
        fun rollbackIpv6(
            context: Context,
            expectedPrefRevision: Long,
            previousValue: Boolean,
            targetRevisionAfterRollback: Long = -1L,
        ): VpnPreferences? = withCrossProcessLock(PREF_LOCK, lockFile(context)) {
            val current = readUnlocked(context)
            if (current.prefRevision != expectedPrefRevision) return@withCrossProcessLock null
            if (current.ipv6 == previousValue) return@withCrossProcessLock current
            val restoredRevision = if (targetRevisionAfterRollback in 0L until current.prefRevision) {
                targetRevisionAfterRollback
            } else {
                current.prefRevision + 1L
            }
            val updated = current.copy(
                ipv6 = previousValue,
                prefRevision = restoredRevision,
            )
            writeUnlocked(context, updated)
            updated
        }

        /** Safely appends one rule after checking [expectedRulesRevision] and [maxRules]. */
        fun addRule(
            context: Context,
            expectedRulesRevision: Long,
            rule: Rule,
            maxRules: Int = 500,
        ): RuleEditResult = mutateRules(context, expectedRulesRevision) { current ->
            if (current.rules.size >= maxRules) {
                return@mutateRules null to RuleEditResult.Conflict("You can have at most $maxRules rules.")
            }
            (current.rules + rule) to null
        }

        /** Safely replaces one rule in place after checking [expectedRulesRevision] and the original entry. */
        fun editRuleInPlace(
            context: Context,
            index: Int,
            expectedRule: Rule,
            expectedRulesRevision: Long,
            replacement: Rule,
        ): RuleEditResult = mutateRules(context, expectedRulesRevision) { current ->
            if (index !in current.rules.indices || current.rules[index] != expectedRule) {
                return@mutateRules null to RuleEditResult.Conflict("This rule changed. Reopen to edit.")
            }
            val nextRules = current.rules.toMutableList()
            nextRules[index] = replacement
            nextRules to null
        }

        /** Safely moves one rule after checking [expectedRulesRevision] and the expected entry. */
        fun moveRule(
            context: Context,
            index: Int,
            delta: Int,
            expectedRule: Rule,
            expectedRulesRevision: Long,
        ): RuleEditResult = mutateRules(context, expectedRulesRevision) { current ->
            if (index !in current.rules.indices || current.rules[index] != expectedRule) {
                return@mutateRules null to RuleEditResult.Conflict("This rule changed. Refresh and try again.")
            }
            val target = index + delta
            if (target !in current.rules.indices) {
                return@mutateRules current.rules to null
            }
            val nextRules = current.rules.toMutableList()
            nextRules.add(target, nextRules.removeAt(index))
            nextRules to null
        }

        /** Safely deletes one rule after checking [expectedRulesRevision] and the expected entry. */
        fun deleteRule(
            context: Context,
            index: Int,
            expectedRule: Rule,
            expectedRulesRevision: Long,
        ): RuleEditResult = mutateRules(context, expectedRulesRevision) { current ->
            if (index !in current.rules.indices || current.rules[index] != expectedRule) {
                return@mutateRules null to RuleEditResult.Conflict("This rule changed. Refresh and try again.")
            }
            val nextRules = current.rules.filterIndexed { i, _ -> i != index }
            nextRules to null
        }

        private fun mutateRules(
            context: Context,
            expectedRulesRevision: Long,
            transform: (VpnPreferences) -> Pair<List<Rule>?, RuleEditResult?>,
        ): RuleEditResult = try {
            withCrossProcessLock(PREF_LOCK, lockFile(context)) {
                val current = readUnlocked(context)
                if (current.rulesRevision != expectedRulesRevision) {
                    return@withCrossProcessLock RuleEditResult.Conflict("Rules changed. Refresh and try again.")
                }
                val (nextRules, failure) = transform(current)
                if (failure != null) return@withCrossProcessLock failure
                if (nextRules == null) return@withCrossProcessLock RuleEditResult.Error(IOException("Rule mutation failed"))
                if (nextRules == current.rules) return@withCrossProcessLock RuleEditResult.Success(current)
                val updated = current.copy(
                    rules = nextRules,
                    prefRevision = current.prefRevision + 1L,
                    rulesRevision = current.rulesRevision + 1L,
                )
                writeUnlocked(context, updated)
                RuleEditResult.Success(updated)
            }
        } catch (error: Exception) {
            RuleEditResult.Error(error)
        }

        private fun readUnlocked(context: Context): VpnPreferences {
            val options = try {
                JSONObject(String(preferenceFile(context).readFully(), Charsets.UTF_8))
            } catch (_: FileNotFoundException) {
                return VpnPreferences()
            }
            val perApp = options.optJSONObject("perApp")
            val packages = perApp?.optJSONArray("packages") ?: JSONArray()
            val saved = options.optJSONArray("rules") ?: JSONArray()
            val rules = (0 until saved.length()).mapNotNull { index ->
                saved.optJSONObject(index)?.let { Rule(it.optString("type"), it.optString("value"), it.optString("action")) }
            }
            return VpnPreferences(
                mode = options.optString("mode", "smart"),
                tier = options.optString("tier", "auto"),
                ipv6 = options.optBoolean("ipv6", true),
                perApp = perApp?.optString("mode", "all") ?: "all",
                packages = List(packages.length()) { packages.getString(it) },
                rules = rules,
                logLevel = options.optString("logLevel", "warn"),
                prefRevision = options.optLong("prefRevision", 0L).coerceAtLeast(0L),
                rulesRevision = options.optLong("rulesRevision", 0L).coerceAtLeast(0L),
            )
        }

        private fun writeUnlocked(context: Context, prefs: VpnPreferences) {
            val body = prefs.json()
                .put("prefRevision", prefs.prefRevision)
                .put("rulesRevision", prefs.rulesRevision)
                .toString()
                .toByteArray(Charsets.UTF_8)
            preferenceFile(context).write(body)
        }
    }
}

internal fun profileHasCdn(raw: String): Boolean =
    JSONObject(Mobile.parseLink(raw)).getString("cdn").isNotEmpty()

// Always acquire an exclusive lock for every AtomicFile operation, including reads,
// because AtomicFile.openRead() can rename/delete backup files during recovery.
private fun <T> withCrossProcessLock(processLock: Any, lockFile: File, block: () -> T): T =
    synchronized(processLock) {
        lockFile.parentFile?.mkdirs()
        RandomAccessFile(lockFile, "rw").use { raf ->
            raf.channel.use { channel ->
                channel.lock(0L, Long.MAX_VALUE, false).use { block() }
            }
        }
    }

private fun AtomicFile.write(bytes: ByteArray) {
    val output = startWrite()
    try {
        output.write(bytes)
        output.flush()
        output.fd.sync()
    } catch (error: Exception) {
        failWrite(output)
        throw error
    }
    // Never invoke failWrite() once finishWrite() begins: on API 26, finishWrite()
    // removes the backup before returning, so failWrite() would delete the committed base file.
    finishWrite(output)
    // Run post-commit read-back verification outside the failWrite() catch block.
    if (!baseFile.isFile || File(baseFile.path + ".bak").exists() ||
        baseFile.length() != bytes.size.toLong() || !baseFile.readBytes().contentEquals(bytes)
    ) {
        throw IOException("Atomic write did not commit cleanly")
    }
}
