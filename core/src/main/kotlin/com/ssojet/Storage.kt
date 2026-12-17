package com.ssojet

import com.ssojet.internal.number
import com.ssojet.internal.parseJsonObject
import com.ssojet.internal.string
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.GeneralSecurityException
import java.security.MessageDigest

/** What is kept on the device between launches. */
public class StoredSession(
    public val accessToken: String,
    /** Absolute expiry of the access token, ms since the epoch. 0 when unknown (treated as expired). */
    public val expiresAtMillis: Long,
    public val refreshToken: String?,
    public val idToken: String,
) {
    override fun toString(): String =
        "StoredSession(expiresAtMillis=$expiresAtMillis, hasRefreshToken=${refreshToken != null})"
}

/** A sign-in that has opened the browser but not come back yet. Persisted so it survives process death. */
public class PendingSignIn(
    public val state: String,
    public val nonce: String,
    public val codeVerifier: String,
    public val redirectUri: String,
    public val createdAtMillis: Long,
) {
    override fun toString(): String = "PendingSignIn(createdAtMillis=$createdAtMillis)"
}

/**
 * Where the client keeps its session. On Android this is an
 * [EncryptedSessionStore] keyed by the Android Keystore. There is deliberately
 * no plaintext implementation.
 */
public interface SessionStore {
    /** False when secure storage cannot be used on this device. */
    public suspend fun isAvailable(): Boolean

    /** The stored session, or null. Throws [SSOJetException] when it exists but cannot be read. */
    public suspend fun loadSession(): StoredSession?

    public suspend fun saveSession(session: StoredSession)

    /** Deletes the session and any pending sign-in. */
    public suspend fun clear()

    public suspend fun loadPending(): PendingSignIn?

    public suspend fun savePending(pending: PendingSignIn)

    public suspend fun clearPending()
}

/** Authenticated encryption. Android: AES-256-GCM with a non-exportable Android Keystore key. */
public interface Aead {
    /** Checks that the key can be created or loaded. */
    public fun isAvailable(): Boolean

    public fun encrypt(
        plaintext: ByteArray,
        associatedData: ByteArray,
    ): ByteArray

    /** Throws [GeneralSecurityException] when the ciphertext was tampered with or the key is gone. */
    public fun decrypt(
        ciphertext: ByteArray,
        associatedData: ByteArray,
    ): ByteArray
}

/** Small named blobs. Android: atomic files in `noBackupFilesDir`. Writes must be atomic. */
public interface BlobStorage {
    public fun read(name: String): ByteArray?

    public fun write(
        name: String,
        bytes: ByteArray,
    )

    public fun delete(name: String)
}

/**
 * A [SessionStore] that encrypts the whole session as one blob with [aead],
 * so a session is always written and read as a unit (no half-written token
 * pairs after a crash during refresh-token rotation). Each blob is bound to
 * its purpose and to [namespace] through the associated data, so blobs
 * cannot be swapped.
 */
public class EncryptedSessionStore(
    private val blobs: BlobStorage,
    private val aead: Aead,
    namespace: String,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : SessionStore {
    private val mutex = Mutex()
    private val fileId: String = sha256Hex(namespace).take(FILE_ID_CHARS)
    private val sessionName = "session-$fileId"
    private val pendingName = "pending-$fileId"
    private val sessionAad = "ssojet/v1/session/$namespace".toByteArray(Charsets.UTF_8)
    private val pendingAad = "ssojet/v1/pending/$namespace".toByteArray(Charsets.UTF_8)

    override suspend fun isAvailable(): Boolean =
        withContext(io) {
            // Keystore failures surface as many unchecked exception types.
            @Suppress("TooGenericExceptionCaught", "SwallowedException")
            try {
                aead.isAvailable()
            } catch (e: Exception) {
                false
            }
        }

    override suspend fun loadSession(): StoredSession? =
        locked {
            val json = readDecrypted(sessionName, sessionAad) ?: return@locked null
            val idToken = json.string("idt")
            val access = json.string("at")
            if (idToken.isNullOrEmpty() || access == null) return@locked null
            StoredSession(
                accessToken = access,
                expiresAtMillis = json.number("exp")?.toLong() ?: 0L,
                refreshToken = json.string("rt")?.takeIf { it.isNotEmpty() },
                idToken = idToken,
            )
        }

    override suspend fun saveSession(session: StoredSession) {
        val json =
            buildJsonObject {
                put("v", 1)
                put("at", session.accessToken)
                put("exp", session.expiresAtMillis)
                session.refreshToken?.let { put("rt", it) }
                put("idt", session.idToken)
            }
        locked { writeEncrypted(sessionName, sessionAad, json.toString()) }
    }

    override suspend fun clear() {
        locked {
            var failure: Exception? = null
            for (name in listOf(sessionName, pendingName)) {
                @Suppress("TooGenericExceptionCaught")
                try {
                    blobs.delete(name)
                } catch (e: Exception) {
                    failure = e
                }
            }
            failure?.let { throw storageError("Could not clear the stored session", it) }
        }
    }

    override suspend fun loadPending(): PendingSignIn? =
        locked {
            val json =
                try {
                    readDecrypted(pendingName, pendingAad)
                } catch (_: SSOJetException) {
                    // An unreadable pending sign-in is worthless: drop it.
                    blobs.delete(pendingName)
                    null
                } ?: return@locked null
            val state = json.string("state")
            val nonce = json.string("nonce")
            val verifier = json.string("cv")
            val redirectUri = json.string("ru")
            val created = json.number("ts")?.toLong()
            if (state == null || nonce == null || verifier == null || redirectUri == null || created == null) {
                blobs.delete(pendingName)
                return@locked null
            }
            PendingSignIn(state, nonce, verifier, redirectUri, created)
        }

    override suspend fun savePending(pending: PendingSignIn) {
        val json =
            buildJsonObject {
                put("state", pending.state)
                put("nonce", pending.nonce)
                put("cv", pending.codeVerifier)
                put("ru", pending.redirectUri)
                put("ts", JsonPrimitive(pending.createdAtMillis))
            }
        locked { writeEncrypted(pendingName, pendingAad, json.toString()) }
    }

    override suspend fun clearPending() {
        locked { blobs.delete(pendingName) }
    }

    private suspend fun <T> locked(block: () -> T): T =
        mutex.withLock {
            withContext(io) {
                try {
                    block()
                } catch (e: SSOJetException) {
                    throw e
                } catch (e: java.io.IOException) {
                    throw storageError("Secure storage failed", e)
                } catch (e: GeneralSecurityException) {
                    throw storageError("Secure storage failed", e)
                }
            }
        }

    private fun readDecrypted(
        name: String,
        aad: ByteArray,
    ): kotlinx.serialization.json.JsonObject? {
        val bytes = blobs.read(name) ?: return null
        val plain =
            try {
                aead.decrypt(bytes, aad)
            } catch (e: GeneralSecurityException) {
                // E.g. the Keystore key was invalidated, or the file was altered.
                throw storageError("The stored data could not be decrypted", e)
            } catch (e: IllegalArgumentException) {
                throw storageError("The stored data is malformed", e)
            }
        return parseJsonObject(String(plain, Charsets.UTF_8))
            ?: throw storageError("The stored data is malformed", null)
    }

    private fun writeEncrypted(
        name: String,
        aad: ByteArray,
        json: String,
    ) {
        blobs.write(name, aead.encrypt(json.toByteArray(Charsets.UTF_8), aad))
    }

    private companion object {
        const val FILE_ID_CHARS = 32

        fun storageError(
            message: String,
            cause: Throwable?,
        ) = SSOJetException(SSOJetErrorCode.STORAGE_UNAVAILABLE, message, cause = cause)

        fun sha256Hex(s: String): String =
            MessageDigest
                .getInstance("SHA-256")
                .digest(s.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
    }
}
