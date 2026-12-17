package com.ssojet

import com.ssojet.testing.MemoryBlobs
import com.ssojet.testing.SoftwareAead
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class StorageTest {
    private val blobs = MemoryBlobs()
    private val aead = SoftwareAead()
    private val store = EncryptedSessionStore(blobs, aead, "client-1", Dispatchers.Unconfined)
    private val session = StoredSession("at-secret", 1234L, "rt-secret", "id.token.here")

    @Test
    fun roundTripsEncrypted() =
        runTest {
            assertTrue(store.isAvailable())
            assertNull(store.loadSession())
            store.saveSession(session)
            val raw = blobs.files.values.single()
            val text = String(raw, Charsets.ISO_8859_1)
            assertFalse(text.contains("secret"), "tokens must not be stored in plaintext")
            val loaded = store.loadSession()!!
            assertEquals("at-secret", loaded.accessToken)
            assertEquals(1234L, loaded.expiresAtMillis)
            assertEquals("rt-secret", loaded.refreshToken)
            assertEquals("id.token.here", loaded.idToken)
            assertFalse(loaded.toString().contains("secret"))
            store.saveSession(StoredSession("at2", 0, null, "idt"))
            assertNull(store.loadSession()!!.refreshToken)
        }

    @Test
    fun pendingRoundTripAndClear() =
        runTest {
            store.savePending(PendingSignIn("s", "n", "verifier", "x://cb", 99))
            val p = store.loadPending()!!
            assertEquals("verifier", p.codeVerifier)
            assertEquals(99, p.createdAtMillis)
            assertFalse(p.toString().contains("verifier"))
            store.saveSession(session)
            store.clear()
            assertNull(store.loadPending())
            assertNull(store.loadSession())
            assertTrue(blobs.files.isEmpty())
            store.savePending(PendingSignIn("s", "n", "v", "x://cb", 1))
            store.clearPending()
            assertNull(store.loadPending())
        }

    @Test
    fun tamperingIsDetected() =
        runTest {
            store.saveSession(session)
            val name = blobs.files.keys.single()
            val bytes = blobs.files.getValue(name)
            bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
            blobs.files[name] = bytes
            val e = assertFailsWith<SSOJetException> { store.loadSession() }
            assertEquals(SSOJetErrorCode.STORAGE_UNAVAILABLE, e.code)
        }

    @Test
    fun blobsCannotBeSwappedBetweenPurposesOrClients() =
        runTest {
            store.saveSession(session)
            val sessionName = blobs.files.keys.single()
            val original = blobs.files.getValue(sessionName)
            // Another client's store (same key) cannot read this one's data.
            val other = EncryptedSessionStore(blobs, aead, "client-2", Dispatchers.Unconfined)
            other.saveSession(session)
            val otherName = blobs.files.keys.single { it != sessionName }
            blobs.files[otherName] = original
            assertFailsWith<SSOJetException> { other.loadSession() }
            // A pending blob put where the session goes fails authentication.
            store.savePending(PendingSignIn("s", "n", "v", "x://cb", 1))
            val pendingName = blobs.files.keys.single { it.startsWith("pending") }
            blobs.files[sessionName] = blobs.files.getValue(pendingName)
            assertFailsWith<SSOJetException> { store.loadSession() }
        }

    @Test
    fun lostKeyMakesDataUnreadable() =
        runTest {
            store.saveSession(session)
            store.savePending(PendingSignIn("s", "n", "v", "x://cb", 1))
            aead.rotateKey()
            assertFailsWith<SSOJetException> { store.loadSession() }
            // An unreadable pending sign-in is dropped, not thrown.
            assertNull(store.loadPending())
        }

    @Test
    fun malformedPlaintextIsRejected() =
        runTest {
            store.saveSession(session)
            val real = blobs.files.keys.single()
            blobs.files[real] = aead.encrypt("not json".toByteArray(), "ssojet/v1/session/client-1".toByteArray())
            assertFailsWith<SSOJetException> { store.loadSession() }
            blobs.files[real] = aead.encrypt("{\"at\":\"a\"}".toByteArray(), "ssojet/v1/session/client-1".toByteArray())
            assertNull(store.loadSession())
            blobs.files[real] = byteArrayOf(1, 2)
            assertFailsWith<SSOJetException> { store.loadSession() }
            store.savePending(PendingSignIn("s", "n", "v", "x://cb", 1))
            val pending = blobs.files.keys.first { it.startsWith("pending") }
            blobs.files[pending] =
                aead.encrypt("{\"state\":\"s\"}".toByteArray(), "ssojet/v1/pending/client-1".toByteArray())
            assertNull(store.loadPending())
            assertFalse(blobs.files.containsKey(pending))
        }

    @Test
    fun ioFailuresBecomeStorageErrors() =
        runTest {
            blobs.failWrites = true
            assertEquals(
                SSOJetErrorCode.STORAGE_UNAVAILABLE,
                assertFailsWith<SSOJetException> { store.saveSession(session) }.code,
            )
            blobs.failWrites = false
            store.saveSession(session)
            blobs.failDeletes = true
            assertEquals(SSOJetErrorCode.STORAGE_UNAVAILABLE, assertFailsWith<SSOJetException> { store.clear() }.code)
            aead.available = false
            assertFalse(store.isAvailable())
            val throwing =
                EncryptedSessionStore(
                    blobs,
                    object : Aead by aead {
                        override fun isAvailable(): Boolean = throw IllegalStateException("keystore broken")
                    },
                    "c",
                    Dispatchers.Unconfined,
                )
            assertFalse(throwing.isAvailable())
        }
}
