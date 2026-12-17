package com.ssojet.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ssojet.android.internal.FileBlobStorage
import com.ssojet.android.internal.KeystoreAead
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.GeneralSecurityException
import java.security.Key
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.SecureRandom
import java.security.Security
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import javax.crypto.KeyGeneratorSpi
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Robolectric has no AndroidKeyStore, so this stands in for it with software keys. */
object FakeKeystore {
    const val NAME = "SSOJetFakeKeyStore"
    val keys: MutableMap<String, SecretKey> = Collections.synchronizedMap(mutableMapOf())

    class Store : KeyStoreSpi() {
        override fun engineGetKey(
            alias: String,
            password: CharArray?,
        ): Key? = keys[alias]

        override fun engineGetCertificateChain(alias: String?): Array<Certificate>? = null

        override fun engineGetCertificate(alias: String?): Certificate? = null

        override fun engineGetCreationDate(alias: String?): Date? = null

        override fun engineSetKeyEntry(
            alias: String?,
            key: Key?,
            password: CharArray?,
            chain: Array<out Certificate>?,
        ) = throw UnsupportedOperationException()

        override fun engineSetKeyEntry(
            alias: String?,
            key: ByteArray?,
            chain: Array<out Certificate>?,
        ) = throw UnsupportedOperationException()

        override fun engineSetCertificateEntry(
            alias: String?,
            cert: Certificate?,
        ) = throw UnsupportedOperationException()

        override fun engineDeleteEntry(alias: String) {
            keys.remove(alias)
        }

        override fun engineAliases(): Enumeration<String> = Collections.enumeration(keys.keys.toList())

        override fun engineContainsAlias(alias: String): Boolean = keys.containsKey(alias)

        override fun engineSize(): Int = keys.size

        override fun engineIsKeyEntry(alias: String): Boolean = keys.containsKey(alias)

        override fun engineIsCertificateEntry(alias: String?): Boolean = false

        override fun engineGetCertificateAlias(cert: Certificate?): String? = null

        override fun engineStore(
            stream: java.io.OutputStream?,
            password: CharArray?,
        ) = Unit

        override fun engineLoad(
            stream: java.io.InputStream?,
            password: CharArray?,
        ) = Unit
    }

    class Generator : KeyGeneratorSpi() {
        private var alias: String? = null

        override fun engineInit(random: SecureRandom?) = throw UnsupportedOperationException()

        override fun engineInit(
            params: AlgorithmParameterSpec?,
            random: SecureRandom?,
        ) {
            val spec = params as KeyGenParameterSpec
            check(spec.keySize == 256)
            check(spec.blockModes.toList() == listOf("GCM"))
            check(spec.isRandomizedEncryptionRequired)
            alias = spec.keystoreAlias
        }

        override fun engineInit(
            keysize: Int,
            random: SecureRandom?,
        ) = throw UnsupportedOperationException()

        override fun engineGenerateKey(): SecretKey {
            val key = SecretKeySpec(ByteArray(32).also { SecureRandom().nextBytes(it) }, "AES")
            keys[alias!!] = key
            return key
        }
    }

    fun install() {
        if (Security.getProvider(NAME) == null) {
            Security.addProvider(
                @Suppress("DEPRECATION") // The (String, String, String) constructor is not in the Android API.
                object : Provider(NAME, 1.0, "test") {
                    init {
                        put("KeyStore.$NAME", Store::class.java.name)
                        put("KeyGenerator.AES", Generator::class.java.name)
                    }
                },
            )
        }
    }
}

@RunWith(AndroidJUnit4::class)
class StorageAndroidTest {
    private val context: Context = ApplicationProvider.getApplicationContext()

    @Test
    fun keystoreAeadRoundTripsAndAuthenticates() {
        FakeKeystore.install()
        val aead = KeystoreAead("alias-1", FakeKeystore.NAME)
        assertTrue(aead.isAvailable())
        val ct = aead.encrypt("hello".toByteArray(), "aad".toByteArray())
        assertContentEquals("hello".toByteArray(), aead.decrypt(ct, "aad".toByteArray()))
        // A new IV every time.
        assertFalse(ct.contentEquals(aead.encrypt("hello".toByteArray(), "aad".toByteArray())))
        assertFailsWith<GeneralSecurityException> { aead.decrypt(ct, "other".toByteArray()) }
        val tampered = ct.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertFailsWith<GeneralSecurityException> { aead.decrypt(tampered, "aad".toByteArray()) }
        assertFailsWith<GeneralSecurityException> {
            aead.decrypt(byteArrayOf(2) + ct.copyOfRange(1, ct.size), "aad".toByteArray())
        }
        assertFailsWith<GeneralSecurityException> { aead.decrypt(byteArrayOf(1, 2, 3), "aad".toByteArray()) }
        // The key is reused, not regenerated.
        val again = KeystoreAead("alias-1", FakeKeystore.NAME)
        assertContentEquals("hello".toByteArray(), again.decrypt(ct, "aad".toByteArray()))
        // A lost key (e.g. Keystore wiped) makes old ciphertext unreadable.
        FakeKeystore.keys.remove("alias-1")
        assertFailsWith<GeneralSecurityException> { again.decrypt(ct, "aad".toByteArray()) }
    }

    @Test
    fun fileBlobStorage() {
        val dir = File(context.noBackupFilesDir, "ssojet-test")
        val blobs = FileBlobStorage(dir)
        val name = "session-" + "a".repeat(32)
        assertNull(blobs.read(name))
        blobs.write(name, byteArrayOf(1, 2, 3))
        assertContentEquals(byteArrayOf(1, 2, 3), blobs.read(name))
        blobs.write(name, byteArrayOf(4))
        assertContentEquals(byteArrayOf(4), blobs.read(name))
        blobs.delete(name)
        assertNull(blobs.read(name))
        assertFailsWith<IllegalArgumentException> { blobs.read("../escape") }
        val blocked = File(context.cacheDir, "not-a-dir").apply { writeText("x") }
        assertFailsWith<java.io.IOException> { FileBlobStorage(File(blocked, "sub")).write(name, byteArrayOf(1)) }
    }

    @Test
    fun defaultStorageIsExcludedFromBackup() {
        val blobs = SSOJet.defaultBlobs(context)
        blobs.write("session-" + "b".repeat(32), byteArrayOf(9))
        assertTrue(File(context.noBackupFilesDir, "ssojet/session-" + "b".repeat(32)).exists())
    }
}
