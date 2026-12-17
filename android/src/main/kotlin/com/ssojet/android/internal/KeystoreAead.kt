package com.ssojet.android.internal

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.ssojet.Aead
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AES-256-GCM with a key generated inside the Android Keystore. The key
 * never leaves the Keystore (TEE, or StrongBox where the device has it and
 * the Keystore chooses it); the app process only ever sees ciphertext and
 * plaintext. The Keystore generates a fresh random IV for every encryption.
 *
 * The key does not require user authentication, so tokens can be refreshed
 * in the background; it is not exportable and is deleted with the app.
 *
 * Format: `0x01 | iv (12 bytes) | ciphertext+tag (16-byte tag)`.
 */
internal class KeystoreAead(
    private val alias: String,
    private val provider: String = ANDROID_KEYSTORE,
) : Aead {
    private val lock = Any()

    override fun isAvailable(): Boolean {
        key()
        return true
    }

    private fun key(): SecretKey =
        synchronized(lock) {
            val ks = KeyStore.getInstance(provider).apply { load(null) }
            (ks.getKey(alias, null) as? SecretKey) ?: generate()
        }

    private fun generate(): SecretKey {
        val spec =
            KeyGenParameterSpec
                .Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(KEY_BITS)
                .setRandomizedEncryptionRequired(true)
                .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, provider).run {
            init(spec)
            generateKey()
        }
    }

    override fun encrypt(
        plaintext: ByteArray,
        associatedData: ByteArray,
    ): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(associatedData)
        val ct = cipher.doFinal(plaintext)
        val iv = cipher.iv
        if (iv == null || iv.size != IV_BYTES) throw GeneralSecurityException("Unexpected IV")
        return byteArrayOf(VERSION) + iv + ct
    }

    override fun decrypt(
        ciphertext: ByteArray,
        associatedData: ByteArray,
    ): ByteArray {
        if (ciphertext.size < 1 + IV_BYTES + TAG_BYTES || ciphertext[0] != VERSION) {
            throw GeneralSecurityException("Unknown ciphertext format")
        }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, ciphertext, 1, IV_BYTES))
        cipher.updateAAD(associatedData)
        return cipher.doFinal(ciphertext, 1 + IV_BYTES, ciphertext.size - 1 - IV_BYTES)
    }

    internal companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_BITS = 256
        private const val IV_BYTES = 12
        private const val TAG_BYTES = 16
        private const val TAG_BITS = TAG_BYTES * Byte.SIZE_BITS
        private const val VERSION: Byte = 1
    }
}
