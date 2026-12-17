package com.ssojet.testing

import com.ssojet.Aead
import com.ssojet.AuthBrowser
import com.ssojet.BlobStorage
import com.ssojet.BrowserResult
import java.io.IOException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class MemoryBlobs : BlobStorage {
    val files = mutableMapOf<String, ByteArray>()
    var failWrites = false
    var failDeletes = false

    override fun read(name: String): ByteArray? = files[name]?.copyOf()

    override fun write(
        name: String,
        bytes: ByteArray,
    ) {
        if (failWrites) throw IOException("disk full")
        files[name] = bytes.copyOf()
    }

    override fun delete(name: String) {
        if (failDeletes) throw IOException("read-only")
        files.remove(name)
    }
}

/** AES-256-GCM with a software key: what the Keystore does, minus the hardware. */
class SoftwareAead(
    private var key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey(),
) : Aead {
    var available = true

    fun rotateKey() {
        key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    }

    override fun isAvailable(): Boolean = available

    override fun encrypt(
        plaintext: ByteArray,
        associatedData: ByteArray,
    ): ByteArray {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        c.updateAAD(associatedData)
        return iv + c.doFinal(plaintext)
    }

    override fun decrypt(
        ciphertext: ByteArray,
        associatedData: ByteArray,
    ): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, ciphertext, 0, 12))
        c.updateAAD(associatedData)
        return c.doFinal(ciphertext, 12, ciphertext.size - 12)
    }
}

/**
 * Plays the user and the browser: reads the authorization request, asks
 * [idp] for a code, and returns to the redirect URI. [respond] can replace
 * the redirect to simulate attacks and errors.
 */
class FakeBrowser(
    private val idp: MockIdp,
    var respond: ((url: String, params: Map<String, String>, code: String) -> BrowserResult)? = null,
) : AuthBrowser {
    val opened = mutableListOf<String>()
    var lastParams: Map<String, String> = emptyMap()

    override suspend fun open(
        url: String,
        returnUri: String,
    ): BrowserResult {
        opened.add(url)
        val params = TestUtil.query(url)
        lastParams = params
        if (!url.contains("/oauth2/authorize")) return BrowserResult.Cancelled
        val code = idp.authorize(params)
        respond?.let { return it(url, params, code) }
        return BrowserResult.Redirect(
            TestUtil.withQuery(
                returnUri,
                linkedMapOf(
                    "code" to code,
                    "state" to params.getValue("state"),
                    "iss" to idp.issuer,
                ),
            ),
        )
    }
}
