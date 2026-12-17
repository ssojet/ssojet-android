package com.ssojet.internal

import java.security.MessageDigest
import java.security.SecureRandom

private const val TOKEN_BYTES = 32

internal class Pkce(
    val codeVerifier: String,
    val codeChallenge: String,
) {
    val codeChallengeMethod: String get() = "S256"
}

/** Source of the random values the protocol needs. Replaceable only in tests. */
internal class Randomness(
    private val random: SecureRandom = SecureRandom(),
) {
    /** 256 bits from the platform CSPRNG, base64url (43 characters). */
    fun token(): String {
        val bytes = ByteArray(TOKEN_BYTES)
        random.nextBytes(bytes)
        return Base64Url.encode(bytes)
    }

    /** RFC 7636: a 43-character verifier and its S256 challenge. `plain` is never used. */
    fun pkce(): Pkce {
        val verifier = token()
        return Pkce(verifier, s256(verifier))
    }
}

internal fun s256(verifier: String): String =
    Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))

/** Constant-time string comparison, for `state` and `nonce`. */
internal fun constantTimeEquals(
    a: String?,
    b: String?,
): Boolean {
    if (a == null || b == null) return false
    return MessageDigest.isEqual(a.toByteArray(Charsets.UTF_8), b.toByteArray(Charsets.UTF_8))
}
