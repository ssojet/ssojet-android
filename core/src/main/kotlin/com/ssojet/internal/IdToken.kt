package com.ssojet.internal

import com.ssojet.SSOJetErrorCode
import com.ssojet.SSOJetException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.GeneralSecurityException
import java.security.Signature

private const val MAX_TOKEN_LENGTH = 16 * 1024
private const val JWS_PARTS = 3

internal fun invalidToken(
    message: String,
    cause: Throwable? = null,
): SSOJetException = SSOJetException(SSOJetErrorCode.INVALID_ID_TOKEN, message, cause = cause)

internal class DecodedJwt(
    val header: JsonObject,
    val payload: JsonObject,
    val signingInput: String,
    val signature: ByteArray,
)

private fun decodeSegment(
    segment: String,
    what: String,
): JsonObject {
    val text =
        try {
            String(Base64Url.decode(segment), Charsets.UTF_8)
        } catch (e: IllegalArgumentException) {
            throw invalidToken("ID token $what is not valid base64url", e)
        }
    return parseJsonObject(text) ?: throw invalidToken("ID token $what is not a JSON object")
}

/**
 * Splits a compact JWS and decodes header and payload. Verifies nothing: use
 * it alone only to read back a token this app already verified.
 */
internal fun decodeJwt(token: String): DecodedJwt {
    if (token.length > MAX_TOKEN_LENGTH) throw invalidToken("ID token is too large")
    val parts = token.split('.')
    if (parts.size != JWS_PARTS) throw invalidToken("ID token is not a compact JWS (it may be encrypted)")
    val (h, p, s) = parts
    if (h.isEmpty() || p.isEmpty() || s.isEmpty()) throw invalidToken("ID token has an empty segment")
    val signature =
        try {
            Base64Url.decode(s)
        } catch (e: IllegalArgumentException) {
            throw invalidToken("ID token signature is not valid base64url", e)
        }
    return DecodedJwt(decodeSegment(h, "header"), decodeSegment(p, "payload"), "$h.$p", signature)
}

internal class IdTokenCheck(
    val issuer: String,
    val clientId: String,
    val clockToleranceSeconds: Long,
    /** Required on a token from the code exchange; null on refresh. */
    val nonce: String?,
    /** On refresh, the `sub` of the signed-in user (OIDC Core section 12.2). */
    val expectedSub: String?,
    val nowSeconds: Long,
)

/** The audiences of a token, or null when `aud` is malformed. */
internal fun audiences(payload: JsonObject): List<String>? =
    when (val aud = payload["aud"]) {
        is JsonPrimitive -> if (aud.isString) listOf(aud.content) else null
        is JsonArray -> aud.map { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content ?: return null }
        else -> null
    }

/**
 * Verifies an ID token as OIDC Core section 3.1.3.7 requires: an RS256
 * signature by a key from SSOJet's JWKS, then `iss`, `aud`/`azp`, `exp`,
 * `iat`, `nbf`, `nonce` and `sub`. Claims are read only after the signature
 * checks out.
 */
internal suspend fun verifyIdToken(
    token: String,
    jwks: JwksCache,
    check: IdTokenCheck,
): JsonObject {
    val jwt = decodeJwt(token)
    val header = jwt.header

    // RS256 only, the one algorithm SSOJet signs with. This also refuses
    // `none` and every HMAC algorithm (which a public key would "verify").
    val alg = header.string("alg")
    if (alg != "RS256") throw invalidToken("ID token algorithm \"$alg\" is not accepted")
    if (header.containsKey("crit")) throw invalidToken("ID token has critical header parameters")
    if (header.containsKey("kid") && header.string("kid") == null) throw invalidToken("ID token kid is invalid")

    val key = jwks.getKey(header.string("kid")) ?: throw invalidToken("ID token is signed by an unknown key")
    val valid =
        try {
            Signature.getInstance("SHA256withRSA").run {
                initVerify(key)
                update(jwt.signingInput.toByteArray(Charsets.US_ASCII))
                verify(jwt.signature)
            }
        } catch (e: GeneralSecurityException) {
            throw invalidToken("ID token signature could not be checked", e)
        }
    if (!valid) throw invalidToken("ID token signature is invalid")

    val p = jwt.payload
    val tol = check.clockToleranceSeconds
    val now = check.nowSeconds
    if (p.string("iss") != check.issuer) throw invalidToken("ID token issuer does not match")

    val aud = audiences(p)
    if (aud == null || check.clientId !in aud) throw invalidToken("ID token audience does not include this client")
    if (p.containsKey("azp") && p.string("azp") != check.clientId) {
        throw invalidToken("ID token authorized party is another client")
    }
    if (aud.size > 1 &&
        !p.containsKey("azp")
    ) {
        throw invalidToken("ID token has several audiences and no authorized party")
    }

    val exp = p.number("exp") ?: throw invalidToken("ID token has no expiry")
    if (now > exp + tol) throw invalidToken("ID token has expired")
    val iat = p.number("iat") ?: throw invalidToken("ID token has no issue time")
    if (iat > now + tol) throw invalidToken("ID token was issued in the future")
    if (p.containsKey("nbf")) {
        val nbf = p.number("nbf") ?: throw invalidToken("ID token nbf is invalid")
        if (nbf > now + tol) throw invalidToken("ID token is not valid yet")
    }

    if (check.nonce != null && !constantTimeEquals(p.string("nonce"), check.nonce)) {
        throw invalidToken("ID token nonce does not match the sign-in request")
    }
    val sub = p.string("sub")
    if (sub.isNullOrEmpty()) throw invalidToken("ID token has no subject")
    if (check.expectedSub != null && sub != check.expectedSub) {
        throw invalidToken("Refreshed ID token is for a different user")
    }
    return p
}
