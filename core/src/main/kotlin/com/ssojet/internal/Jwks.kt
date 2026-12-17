package com.ssojet.internal

import com.ssojet.SSOJetErrorCode
import com.ssojet.SSOJetException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.math.BigInteger
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.RSAPublicKeySpec

/** Minimum time between two JWKS downloads, so tokens naming unknown `kid`s cannot make the app hammer SSOJet. */
internal const val JWKS_COOLDOWN_MILLIS = 30_000L
internal const val MIN_RSA_BITS = 2048

/** SSOJet's signing keys, fetched lazily and cached for the life of the client. */
internal class JwksCache(
    private val http: HttpClient,
    private val uri: suspend () -> String,
    private val now: () -> Long,
) {
    private val mutex = Mutex()

    @Volatile private var keys: Map<String, RSAPublicKey> = emptyMap()

    @Volatile private var anonymous: List<RSAPublicKey> = emptyList()
    private var lastFetch = 0L
    private var fetches = 0

    /** Number of downloads so far; for tests. */
    val fetchCount: Int get() = fetches

    /** The key for [kid], downloading the key set at most once per cooldown. */
    suspend fun getKey(kid: String?): RSAPublicKey? {
        lookup(kid)?.let { return it }
        return mutex.withLock {
            // Another caller may have downloaded while this one waited.
            lookup(kid)?.let { return@withLock it }
            if (fetches > 0 && now() - lastFetch < JWKS_COOLDOWN_MILLIS) return@withLock null
            download()
            lookup(kid)
        }
    }

    private fun lookup(kid: String?): RSAPublicKey? {
        if (kid != null) return keys[kid]
        // A token without `kid` is accepted only when exactly one key could have signed it.
        val all = keys.values + anonymous
        return all.singleOrNull()
    }

    private suspend fun download() {
        lastFetch = now()
        fetches++
        val res = http.getJson(uri())
        val list = res.body?.get("keys") as? JsonArray
        if (res.status != HTTP_OK || list == null) {
            throw SSOJetException(
                SSOJetErrorCode.INVALID_ID_TOKEN,
                "SSOJet signing keys answered ${res.status}",
                status = res.status,
            )
        }
        val byKid = HashMap<String, RSAPublicKey>()
        val noKid = ArrayList<RSAPublicKey>()
        for (element in list) {
            val jwk = element as? JsonObject
            val key = jwk?.let(::importRsaJwk)
            val kid = jwk?.string("kid")
            when {
                key == null -> Unit
                kid != null -> byKid[kid] = key
                else -> noKid.add(key)
            }
        }
        keys = byKid
        anonymous = noKid
    }
}

/** An RSA signing key usable for RS256, or null when the JWK is anything else. */
internal fun importRsaJwk(jwk: JsonObject): RSAPublicKey? {
    if (jwk.string("kty") != "RSA") return null
    if (jwk.containsKey("use") && jwk.string("use") != "sig") return null
    if (jwk.containsKey("alg") && jwk.string("alg") != "RS256") return null
    val ops = jwk["key_ops"] as? JsonArray
    if (ops != null && ops.none { (it as? JsonPrimitive)?.content == "verify" }) return null
    val n = jwk.string("n") ?: return null
    val e = jwk.string("e") ?: return null
    return try {
        val modulus = BigInteger(1, Base64Url.decode(n))
        val exponent = BigInteger(1, Base64Url.decode(e))
        if (modulus.bitLength() < MIN_RSA_BITS) return null
        KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(modulus, exponent)) as RSAPublicKey
    } catch (_: IllegalArgumentException) {
        null
    } catch (_: java.security.GeneralSecurityException) {
        null
    }
}
