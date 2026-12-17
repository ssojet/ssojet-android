package com.ssojet

import com.ssojet.internal.HttpClient
import com.ssojet.internal.IdTokenCheck
import com.ssojet.internal.JWKS_COOLDOWN_MILLIS
import com.ssojet.internal.JwksCache
import com.ssojet.internal.decodeJwt
import com.ssojet.internal.importRsaJwk
import com.ssojet.internal.verifyIdToken
import com.ssojet.testing.Keys
import com.ssojet.testing.MockIdp
import com.ssojet.testing.b64
import com.ssojet.testing.jwk
import com.ssojet.testing.signJwt
import com.ssojet.testing.unsignedPart
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class IdTokenTest {
    private val now = 1_800_000_000L
    private var clockMillis = now * 1000
    private val idp = MockIdp(nowSeconds = { now })
    private val http = HttpClient(idp, 5000)
    private val jwks = JwksCache(http, { idp.issuer + ".well-known/jwks.json" }, { clockMillis })

    private fun check(
        nonce: String? = "n-1",
        expectedSub: String? = null,
        nowSec: Long = now,
    ) = IdTokenCheck(idp.issuer, idp.clientId, 60, nonce, expectedSub, nowSec)

    private fun token(
        header: Map<String, JsonElement> = mapOf("alg" to JsonPrimitive("RS256"), "kid" to JsonPrimitive("k1")),
        key: java.security.KeyPair = Keys.primary,
        edit: (MutableMap<String, JsonElement>) -> Unit = {},
    ): String {
        val claims =
            mutableMapOf<String, JsonElement>(
                "iss" to JsonPrimitive(idp.issuer),
                "sub" to JsonPrimitive("user-1"),
                "aud" to JsonPrimitive(idp.clientId),
                "exp" to JsonPrimitive(now + 600),
                "iat" to JsonPrimitive(now),
                "nonce" to JsonPrimitive("n-1"),
            )
        edit(claims)
        return signJwt(JsonObject(header), JsonObject(claims), key)
    }

    private suspend fun rejects(
        token: String,
        check: IdTokenCheck = check(),
        message: String,
    ) {
        val e = assertFailsWith<SSOJetException> { verifyIdToken(token, jwks, check) }
        assertEquals(SSOJetErrorCode.INVALID_ID_TOKEN, e.code)
        assertTrue(e.message!!.contains(message), "${e.message} should contain $message")
    }

    @Test
    fun acceptsAValidToken() =
        runTest {
            val claims = verifyIdToken(token(), jwks, check())
            assertEquals("user-1", (claims["sub"] as JsonPrimitive).content)
            // Within the clock tolerance.
            verifyIdToken(token { it["exp"] = JsonPrimitive(now - 30) }, jwks, check())
            verifyIdToken(token { it["iat"] = JsonPrimitive(now + 30) }, jwks, check())
            verifyIdToken(token { it["nbf"] = JsonPrimitive(now + 30) }, jwks, check())
            verifyIdToken(
                token {
                    it["aud"] =
                        buildJsonArray {
                            add(JsonPrimitive(idp.clientId))
                            add(JsonPrimitive("other"))
                        }
                    it["azp"] = JsonPrimitive(idp.clientId)
                },
                jwks,
                check(),
            )
            verifyIdToken(token { it.remove("nonce") }, jwks, check(nonce = null))
        }

    @Test
    fun rejectsBadSignatures() =
        runTest {
            rejects(token(key = Keys.secondary), message = "signature is invalid")
            val t = token()
            val tampered =
                t.substringBeforeLast('.').substringBeforeLast('.') + "." +
                    unsignedPart(buildJsonObject { put("sub", "admin") }) + "." + t.substringAfterLast('.')
            rejects(tampered, message = "signature is invalid")
            rejects(t.substringBeforeLast('.') + "." + "AAAA", message = "signature")
        }

    @Test
    fun rejectsOtherAlgorithms() =
        runTest {
            rejects(token(header = mapOf("alg" to JsonPrimitive("none"))), message = "\"none\"")
            rejects(
                token(header = mapOf("alg" to JsonPrimitive("HS256"), "kid" to JsonPrimitive("k1"))),
                message = "\"HS256\"",
            )
            rejects(
                token(header = mapOf("alg" to JsonPrimitive("RS512"), "kid" to JsonPrimitive("k1"))),
                message = "RS512",
            )
            rejects(token(header = mapOf("kid" to JsonPrimitive("k1"))), message = "\"null\"")
            // alg none with an empty signature never even parses.
            val none = "${b64("""{"alg":"none"}""")}.${b64("""{"sub":"x"}""")}."
            rejects(none, message = "empty segment")
            rejects(
                token(
                    header =
                        mapOf(
                            "alg" to JsonPrimitive("RS256"),
                            "kid" to JsonPrimitive("k1"),
                            "crit" to buildJsonArray { add(JsonPrimitive("x")) },
                        ),
                ),
                message = "critical",
            )
            rejects(
                token(header = mapOf("alg" to JsonPrimitive("RS256"), "kid" to JsonPrimitive(5))),
                message = "kid is invalid",
            )
        }

    @Test
    fun rejectsWrongClaims() =
        runTest {
            rejects(token { it["iss"] = JsonPrimitive("https://evil.example/") }, message = "issuer")
            rejects(token { it.remove("iss") }, message = "issuer")
            rejects(token { it["aud"] = JsonPrimitive("other") }, message = "audience")
            rejects(token { it["aud"] = JsonPrimitive(5) }, message = "audience")
            rejects(token { it["aud"] = buildJsonArray { add(JsonPrimitive(1)) } }, message = "audience")
            rejects(token { it.remove("aud") }, message = "audience")
            rejects(token { it["azp"] = JsonPrimitive("other") }, message = "authorized party")
            rejects(
                token {
                    it["aud"] =
                        buildJsonArray {
                            add(JsonPrimitive(idp.clientId))
                            add(JsonPrimitive("x"))
                        }
                },
                message = "several audiences",
            )
            rejects(token { it["exp"] = JsonPrimitive(now - 61) }, message = "expired")
            rejects(token { it.remove("exp") }, message = "no expiry")
            rejects(token { it["exp"] = JsonPrimitive("${now + 600}") }, message = "no expiry")
            rejects(token { it.remove("iat") }, message = "no issue time")
            rejects(token { it["iat"] = JsonPrimitive(now + 61) }, message = "future")
            rejects(token { it["nbf"] = JsonPrimitive(now + 61) }, message = "not valid yet")
            rejects(token { it["nbf"] = JsonPrimitive("soon") }, message = "nbf")
            rejects(token { it["nonce"] = JsonPrimitive("other") }, message = "nonce")
            rejects(token { it.remove("nonce") }, message = "nonce")
            rejects(token { it.remove("sub") }, check(), message = "no subject")
            rejects(token { it["sub"] = JsonPrimitive("") }, message = "no subject")
            rejects(token(), check(expectedSub = "user-2"), message = "different user")
        }

    @Test
    fun rejectsMalformedTokens() =
        runTest {
            rejects("a.b", message = "compact JWS")
            rejects("a.b.c.d.e", message = "compact JWS")
            rejects("x".repeat(17_000), message = "too large")
            rejects("!!.e30.AA", message = "header is not valid base64url")
            rejects("${b64("[]")}.e30.AA", message = "header is not a JSON object")
            rejects("${b64("""{"alg":"RS256"}""")}.${b64("nope")}.AA", message = "payload is not a JSON object")
            rejects("${b64("""{"alg":"RS256"}""")}.e30.!!", message = "signature is not valid base64url")
            assertEquals("RS256", (decodeJwt(token()).header["alg"] as JsonPrimitive).content)
        }

    @Test
    fun unknownKidRefetchesOnceThenCoolsDown() =
        runTest {
            verifyIdToken(token(), jwks, check())
            assertEquals(1, jwks.fetchCount)
            // Key rotation: a new kid triggers one refetch, which finds it.
            idp.jwksKeys = listOf(jwk(Keys.primary, "k1"), jwk(Keys.secondary, "k2"))
            clockMillis += JWKS_COOLDOWN_MILLIS + 1
            verifyIdToken(
                token(
                    header = mapOf("alg" to JsonPrimitive("RS256"), "kid" to JsonPrimitive("k2")),
                    key = Keys.secondary,
                ),
                jwks,
                check(),
            )
            assertEquals(2, jwks.fetchCount)
            // An unknown kid inside the cooldown does not refetch.
            rejects(
                token(header = mapOf("alg" to JsonPrimitive("RS256"), "kid" to JsonPrimitive("k9"))),
                message = "unknown key",
            )
            rejects(
                token(header = mapOf("alg" to JsonPrimitive("RS256"), "kid" to JsonPrimitive("k8"))),
                message = "unknown key",
            )
            assertEquals(2, jwks.fetchCount)
            // After the cooldown: exactly one more fetch.
            clockMillis += JWKS_COOLDOWN_MILLIS + 1
            rejects(
                token(header = mapOf("alg" to JsonPrimitive("RS256"), "kid" to JsonPrimitive("k9"))),
                message = "unknown key",
            )
            assertEquals(3, jwks.fetchCount)
        }

    @Test
    fun tokenWithoutKidNeedsASingleKey() =
        runTest {
            val noKid = mapOf<String, JsonElement>("alg" to JsonPrimitive("RS256"))
            idp.jwksKeys = listOf(jwk(Keys.primary, null))
            verifyIdToken(token(header = noKid), jwks, check())
            idp.jwksKeys = listOf(jwk(Keys.primary, "k1"), jwk(Keys.secondary, "k2"))
            clockMillis += JWKS_COOLDOWN_MILLIS + 1
            val fresh = JwksCache(http, { idp.issuer + ".well-known/jwks.json" }, { clockMillis })
            assertFailsWith<SSOJetException> { verifyIdToken(token(header = noKid), fresh, check()) }
        }

    @Test
    fun jwksFailures() =
        runTest {
            val broken = JwksCache(http, { idp.issuer + "missing" }, { clockMillis })
            val e = assertFailsWith<SSOJetException> { broken.getKey("k1") }
            assertEquals(404, e.status)
        }

    @Test
    fun jwkImportFilters() {
        assertNotNull(importRsaJwk(jwk(Keys.primary, "a")))
        assertNotNull(
            importRsaJwk(
                jwk(
                    Keys.primary,
                    "a",
                    mapOf(
                        "use" to JsonPrimitive("sig"),
                        "alg" to JsonPrimitive("RS256"),
                    ),
                ),
            ),
        )
        assertNull(importRsaJwk(jwk(Keys.weak, "a")), "keys under 2048 bits are refused")
        assertNull(importRsaJwk(jwk(Keys.primary, "a", mapOf("use" to JsonPrimitive("enc")))))
        assertNull(importRsaJwk(jwk(Keys.primary, "a", mapOf("alg" to JsonPrimitive("RS384")))))
        assertNull(
            importRsaJwk(
                jwk(
                    Keys.primary,
                    "a",
                    mapOf("key_ops" to buildJsonArray { add(JsonPrimitive("encrypt")) }),
                ),
            ),
        )
        assertNotNull(
            importRsaJwk(
                jwk(
                    Keys.primary,
                    "a",
                    mapOf("key_ops" to buildJsonArray { add(JsonPrimitive("verify")) }),
                ),
            ),
        )
        assertNull(importRsaJwk(buildJsonObject { put("kty", "EC") }))
        assertNull(
            importRsaJwk(
                buildJsonObject {
                    put("kty", "RSA")
                    put("e", "AQAB")
                },
            ),
        )
        assertNull(
            importRsaJwk(
                buildJsonObject {
                    put("kty", "RSA")
                    put("n", "!!")
                    put("e", "AQAB")
                },
            ),
        )
    }
}
