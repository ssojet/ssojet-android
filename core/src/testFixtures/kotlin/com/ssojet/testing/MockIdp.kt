package com.ssojet.testing

import com.ssojet.HttpRequest
import com.ssojet.HttpResponse
import com.ssojet.HttpTransport
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.IOException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.util.Collections

/** Generates RSA keys once per test run; 2048-bit generation is slow. */
object Keys {
    private fun gen(bits: Int): KeyPair =
        KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()

    val primary: KeyPair by lazy { gen(2048) }
    val secondary: KeyPair by lazy { gen(2048) }
    val weak: KeyPair by lazy { gen(1024) }
}

fun b64(s: String): String = TestUtil.b64url(s.toByteArray())

fun unsignedPart(json: JsonObject): String = b64(json.toString())

/** Signs a compact JWS with RS256. */
fun signJwt(
    header: JsonObject,
    payload: JsonObject,
    key: KeyPair = Keys.primary,
): String {
    val input = "${unsignedPart(header)}.${unsignedPart(payload)}"
    val sig =
        Signature.getInstance("SHA256withRSA").run {
            initSign(key.private)
            update(input.toByteArray())
            sign()
        }
    return "$input.${TestUtil.b64url(sig)}"
}

fun jwk(
    key: KeyPair,
    kid: String?,
    extra: Map<String, JsonElement> = emptyMap(),
): JsonObject {
    val pub = key.public as RSAPublicKey

    fun unsigned(b: java.math.BigInteger): String {
        val bytes = b.toByteArray()
        return TestUtil.b64url(if (bytes[0] == 0.toByte()) bytes.copyOfRange(1, bytes.size) else bytes)
    }
    return buildJsonObject {
        put("kty", "RSA")
        kid?.let { put("kid", it) }
        put("n", unsigned(pub.modulus))
        put("e", unsigned(pub.publicExponent))
        extra.forEach { (k, v) -> put(k, v) }
    }
}

/**
 * An in-process OIDC provider: discovery, JWKS, token (authorization code
 * with real PKCE S256 checking, and refresh with rotation) and revocation.
 */
class MockIdp(
    val domain: String = "acme.auth.ssojet.com",
    val clientId: String = "client-123",
    var nowSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
) : HttpTransport {
    val issuer = "https://$domain/"
    val requests: MutableList<HttpRequest> = Collections.synchronizedList(mutableListOf())
    var discoveryOverride: ((JsonObject) -> JsonObject)? = null
    var discoveryStatus = 200
    var jwksKeys: List<JsonObject> = listOf(jwk(Keys.primary, "k1"))
    var signingKey: KeyPair = Keys.primary
    var kid: String? = "k1"
    var sub = "user-1"
    var claimsOverride: (MutableMap<String, JsonElement>) -> Unit = {}
    var tokenFailure: Pair<Int, String?>? = null
    var refreshFailure: Pair<Int, String?>? = null
    var networkDown = false
    var expiresIn: JsonElement? = JsonPrimitive(3600)
    var issueIdTokenOnRefresh = true
    var rotateRefreshTokens = true
    var refreshGate: kotlinx.coroutines.CompletableDeferred<Unit>? = null

    private val codes = Collections.synchronizedMap(mutableMapOf<String, Triple<String, String, String>>())
    val validRefreshTokens: MutableSet<String> = Collections.synchronizedSet(mutableSetOf())
    var revoked: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private var counter = 0

    val tokenRequests: List<Map<String, String>>
        get() = requests.filter { it.url.endsWith("/oauth2/token") }.map { form(it) }

    fun form(r: HttpRequest): Map<String, String> = TestUtil.form(String(r.body ?: ByteArray(0)))

    /** Called by the fake browser: issues a code bound to the request's PKCE challenge and nonce. */
    fun authorize(params: Map<String, String>): String {
        val code = "code-${++counter}"
        codes[code] =
            Triple(params.getValue("code_challenge"), params.getValue("nonce"), params.getValue("redirect_uri"))
        return code
    }

    fun idToken(nonce: String?): String {
        val now = nowSeconds()
        val claims =
            mutableMapOf<String, JsonElement>(
                "iss" to JsonPrimitive(issuer),
                "sub" to JsonPrimitive(sub),
                "aud" to JsonPrimitive(clientId),
                "exp" to JsonPrimitive(now + 3600),
                "iat" to JsonPrimitive(now),
                "email" to JsonPrimitive("jane@example.com"),
                "name" to JsonPrimitive("Jane"),
                "org" to buildJsonObject { put("id", "o1") },
            )
        nonce?.let { claims["nonce"] = JsonPrimitive(it) }
        claimsOverride(claims)
        val header =
            buildJsonObject {
                put("alg", "RS256")
                put("typ", "JWT")
                kid?.let { put("kid", it) }
            }
        return signJwt(header, JsonObject(claims), signingKey)
    }

    private fun json(
        status: Int,
        body: JsonObject,
    ) = HttpResponse(status, body.toString().toByteArray())

    private fun error(
        status: Int,
        error: String?,
    ) = HttpResponse(status, (error?.let { buildJsonObject { put("error", it) }.toString() } ?: "").toByteArray())

    private fun tokens(nonce: String?): JsonObject {
        val rt = "rt-${++counter}"
        validRefreshTokens.add(rt)
        return buildJsonObject {
            put("access_token", "at-$counter")
            put("token_type", "Bearer")
            expiresIn?.let { put("expires_in", it) }
            put("refresh_token", rt)
            put("id_token", idToken(nonce))
        }
    }

    override suspend fun execute(
        request: HttpRequest,
        timeoutMillis: Int,
    ): HttpResponse {
        requests.add(request)
        if (networkDown) throw IOException("offline")
        val path = request.url.removePrefix("https://$domain")
        return when (path) {
            "/.well-known/openid-configuration" -> {
                val doc =
                    buildJsonObject {
                        put("issuer", issuer)
                        put("authorization_endpoint", "${issuer}oauth2/authorize")
                        put("token_endpoint", "${issuer}oauth2/token")
                        put("jwks_uri", "$issuer.well-known/jwks.json")
                        put("revocation_endpoint", "${issuer}oauth2/revoke")
                        put("end_session_endpoint", "${issuer}oauth2/logout")
                        put("code_challenge_methods_supported", buildJsonArray { add(JsonPrimitive("S256")) })
                    }
                json(discoveryStatus, discoveryOverride?.invoke(doc) ?: doc)
            }

            "/.well-known/jwks.json" -> {
                json(200, buildJsonObject { put("keys", buildJsonArray { jwksKeys.forEach { add(it) } }) })
            }

            "/oauth2/token" -> {
                token(form(request))
            }

            "/oauth2/revoke" -> {
                revoked.add(form(request).getValue("token"))
                HttpResponse(200, ByteArray(0))
            }

            else -> {
                HttpResponse(404, ByteArray(0))
            }
        }
    }

    private suspend fun token(f: Map<String, String>): HttpResponse {
        if (f["client_id"] != clientId) return error(401, "invalid_client")
        if (f.containsKey("client_secret")) return error(400, "invalid_request")
        return when (f["grant_type"]) {
            "authorization_code" -> {
                tokenFailure?.let { return error(it.first, it.second) }
                val entry = codes.remove(f["code"]) ?: return error(400, "invalid_grant")
                val (challenge, nonce, redirect) = entry
                if (f["redirect_uri"] != redirect) return error(400, "invalid_grant")
                val verifier = f["code_verifier"] ?: return error(400, "invalid_grant")
                if (TestUtil.s256(verifier) != challenge) return error(400, "invalid_grant")
                json(200, tokens(nonce))
            }

            "refresh_token" -> {
                refreshGate?.await()
                refreshFailure?.let { return error(it.first, it.second) }
                val rt = f["refresh_token"]
                if (rt == null || !validRefreshTokens.contains(rt)) return error(400, "invalid_grant")
                val body = tokens(null)
                val out =
                    buildJsonObject {
                        body.forEach { (k, v) ->
                            if (k == "id_token" && !issueIdTokenOnRefresh) return@forEach
                            if (k == "refresh_token" && !rotateRefreshTokens) return@forEach
                            put(k, v)
                        }
                    }
                if (rotateRefreshTokens) validRefreshTokens.remove(rt) else validRefreshTokens.add(rt)
                json(200, out)
            }

            else -> {
                error(400, "unsupported_grant_type")
            }
        }
    }
}
