package com.ssojet.internal

import com.ssojet.SSOJetErrorCode
import com.ssojet.SSOJetException

/** The parts of `/.well-known/openid-configuration` the SDK uses. */
internal class Discovery(
    val issuer: String,
    val authorizationEndpoint: String,
    val tokenEndpoint: String,
    val jwksUri: String,
    val revocationEndpoint: String?,
    val endSessionEndpoint: String?,
)

private fun discoveryFailed(message: String): Nothing = throw SSOJetException(SSOJetErrorCode.DISCOVERY_FAILED, message)

/** Reads and checks the discovery document at [url]. */
internal suspend fun fetchDiscovery(
    http: HttpClient,
    url: String,
    expectedIssuer: String,
): Discovery {
    val res = http.getJson(url)
    val body = res.body
    if (res.status != HTTP_OK || body == null) {
        throw SSOJetException(
            SSOJetErrorCode.DISCOVERY_FAILED,
            "OpenID configuration answered ${res.status}",
            status = res.status,
        )
    }
    val required = listOf("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
    val values = required.associateWith { body.string(it) }
    for ((field, v) in values) {
        if (v.isNullOrEmpty()) discoveryFailed("OpenID configuration lacks $field")
    }
    // OIDC Discovery section 4.3: the issuer must be exactly the one asked about.
    if (values["issuer"] != expectedIssuer) {
        discoveryFailed("OpenID configuration is for issuer \"${values["issuer"]}\", expected \"$expectedIssuer\"")
    }
    for (field in listOf("authorization_endpoint", "token_endpoint", "jwks_uri")) {
        if (!isHttpsUrl(values.getValue(field)!!)) discoveryFailed("$field must be an https URL")
    }
    val methods = body["code_challenge_methods_supported"]
    if (methods is kotlinx.serialization.json.JsonArray) {
        val supported =
            methods.mapNotNull {
                (it as? kotlinx.serialization.json.JsonPrimitive)
                    ?.takeIf { p ->
                        p.isString
                    }?.content
            }
        if ("S256" !in supported) discoveryFailed("The server does not support PKCE with S256")
    }

    // An optional endpoint that is not https is ignored, never used.
    fun optional(field: String): String? = body.string(field)?.takeIf { isHttpsUrl(it) }
    return Discovery(
        issuer = values.getValue("issuer")!!,
        authorizationEndpoint = values.getValue("authorization_endpoint")!!,
        tokenEndpoint = values.getValue("token_endpoint")!!,
        jwksUri = values.getValue("jwks_uri")!!,
        revocationEndpoint = optional("revocation_endpoint"),
        endSessionEndpoint = optional("end_session_endpoint"),
    )
}

internal const val HTTP_OK = 200
