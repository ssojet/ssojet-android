package com.ssojet

import com.ssojet.internal.HttpClient
import com.ssojet.internal.fetchDiscovery
import com.ssojet.testing.MockIdp
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DiscoveryTest {
    private val idp = MockIdp()
    private val http = HttpClient(idp, 5000)
    private val url = "https://acme.auth.ssojet.com/.well-known/openid-configuration"

    private suspend fun fails(
        edit: (MutableMap<String, kotlinx.serialization.json.JsonElement>) -> Unit,
        message: String,
    ) {
        idp.discoveryOverride = { doc -> JsonObject(doc.toMutableMap().also(edit)) }
        val e = assertFailsWith<SSOJetException> { fetchDiscovery(http, url, idp.issuer) }
        assertEquals(SSOJetErrorCode.DISCOVERY_FAILED, e.code)
        assertTrue(e.message!!.contains(message), e.message)
    }

    @Test
    fun readsTheDocument() =
        runTest {
            val d = fetchDiscovery(http, url, idp.issuer)
            assertEquals("https://acme.auth.ssojet.com/oauth2/token", d.tokenEndpoint)
            assertEquals("https://acme.auth.ssojet.com/oauth2/revoke", d.revocationEndpoint)
            assertEquals("https://acme.auth.ssojet.com/oauth2/logout", d.endSessionEndpoint)
            assertEquals("GET", idp.requests.single().method)
            assertEquals("no-cache", idp.requests.single().headers["Cache-Control"])
        }

    @Test
    fun ignoresOptionalEndpointsThatAreNotHttps() =
        runTest {
            idp.discoveryOverride = { doc ->
                JsonObject(
                    doc.toMutableMap().also {
                        it["end_session_endpoint"] = JsonPrimitive("http://acme.auth.ssojet.com/logout")
                        it.remove("revocation_endpoint")
                        it.remove("code_challenge_methods_supported")
                    },
                )
            }
            val d = fetchDiscovery(http, url, idp.issuer)
            assertNull(d.endSessionEndpoint)
            assertNull(d.revocationEndpoint)
        }

    @Test
    fun rejectsBadDocuments() =
        runTest {
            fails({ it["issuer"] = JsonPrimitive("https://evil.example/") }, "expected")
            fails({ it.remove("token_endpoint") }, "lacks token_endpoint")
            fails({ it["jwks_uri"] = JsonPrimitive("") }, "lacks jwks_uri")
            fails({ it["token_endpoint"] = JsonPrimitive("http://acme.auth.ssojet.com/t") }, "https")
            fails(
                { it["code_challenge_methods_supported"] = buildJsonArray { add(JsonPrimitive("plain")) } },
                "S256",
            )
            idp.discoveryOverride = null
            idp.discoveryStatus = 500
            val e = assertFailsWith<SSOJetException> { fetchDiscovery(http, url, idp.issuer) }
            assertEquals(500, e.status)
        }
}
