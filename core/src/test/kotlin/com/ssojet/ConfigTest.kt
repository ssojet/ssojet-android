package com.ssojet

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ConfigTest {
    private fun cfg(
        domain: String = "acme.auth.ssojet.com",
        redirectUri: String = "com.example.app://callback",
        issuer: String? = null,
        scope: String = SSOJetConfig.DEFAULT_SCOPE,
        params: Map<String, String> = emptyMap(),
        post: String? = null,
        tol: Long = 60,
        leeway: Long = 60,
        timeout: Int = 1000,
        clientId: String = "cid",
    ) = SSOJetConfig(domain, clientId, redirectUri, scope, issuer, params, post, tol, leeway, timeout)

    private fun invalid(block: () -> Unit) {
        val e = assertFailsWith<SSOJetException> { block() }
        assertEquals(SSOJetErrorCode.INVALID_CONFIG, e.code)
    }

    @Test
    fun defaults() {
        val c = cfg(domain = " HTTPS://Acme.Auth.SSOJet.com// ")
        assertEquals("acme.auth.ssojet.com", c.domain)
        assertEquals("https://acme.auth.ssojet.com/", c.issuer)
        assertEquals("https://acme.auth.ssojet.com/.well-known/openid-configuration", c.discoveryUrl)
        assertEquals("com.example.app://callback", c.postLogoutRedirectUri)
        assertEquals("openid profile email offline_access", c.scope)
        assertFalse(c.toString().contains("secret"))
        assertTrue(c.toString().contains("acme.auth.ssojet.com"))
    }

    @Test
    fun issuerResolution() {
        val v1 = cfg(issuer = "https://acme.auth.ssojet.com/v1")
        assertEquals("https://acme.auth.ssojet.com/v1/", v1.issuer)
        assertEquals("https://acme.auth.ssojet.com/v1/.well-known/openid-configuration", v1.discoveryUrl)
        val custom = cfg(issuer = "https://tokens.example.com")
        assertEquals("https://tokens.example.com", custom.issuer)
        assertEquals("https://acme.auth.ssojet.com/.well-known/openid-configuration", custom.discoveryUrl)
        val port = cfg(domain = "localhost:8443", issuer = "https://localhost:8443/")
        assertEquals("https://localhost:8443/", port.issuer)
        invalid { cfg(issuer = "http://acme.auth.ssojet.com/") }
        invalid { cfg(issuer = "https://acme.auth.ssojet.com/?x") }
        invalid { cfg(issuer = "  ") }
    }

    @Test
    fun scopeAndParams() {
        assertEquals("openid email", cfg(scope = "  openid\t email ").scope)
        invalid { cfg(scope = "profile email") }
        invalid { cfg(params = mapOf("state" to "x")) }
        invalid { cfg(params = mapOf("code_challenge_method" to "plain")) }
        assertEquals(mapOf("ui_locales" to "de"), cfg(params = mapOf("ui_locales" to "de")).authorizationParams)
    }

    @Test
    fun rejectsBadValues() {
        invalid { cfg(domain = "") }
        invalid { cfg(domain = "http://acme.com") }
        invalid { cfg(domain = "acme.com/path") }
        invalid { cfg(clientId = " ") }
        invalid { cfg(redirectUri = "") }
        invalid { cfg(redirectUri = "http://localhost/cb") }
        invalid { cfg(redirectUri = "javascript://x") }
        invalid { cfg(redirectUri = "intent://x") }
        invalid { cfg(redirectUri = "https:///cb") }
        invalid { cfg(redirectUri = "com.example.app://cb?x=1") }
        invalid { cfg(redirectUri = "com.example.app://cb#x") }
        invalid { cfg(redirectUri = "com.example.app:") }
        invalid { cfg(redirectUri = "not a uri") }
        invalid { cfg(post = "http://x/") }
        invalid { cfg(tol = -1) }
        invalid { cfg(tol = 301) }
        invalid { cfg(leeway = -1) }
        invalid { cfg(timeout = 0) }
    }

    @Test
    fun acceptsAppLinksAndPathOnlySchemes() {
        cfg(redirectUri = "https://app.example.com/ssojet/callback")
        cfg(redirectUri = "com.example.app:/oauth2redirect")
        assertEquals("com.example.app://logout", cfg(post = "com.example.app://logout").postLogoutRedirectUri)
    }
}
