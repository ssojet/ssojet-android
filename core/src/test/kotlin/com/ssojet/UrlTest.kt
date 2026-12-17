package com.ssojet

import com.ssojet.internal.appendQuery
import com.ssojet.internal.encodeComponent
import com.ssojet.internal.formEncode
import com.ssojet.internal.isHttpsUrl
import com.ssojet.internal.matchesRedirectUri
import com.ssojet.internal.parseQuery
import com.ssojet.internal.parseUrl
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class UrlTest {
    @Test
    fun parsesCustomSchemeAndHttps() {
        val p = assertNotNull(parseUrl("com.example.App://callback/path?x=1#f"))
        assertEquals("com.example.app", p.scheme)
        assertEquals("callback", p.host)
        assertEquals("/path", p.path)
        assertEquals("x=1", p.query)
        assertEquals("f", p.fragment)
        val h = assertNotNull(parseUrl("https://Example.com:8443/a"))
        assertEquals("example.com", h.host)
        assertEquals("8443", h.port)
        val noAuth = assertNotNull(parseUrl("com.example:/oauth"))
        assertFalse(noAuth.hasAuthority)
        assertEquals("/oauth", noAuth.path)
        assertNull(noAuth.query)
        assertEquals("", assertNotNull(parseUrl("x://h?")).query)
    }

    @Test
    fun rejectsAmbiguousUrls() {
        for (bad in listOf(
            "",
            "no-scheme",
            "https://user@evil.com/",
            "https://evil.com\\@good.com/",
            "https://good.com /",
            "https://good.com/\u00e9",
            "https://good.com:99999999/",
            "https://good.com:abc/",
            "https://[::1]/",
            "1http://x",
            "https://x/" + "a".repeat(9000),
        )) {
            assertNull(parseUrl(bad), bad)
        }
    }

    @Test
    fun httpsCheck() {
        assertTrue(isHttpsUrl("https://a.example/x"))
        assertFalse(isHttpsUrl("http://a.example/x"))
        assertFalse(isHttpsUrl("https:///x"))
        assertFalse(isHttpsUrl("nonsense"))
    }

    @Test
    fun redirectMatchingIsExact() {
        val r = parseUrl("com.example.app://callback")!!
        assertTrue(matchesRedirectUri("com.example.app://callback?code=1&state=2", r))
        assertTrue(matchesRedirectUri("COM.EXAMPLE.APP://callback", r))
        assertFalse(matchesRedirectUri("com.example.app://callback/", r))
        assertFalse(matchesRedirectUri("com.example.app://callbackx", r))
        assertFalse(matchesRedirectUri("com.example.app://other", r))
        assertFalse(matchesRedirectUri("com.example.evil://callback", r))
        assertFalse(matchesRedirectUri("com.example.app://callback:1", r))
        assertFalse(matchesRedirectUri("com.example.app:callback", r))
        assertFalse(matchesRedirectUri("com.example.app://callback#code=1", r))
        assertFalse(matchesRedirectUri("com.example.app://user@callback", r))
        assertFalse(matchesRedirectUri("not a url", r))
        val https = parseUrl("https://app.example.com/cb")!!
        assertTrue(matchesRedirectUri("https://app.example.com/cb?code=1", https))
        assertFalse(matchesRedirectUri("https://app.example.com/cb/../cb", https))
        assertFalse(matchesRedirectUri("https://app.example.com.evil.com/cb", https))
    }

    @Test
    fun queryParsing() {
        assertEquals(mapOf("a" to "1 2", "b" to "", "c" to "x&y"), parseQuery("a=1+2&b&c=x%26y&"))
        assertEquals(emptyMap(), parseQuery(""))
        assertFailsWith<IllegalArgumentException> { parseQuery("state=a&state=b") }
        assertFailsWith<IllegalArgumentException> { parseQuery("a=%zz") }
    }

    @Test
    fun queryBuilding() {
        assertEquals(
            "https://x/a?k=v%20w&s=%2A~",
            appendQuery("https://x/a#frag", linkedMapOf("k" to "v w", "s" to "*~")),
        )
        assertEquals("https://x/a?p=1&k=v", appendQuery("https://x/a?p=1", mapOf("k" to "v")))
        assertEquals("https://x/a?k=v", appendQuery("https://x/a?", mapOf("k" to "v")))
        assertEquals("https://x/a", appendQuery("https://x/a", emptyMap()))
        assertEquals("%E2%82%AC%2F%3F", encodeComponent("\u20ac/?"))
        assertEquals("a=1+2&b=%26", formEncode(linkedMapOf("a" to "1 2", "b" to "&")))
    }
}
