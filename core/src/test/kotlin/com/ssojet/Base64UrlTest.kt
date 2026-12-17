package com.ssojet

import com.ssojet.internal.Base64Url
import com.ssojet.internal.Randomness
import com.ssojet.internal.constantTimeEquals
import com.ssojet.internal.s256
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class Base64UrlTest {
    @Test
    fun matchesRfc4648Vectors() {
        val vectors =
            listOf(
                "" to "",
                "f" to "Zg",
                "fo" to "Zm8",
                "foo" to "Zm9v",
                "foob" to "Zm9vYg",
                "fooba" to "Zm9vYmE",
            )
        for ((plain, enc) in vectors) {
            assertEquals(enc, Base64Url.encode(plain.toByteArray()))
            assertEquals(plain, String(Base64Url.decode(enc)))
        }
        assertEquals("-_8", Base64Url.encode(byteArrayOf(0xfb.toByte(), 0xff.toByte())))
        assertEquals("+/8=", Base64Url.encodeStd(byteArrayOf(0xfb.toByte(), 0xff.toByte())))
        assertContentEquals(byteArrayOf(0xfb.toByte(), 0xff.toByte()), Base64Url.decodeStd("+/8="))
    }

    @Test
    fun roundTripsRandomBytes() {
        val r = java.util.Random(1)
        repeat(200) {
            val b = ByteArray(r.nextInt(70)).also { r.nextBytes(it) }
            assertContentEquals(b, Base64Url.decode(Base64Url.encode(b)))
            assertContentEquals(b, Base64Url.decodeStd(Base64Url.encodeStd(b)))
        }
    }

    @Test
    fun rejectsInvalidInput() {
        for (bad in listOf("Zg=", "Z", "Zm+v", "Zm/v", "Zh", "Zm\u00e9v", "a b")) {
            assertFailsWith<IllegalArgumentException>(bad) { Base64Url.decode(bad) }
        }
        assertFailsWith<IllegalArgumentException> { Base64Url.decodeStd("Zg") }
        assertFailsWith<IllegalArgumentException> { Base64Url.decodeStd("Z===") }
    }

    @Test
    fun pkceMatchesRfc7636AppendixB() {
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
        val pkce = Randomness().pkce()
        assertEquals(43, pkce.codeVerifier.length)
        assertEquals(s256(pkce.codeVerifier), pkce.codeChallenge)
        assertEquals("S256", pkce.codeChallengeMethod)
    }

    @Test
    fun tokensAreRandom() {
        val r = Randomness()
        val tokens = (1..100).map { r.token() }.toSet()
        assertEquals(100, tokens.size)
        assertTrue(tokens.all { it.length == 43 })
        assertNotEquals(r.token(), r.token())
    }

    @Test
    fun constantTimeComparison() {
        assertTrue(constantTimeEquals("abc", "abc"))
        assertFalse(constantTimeEquals("abc", "abd"))
        assertFalse(constantTimeEquals("abc", "ab"))
        assertFalse(constantTimeEquals(null, "a"))
        assertFalse(constantTimeEquals("a", null))
    }
}
