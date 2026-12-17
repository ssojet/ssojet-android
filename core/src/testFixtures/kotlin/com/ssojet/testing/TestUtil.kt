package com.ssojet.testing

import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.Base64

/** Test-side helpers, deliberately independent of the SDK's own implementations. */
object TestUtil {
    fun b64url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun s256(verifier: String): String = b64url(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))

    fun query(url: String): Map<String, String> = form(url.substringAfter('?', "").substringBefore('#'))

    fun form(body: String): Map<String, String> =
        body
            .split('&')
            .filter { it.isNotEmpty() }
            .associate {
                val k = it.substringBefore('=')
                val v = it.substringAfter('=', "")
                URLDecoder.decode(k, "UTF-8") to URLDecoder.decode(v, "UTF-8")
            }

    fun withQuery(
        base: String,
        params: Map<String, String>,
    ): String = base + "?" + params.entries.joinToString("&") { (k, v) -> "$k=${URLEncoder.encode(v, "UTF-8")}" }
}
