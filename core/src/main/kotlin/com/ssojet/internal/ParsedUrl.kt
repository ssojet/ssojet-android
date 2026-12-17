package com.ssojet.internal

import java.net.URLDecoder
import java.net.URLEncoder

/**
 * A strictly parsed absolute URI. Security decisions (is this https, is this
 * our redirect URI) rest on this parser rather than `java.net.URI` or
 * `android.net.Uri`, which are lenient in different ways.
 */
internal data class ParsedUrl(
    /** Lower-cased, without the colon. */
    val scheme: String,
    /** Lower-cased host (no userinfo, no port). Empty when there is no authority. */
    val host: String,
    /** Port digits, or empty. */
    val port: String,
    /** Whether the URL has a `//authority` part at all. */
    val hasAuthority: Boolean,
    val path: String,
    /** Raw query without `?`; null when there is no `?`. */
    val query: String?,
    /** Raw fragment without `#`; null when there is no `#`. */
    val fragment: String?,
)

// RFC 3986 Appendix B, with the scheme mandatory and RFC 3986 section 3.1 syntax.
private val URI_PATTERN = Regex("^([a-zA-Z][a-zA-Z0-9+.-]*):(//([^/?#]*))?([^?#]*)(\\?([^#]*))?(#(.*))?$")
private val HOST_PATTERN = Regex("^[a-zA-Z0-9.-]*$")
private val PORT_PATTERN = Regex("^[0-9]{1,5}$")
private val PRINTABLE_ASCII = Regex("^[\\x21-\\x7e]+$")
private const val MAX_URL_LENGTH = 8192

// Capture groups of URI_PATTERN.
private const val G_SCHEME = 1
private const val G_AUTHORITY = 3
private const val G_PATH = 4
private const val G_HAS_QUERY = 5
private const val G_QUERY = 6
private const val G_HAS_FRAGMENT = 7
private const val G_FRAGMENT = 8

/** Parses [url], or returns null for anything that is not a clean absolute URI. */
internal fun parseUrl(url: String): ParsedUrl? {
    // No whitespace, control characters, backslashes or non-ASCII: each is
    // read differently by different URL parsers.
    if (url.length > MAX_URL_LENGTH || !PRINTABLE_ASCII.matches(url) || url.contains('\\')) return null
    val m = URI_PATTERN.matchEntire(url) ?: return null
    val g = m.groups
    val authority = g[G_AUTHORITY]?.value
    var host = ""
    var port = ""
    if (authority != null) {
        if (authority.contains('@')) return null
        val colon = authority.lastIndexOf(':')
        if (colon >= 0) {
            host = authority.substring(0, colon)
            port = authority.substring(colon + 1)
            if (!PORT_PATTERN.matches(port)) return null
        } else {
            host = authority
        }
        if (!HOST_PATTERN.matches(host)) return null
    }
    return ParsedUrl(
        scheme = g[G_SCHEME]!!.value.lowercase(),
        host = host.lowercase(),
        port = port,
        hasAuthority = authority != null,
        path = g[G_PATH]?.value ?: "",
        query = if (g[G_HAS_QUERY] == null) null else g[G_QUERY]?.value ?: "",
        fragment = if (g[G_HAS_FRAGMENT] == null) null else g[G_FRAGMENT]?.value ?: "",
    )
}

/** True for an `https://host...` URL with a host. */
internal fun isHttpsUrl(url: String): Boolean {
    val p = parseUrl(url) ?: return false
    return p.scheme == "https" && p.host.isNotEmpty()
}

/**
 * Parses an `application/x-www-form-urlencoded` query. Throws
 * [IllegalArgumentException] on a malformed escape or a repeated parameter
 * (RFC 6749 section 3.1: parameters MUST NOT be repeated).
 */
internal fun parseQuery(query: String): Map<String, String> {
    val out = LinkedHashMap<String, String>()
    if (query.isEmpty()) return out
    for (pair in query.split('&')) {
        if (pair.isEmpty()) continue
        val eq = pair.indexOf('=')
        val key = formDecode(if (eq < 0) pair else pair.substring(0, eq))
        val value = if (eq < 0) "" else formDecode(pair.substring(eq + 1))
        require(!out.containsKey(key)) { "A parameter appears more than once" }
        out[key] = value
    }
    return out
}

private fun formDecode(s: String): String = URLDecoder.decode(s, "UTF-8")

/** Percent-encodes [s] as `encodeURIComponent` does, with `%20` for space. */
internal fun encodeComponent(s: String): String =
    URLEncoder
        .encode(s, "UTF-8")
        .replace("+", "%20")
        .replace("*", "%2A")
        .replace("%7E", "~")

/** `application/x-www-form-urlencoded` body for [form]. */
internal fun formEncode(form: Map<String, String>): String =
    form.entries.joinToString("&") { (k, v) -> "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}" }

/** [url] with [params] appended to its query string; any fragment is dropped. */
internal fun appendQuery(
    url: String,
    params: Map<String, String>,
): String {
    val hash = url.indexOf('#')
    val base = if (hash < 0) url else url.substring(0, hash)
    val query = params.entries.joinToString("&") { (k, v) -> "${encodeComponent(k)}=${encodeComponent(v)}" }
    if (query.isEmpty()) return base
    val sep =
        when {
            !base.contains('?') -> "?"
            base.endsWith('?') || base.endsWith('&') -> ""
            else -> "&"
        }
    return "$base$sep$query"
}

/**
 * True when [received] is the redirect URI: same scheme, host, port and path,
 * compared exactly (RFC 8252 section 8.10; OAuth 2.0 Security BCP). Only the
 * query, which carries the response, may differ; a fragment is refused.
 */
internal fun matchesRedirectUri(
    received: String,
    redirect: ParsedUrl,
): Boolean {
    val p = parseUrl(received) ?: return false
    return p.scheme == redirect.scheme &&
        p.hasAuthority == redirect.hasAuthority &&
        p.host == redirect.host &&
        p.port == redirect.port &&
        p.path == redirect.path &&
        p.fragment == null
}
