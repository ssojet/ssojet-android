package com.ssojet

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/** One HTTP request to SSOJet. */
public class HttpRequest(
    public val method: String,
    public val url: String,
    public val headers: Map<String, String>,
    public val body: ByteArray? = null,
) {
    // Never print the body: it can carry a code, a verifier or a refresh token.
    override fun toString(): String = "HttpRequest($method $url)"
}

/** One HTTP response. */
public class HttpResponse(
    public val status: Int,
    public val body: ByteArray,
) {
    override fun toString(): String = "HttpResponse($status, ${body.size} bytes)"
}

/**
 * Sends HTTP requests. The default, [UrlConnectionTransport], uses the
 * platform's `HttpURLConnection`; supply your own to use OkHttp, add
 * certificate pinning, or test.
 *
 * Implementations must not follow redirects, must not cache, and must throw
 * [IOException] when the request does not complete.
 */
public fun interface HttpTransport {
    public suspend fun execute(
        request: HttpRequest,
        timeoutMillis: Int,
    ): HttpResponse
}

/** [HttpTransport] over `HttpURLConnection`, run on [Dispatchers.IO]. */
public class UrlConnectionTransport : HttpTransport {
    override suspend fun execute(
        request: HttpRequest,
        timeoutMillis: Int,
    ): HttpResponse =
        runInterruptible(Dispatchers.IO) {
            val conn = URL(request.url).openConnection() as HttpURLConnection
            try {
                conn.requestMethod = request.method
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                conn.connectTimeout = timeoutMillis
                conn.readTimeout = timeoutMillis
                request.headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
                val body = request.body
                if (body != null) {
                    conn.doOutput = true
                    conn.setFixedLengthStreamingMode(body.size)
                    conn.outputStream.use { it.write(body) }
                }
                val status = conn.responseCode
                val stream = if (status >= HTTP_ERROR) conn.errorStream else conn.inputStream
                HttpResponse(status, stream?.use { readLimited(it) } ?: ByteArray(0))
            } finally {
                conn.disconnect()
            }
        }

    private companion object {
        const val HTTP_ERROR = 400
        const val MAX_BODY_BYTES = 1 shl 20
        const val BUFFER_BYTES = 8192

        fun readLimited(input: InputStream): ByteArray {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(BUFFER_BYTES)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (out.size() + n > MAX_BODY_BYTES) throw IOException("Response body is too large")
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }
}
