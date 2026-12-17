package com.ssojet.internal

import com.ssojet.HttpRequest
import com.ssojet.HttpTransport
import com.ssojet.SSOJetErrorCode
import com.ssojet.SSOJetException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import java.io.IOException

internal class JsonResponse(
    val status: Int,
    /** The body, when it is a JSON object. */
    val body: JsonObject?,
)

/** JSON-over-https calls to SSOJet, with the SDK's error mapping. */
internal class HttpClient(
    private val transport: HttpTransport,
    private val timeoutMillis: Int,
) {
    suspend fun getJson(url: String): JsonResponse =
        send(
            HttpRequest(
                method = "GET",
                url = url,
                headers = mapOf("Accept" to "application/json", "Cache-Control" to "no-cache"),
            ),
        )

    suspend fun postForm(
        url: String,
        form: Map<String, String>,
    ): JsonResponse =
        send(
            HttpRequest(
                method = "POST",
                url = url,
                headers =
                    mapOf(
                        "Accept" to "application/json",
                        // Token responses must never be stored by an HTTP cache.
                        "Cache-Control" to "no-store",
                        "Content-Type" to "application/x-www-form-urlencoded",
                    ),
                body = formEncode(form).toByteArray(Charsets.UTF_8),
            ),
        )

    private suspend fun send(request: HttpRequest): JsonResponse {
        // Defence in depth: discovery already refuses non-https endpoints.
        val target = parseUrl(request.url)
        if (target == null || target.scheme != "https" || target.host.isEmpty()) {
            throw SSOJetException(SSOJetErrorCode.INVALID_CONFIG, "Refusing to send a request to a non-https URL")
        }
        val response =
            try {
                withTimeout(timeoutMillis.toLong()) { transport.execute(request, timeoutMillis) }
            } catch (e: TimeoutCancellationException) {
                throw SSOJetException(SSOJetErrorCode.NETWORK_ERROR, "Request to ${target.host} timed out", cause = e)
            } catch (e: IOException) {
                throw SSOJetException(SSOJetErrorCode.NETWORK_ERROR, "Request to ${target.host} failed", cause = e)
            }
        val text = String(response.body, Charsets.UTF_8)
        return JsonResponse(response.status, if (text.isEmpty()) null else parseJsonObject(text))
    }
}
