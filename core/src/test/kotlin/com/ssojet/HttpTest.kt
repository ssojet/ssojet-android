package com.ssojet

import com.ssojet.internal.HttpClient
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import java.io.IOException
import java.net.InetSocketAddress
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class HttpTest {
    private val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    private val base get() = "http://127.0.0.1:${server.address.port}"
    private var lastBody = ""
    private var lastHeaders = mapOf<String, String>()

    init {
        server.createContext("/ok") { ex ->
            lastBody = ex.requestBody.readBytes().decodeToString()
            lastHeaders = ex.requestHeaders.mapValues { it.value.first() }
            val out = """{"ok":true}""".toByteArray()
            ex.sendResponseHeaders(200, out.size.toLong())
            ex.responseBody.use { it.write(out) }
        }
        server.createContext("/fail") { ex ->
            val out = """{"error":"invalid_grant"}""".toByteArray()
            ex.sendResponseHeaders(400, out.size.toLong())
            ex.responseBody.use { it.write(out) }
        }
        server.createContext("/redirect") { ex ->
            ex.responseHeaders.add("Location", "$base/ok")
            ex.sendResponseHeaders(302, -1)
            ex.close()
        }
        server.createContext("/huge") { ex ->
            ex.sendResponseHeaders(200, 0)
            ex.responseBody.use { out -> repeat(1100) { out.write(ByteArray(1024)) } }
        }
        server.start()
    }

    @AfterTest
    fun stop() = server.stop(0)

    @Test
    fun urlConnectionTransportSendsAndReceives() =
        runBlocking {
            val t = UrlConnectionTransport()
            val res =
                t.execute(
                    HttpRequest(
                        "POST",
                        "$base/ok",
                        mapOf("Content-Type" to "application/x-www-form-urlencoded"),
                        "a=1".toByteArray(),
                    ),
                    5000,
                )
            assertEquals(200, res.status)
            assertEquals("""{"ok":true}""", res.body.decodeToString())
            assertEquals("a=1", lastBody)
            assertEquals("application/x-www-form-urlencoded", lastHeaders["Content-type"])
            assertEquals(400, t.execute(HttpRequest("GET", "$base/fail", emptyMap()), 5000).status)
            // Redirects are never followed.
            assertEquals(302, t.execute(HttpRequest("GET", "$base/redirect", emptyMap()), 5000).status)
            assertFailsWith<IOException> { t.execute(HttpRequest("GET", "$base/huge", emptyMap()), 5000) }
            assertFalse(
                HttpRequest("POST", "$base/ok", emptyMap(), "secret".toByteArray()).toString().contains("secret"),
            )
            assertTrue(res.toString().contains("200"))
        }

    @Test
    fun clientRefusesPlainHttp() =
        runTest {
            val client = HttpClient(UrlConnectionTransport(), 1000)
            val e = assertFailsWith<SSOJetException> { client.getJson("$base/ok") }
            assertEquals(SSOJetErrorCode.INVALID_CONFIG, e.code)
            assertFailsWith<SSOJetException> { client.getJson("not a url") }
        }

    @Test
    fun clientMapsFailures() =
        runTest {
            val down = HttpClient({ _, _ -> throw IOException("offline") }, 1000)
            assertEquals(
                SSOJetErrorCode.NETWORK_ERROR,
                assertFailsWith<SSOJetException> {
                    down.getJson("https://x.example/")
                }.code,
            )
            val slow = HttpClient({ _, _ -> awaitCancellation() }, 1000)
            assertEquals(
                SSOJetErrorCode.NETWORK_ERROR,
                assertFailsWith<SSOJetException> {
                    slow.getJson("https://x.example/")
                }.code,
            )
            val notJson = HttpClient({ _, _ -> HttpResponse(200, "<html>".toByteArray()) }, 1000)
            assertNull(notJson.getJson("https://x.example/").body)
            val empty = HttpClient({ _, _ -> HttpResponse(204, ByteArray(0)) }, 1000)
            assertNull(empty.getJson("https://x.example/").body)
        }
}
