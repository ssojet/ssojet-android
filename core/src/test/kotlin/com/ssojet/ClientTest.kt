package com.ssojet

import com.ssojet.internal.appendQuery
import com.ssojet.internal.s256
import com.ssojet.testing.FakeBrowser
import com.ssojet.testing.Keys
import com.ssojet.testing.MemoryBlobs
import com.ssojet.testing.MockIdp
import com.ssojet.testing.SoftwareAead
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ClientTest {
    private var nowMillis = 1_800_000_000_000L
    private val idp = MockIdp(nowSeconds = { nowMillis / 1000 })
    private val blobs = MemoryBlobs()
    private val aead = SoftwareAead()
    private val browser = FakeBrowser(idp)
    private val redirectUri = "com.example.app://callback"

    private fun config(issuer: String? = null) =
        SSOJetConfig(
            domain = idp.domain,
            clientId = idp.clientId,
            redirectUri = redirectUri,
            issuer = issuer,
            authorizationParams = mapOf("ui_locales" to "de"),
        )

    private fun TestScope.client(config: SSOJetConfig = config()): SSOJetClient =
        SSOJetClient(
            config,
            EncryptedSessionStore(blobs, aead, config.clientId, Dispatchers.Unconfined),
            idp,
            { nowMillis },
            UnconfinedTestDispatcher(testScheduler),
        )

    private suspend fun expectError(
        code: SSOJetErrorCode,
        block: suspend () -> Unit,
    ): SSOJetException {
        val e = assertFailsWith<SSOJetException> { block() }
        assertEquals(code, e.code, e.message)
        return e
    }

    // ------------------------------------------------------------ sign in

    @Test
    fun signsInWithPkceStateAndNonce() =
        runTest {
            val c = client()
            assertFalse(c.state.value.isLoaded)
            val result =
                c.signIn(
                    browser,
                    SignInOptions(connectionId = "conn_1", loginHint = "a@b.c", prompt = "login"),
                )
            val user = assertIs<SignInResult.SignedIn>(result).user
            assertEquals("user-1", user.sub)
            assertEquals("jane@example.com", user.email)
            assertEquals("Jane", user.name)
            assertEquals(mapOf("id" to "o1"), user.claims["org"])
            assertFalse(user.claims.containsKey("nonce"))
            assertTrue(c.state.value.isSignedIn)

            val p = browser.lastParams
            assertEquals("code", p["response_type"])
            assertEquals(idp.clientId, p["client_id"])
            assertEquals(redirectUri, p["redirect_uri"])
            assertEquals("S256", p["code_challenge_method"])
            assertEquals(43, p.getValue("code_challenge").length)
            assertEquals(43, p.getValue("state").length)
            assertEquals(43, p.getValue("nonce").length)
            assertEquals("conn_1", p["connection_id"])
            assertEquals("a@b.c", p["login_hint"])
            assertEquals("login", p["prompt"])
            assertEquals("de", p["ui_locales"])
            assertEquals("openid profile email offline_access", p["scope"])

            val exchange = idp.tokenRequests.single()
            assertEquals("authorization_code", exchange["grant_type"])
            assertEquals(p["code_challenge"], s256(exchange.getValue("code_verifier")))
            assertFalse(exchange.containsKey("client_secret"))
            val tokenReq = idp.requests.first { it.url.endsWith("/oauth2/token") }
            assertEquals("no-store", tokenReq.headers["Cache-Control"])

            assertEquals("at-2", c.getAccessToken())
            // The pending sign-in is single use.
            assertTrue(blobs.files.keys.none { it.startsWith("pending") })
        }

    @Test
    fun eachSignInUsesFreshSecrets() =
        runTest {
            val c = client()
            c.signIn(browser)
            val first = browser.lastParams
            c.signIn(browser)
            val second = browser.lastParams
            for (k in listOf("state", "nonce", "code_challenge")) assertNotEquals(first[k], second[k])
        }

    @Test
    fun cancelledBrowserClearsThePendingSignIn() =
        runTest {
            val c = client()
            browser.respond = { _, _, _ -> BrowserResult.Cancelled }
            assertEquals(SignInResult.Cancelled, c.signIn(browser))
            assertTrue(blobs.files.isEmpty())
            assertFalse(c.state.value.isSignedIn)
        }

    @Test
    fun browserFailures() =
        runTest {
            val c = client()
            expectError(
                SSOJetErrorCode.LOGIN_FAILED,
            ) { c.signIn({ _, _ -> throw IllegalStateException("no activity") }) }
            expectError(SSOJetErrorCode.BROWSER_UNAVAILABLE) {
                c.signIn({ _, _ -> throw SSOJetException(SSOJetErrorCode.BROWSER_UNAVAILABLE, "none") })
            }
            assertTrue(blobs.files.isEmpty())
        }

    @Test
    fun rejectsReservedParams() =
        runTest {
            expectError(SSOJetErrorCode.INVALID_CONFIG) {
                client().signIn(
                    browser,
                    SignInOptions(
                        params =
                            mapOf("nonce" to "x"),
                    ),
                )
            }
        }

    @Test
    fun stateMismatchIsRefusedBeforeExchange() =
        runTest {
            val c = client()
            browser.respond = { _, _, code -> BrowserResult.Redirect("$redirectUri?code=$code&state=forged") }
            expectError(SSOJetErrorCode.STATE_MISMATCH) { c.signIn(browser) }
            browser.respond = { _, _, code -> BrowserResult.Redirect("$redirectUri?code=$code") }
            expectError(SSOJetErrorCode.STATE_MISMATCH) { c.signIn(browser) }
            assertTrue(idp.tokenRequests.isEmpty())
            assertFalse(c.state.value.isSignedIn)
        }

    @Test
    fun redirectToAnotherUriIsRefused() =
        runTest {
            val c = client()
            for (bad in listOf(
                "com.example.app://callback/evil",
                "com.evil://callback",
                "com.example.app://callback#x",
            )) {
                browser.respond = { _, p, code -> BrowserResult.Redirect("$bad?code=$code&state=${p["state"]}") }
                expectError(SSOJetErrorCode.REDIRECT_MISMATCH) { c.signIn(browser) }
            }
            assertTrue(idp.tokenRequests.isEmpty())
        }

    @Test
    fun repeatedParametersAreRefused() =
        runTest {
            val c = client()
            browser.respond =
                { _, p, code -> BrowserResult.Redirect("$redirectUri?code=$code&state=${p["state"]}&state=x") }
            expectError(SSOJetErrorCode.LOGIN_FAILED) { c.signIn(browser) }
        }

    @Test
    fun oauthErrorsAndMixUp() =
        runTest {
            val c = client()
            browser.respond = { _, p, _ ->
                BrowserResult.Redirect(
                    appendQuery(
                        redirectUri,
                        mapOf(
                            "error" to "access_denied",
                            "error_description" to "No",
                            "state" to p.getValue("state"),
                        ),
                    ),
                )
            }
            val e = expectError(SSOJetErrorCode.LOGIN_FAILED) { c.signIn(browser) }
            assertEquals("access_denied", e.oauthError)
            assertEquals("No", e.message)
            browser.respond =
                { _, p, _ -> BrowserResult.Redirect("$redirectUri?error=server_error&state=${p["state"]}") }
            assertEquals(
                "SSOJet returned server_error",
                expectError(SSOJetErrorCode.LOGIN_FAILED) { c.signIn(browser) }.message,
            )
            browser.respond = { _, p, code ->
                BrowserResult.Redirect(
                    appendQuery(
                        redirectUri,
                        mapOf(
                            "code" to code,
                            "state" to p.getValue("state"),
                            "iss" to "https://evil/",
                        ),
                    ),
                )
            }
            expectError(SSOJetErrorCode.LOGIN_FAILED) { c.signIn(browser) }
            browser.respond = { _, p, _ -> BrowserResult.Redirect("$redirectUri?state=${p["state"]}") }
            expectError(SSOJetErrorCode.LOGIN_FAILED) { c.signIn(browser) }
            assertTrue(idp.tokenRequests.isEmpty())
        }

    @Test
    fun tokenExchangeFailures() =
        runTest {
            val c = client()
            idp.tokenFailure = 400 to "invalid_grant"
            val e = expectError(SSOJetErrorCode.TOKEN_EXCHANGE_FAILED) { c.signIn(browser) }
            assertEquals("invalid_grant", e.oauthError)
            assertEquals(400, e.status)
            idp.tokenFailure = null
            idp.networkDown = true
            expectError(SSOJetErrorCode.NETWORK_ERROR) { c.signIn(browser) }
        }

    @Test
    fun invalidIdTokenIsNotStored() =
        runTest {
            val c = client()
            idp.signingKey = Keys.secondary
            expectError(SSOJetErrorCode.INVALID_ID_TOKEN) { c.signIn(browser) }
            idp.signingKey = Keys.primary
            idp.claimsOverride = { it["nonce"] = JsonPrimitive("replayed") }
            expectError(SSOJetErrorCode.INVALID_ID_TOKEN) { c.signIn(browser) }
            idp.claimsOverride = { it["aud"] = JsonPrimitive("someone-else") }
            expectError(SSOJetErrorCode.INVALID_ID_TOKEN) { c.signIn(browser) }
            assertFalse(c.state.value.isSignedIn)
            assertTrue(blobs.files.isEmpty())
        }

    @Test
    fun loginInProgressIsRefused() =
        runTest {
            val c = client()
            val gate = CompletableDeferred<BrowserResult>()
            val first = async { c.signIn({ _, _ -> gate.await() }) }
            runCurrent()
            expectError(SSOJetErrorCode.LOGIN_IN_PROGRESS) { c.signIn(browser) }
            gate.complete(BrowserResult.Cancelled)
            assertEquals(SignInResult.Cancelled, first.await())
        }

    // ------------------------------------------------------------ interrupted sign-in

    @Test
    fun finishesASignInInterruptedByProcessDeath() =
        runTest {
            // Process 1 opens the browser and dies.
            var authUrlParams: Map<String, String> = emptyMap()
            val dying = client()
            val job =
                launch {
                    dying.signIn({ url, _ ->
                        authUrlParams = com.ssojet.internal.parseQuery(url.substringAfter('?'))
                        awaitCancellation()
                    })
                }
            runCurrent()
            job.cancel()
            runCurrent()
            assertTrue(blobs.files.keys.any { it.startsWith("pending") }, "pending sign-in survives cancellation")

            // Process 2 receives the redirect.
            val code = idp.authorize(authUrlParams)
            val revived = client()
            revived.initialize()
            assertFalse(revived.state.value.isSignedIn)
            assertNull(
                revived.handleRedirectUrl("com.example.other://callback?code=$code"),
                "a foreign deep link is ignored",
            )
            val user = revived.handleRedirectUrl("$redirectUri?code=$code&state=${authUrlParams["state"]}")
            assertEquals("user-1", user?.sub)
            assertTrue(revived.state.value.isSignedIn)
            // Replay of the same redirect: nothing is waiting any more.
            assertNull(revived.handleRedirectUrl("$redirectUri?code=$code&state=${authUrlParams["state"]}"))
        }

    @Test
    fun interruptedSignInFailuresGoToState() =
        runTest {
            val c = client()
            val job = launch { c.signIn({ _, _ -> awaitCancellation() }) }
            runCurrent()
            job.cancel()
            runCurrent()
            assertNull(c.completeInterruptedSignIn("$redirectUri?code=x&state=forged"))
            assertEquals(
                SSOJetErrorCode.STATE_MISMATCH,
                c.state.value.error
                    ?.code,
            )
        }

    @Test
    fun expiredPendingSignInIsRefused() =
        runTest {
            val c = client()
            var params: Map<String, String> = emptyMap()
            val job =
                launch {
                    c.signIn({ url, _ ->
                        params = com.ssojet.internal.parseQuery(url.substringAfter('?'))
                        awaitCancellation()
                    })
                }
            runCurrent()
            job.cancel()
            runCurrent()
            nowMillis += 11 * 60 * 1000
            expectError(
                SSOJetErrorCode.LOGIN_FAILED,
            ) { c.handleRedirectUrl("$redirectUri?code=x&state=${params["state"]}") }
        }

    @Test
    fun cancelPendingSignIn() =
        runTest {
            val c = client()
            val job = launch { c.signIn({ _, _ -> awaitCancellation() }) }
            runCurrent()
            job.cancel()
            runCurrent()
            c.cancelPendingSignIn()
            assertTrue(blobs.files.isEmpty())
        }

    @Test
    fun aSecondSignInReplacesTheFirst() =
        runTest {
            val c = client()
            browser.respond = { _, p, code ->
                // While this sign-in is open, another one overwrote the pending state.
                kotlinx.coroutines.runBlocking {
                    EncryptedSessionStore(blobs, aead, idp.clientId, Dispatchers.Unconfined)
                        .savePending(PendingSignIn("other", "n", "v", redirectUri, nowMillis))
                }
                BrowserResult.Redirect("$redirectUri?code=$code&state=${p["state"]}")
            }
            expectError(SSOJetErrorCode.LOGIN_FAILED) { c.signIn(browser) }
            browser.respond = { _, p, code ->
                kotlinx.coroutines.runBlocking {
                    EncryptedSessionStore(blobs, aead, idp.clientId, Dispatchers.Unconfined).clearPending()
                }
                BrowserResult.Redirect("$redirectUri?code=$code&state=${p["state"]}")
            }
            expectError(SSOJetErrorCode.LOGIN_FAILED) { c.signIn(browser) }
        }

    @Test
    fun pendingFromAnotherRedirectUriIsRefused() =
        runTest {
            EncryptedSessionStore(blobs, aead, idp.clientId, Dispatchers.Unconfined)
                .savePending(PendingSignIn("s", "n", "v", "com.example.old://cb", nowMillis))
            expectError(SSOJetErrorCode.REDIRECT_MISMATCH) { client().handleRedirectUrl("$redirectUri?code=c&state=s") }
        }

    // ------------------------------------------------------------ restore

    @Test
    fun restoresTheSessionOnNextLaunch() =
        runTest {
            client().signIn(browser)
            val next = client()
            next.initialize()
            next.initialize()
            assertTrue(next.state.value.isSignedIn)
            assertEquals(
                "user-1",
                next.state.value.user
                    ?.sub,
            )
            assertEquals("at-2", next.getAccessToken())
            assertEquals(1, idp.tokenRequests.size, "no network needed to restore")
        }

    @Test
    fun aSessionForAnotherIssuerIsDiscarded() =
        runTest {
            client().signIn(browser)
            val other = client(config(issuer = "https://tokens.example.com"))
            other.initialize()
            assertEquals(AuthState.SignedOut, other.state.value)
            assertTrue(blobs.files.isEmpty())
        }

    @Test
    fun unreadableStorageSignsOutWithAnError() =
        runTest {
            client().signIn(browser)
            aead.rotateKey()
            val c = client()
            c.initialize()
            assertFalse(c.state.value.isSignedIn)
            assertEquals(
                SSOJetErrorCode.STORAGE_UNAVAILABLE,
                c.state.value.error
                    ?.code,
            )
            assertTrue(blobs.files.isEmpty())
        }

    @Test
    fun unavailableStorageRefusesToSignIn() =
        runTest {
            aead.available = false
            val c = client()
            c.initialize()
            assertEquals(
                SSOJetErrorCode.STORAGE_UNAVAILABLE,
                c.state.value.error
                    ?.code,
            )
            expectError(SSOJetErrorCode.STORAGE_UNAVAILABLE) { c.signIn(browser) }
            assertTrue(browser.opened.isEmpty())
        }

    @Test
    fun storageWriteFailureDuringSignIn() =
        runTest {
            val c = client()
            browser.respond = { _, p, code ->
                blobs.failWrites = true
                BrowserResult.Redirect("$redirectUri?code=$code&state=${p["state"]}")
            }
            expectError(SSOJetErrorCode.STORAGE_UNAVAILABLE) { c.signIn(browser) }
            assertFalse(c.state.value.isSignedIn)
        }

    // ------------------------------------------------------------ tokens

    @Test
    fun getAccessTokenWhenSignedOut() =
        runTest {
            assertNull(client().getAccessToken())
        }

    @Test
    fun refreshesNearExpiryWithRotation() =
        runTest {
            val c = client()
            c.signIn(browser)
            val firstRt = idp.validRefreshTokens.single()
            nowMillis += 3600_000 - 30_000 // inside the 60 s leeway
            val token = c.getAccessToken()
            assertEquals("at-3", token)
            val refresh = idp.tokenRequests.last()
            assertEquals("refresh_token", refresh["grant_type"])
            assertEquals(firstRt, refresh["refresh_token"])
            assertEquals(idp.clientId, refresh["client_id"])
            assertNotEquals(firstRt, idp.validRefreshTokens.single())
            // The rotated refresh token was persisted.
            val next = client()
            nowMillis += 3600_000
            assertEquals("at-4", next.getAccessToken())
        }

    @Test
    fun forceRefreshAndRefreshWithoutNewIdTokenOrRotation() =
        runTest {
            val c = client()
            c.signIn(browser)
            idp.issueIdTokenOnRefresh = false
            idp.rotateRefreshTokens = false
            idp.expiresIn = JsonPrimitive("120")
            assertEquals("at-3", c.getAccessToken(forceRefresh = true))
            assertEquals(
                "user-1",
                c.state.value.user
                    ?.sub,
            )
            assertEquals("at-3", c.getAccessToken())
            idp.expiresIn = null
            assertEquals("at-4", c.getAccessToken(forceRefresh = true))
            idp.expiresIn = JsonPrimitive("soon")
            assertEquals("at-5", c.getAccessToken(forceRefresh = true))
        }

    @Test
    fun concurrentCallersShareOneRefresh() =
        runTest {
            val c = client()
            c.signIn(browser)
            nowMillis += 3600_000
            val gate = CompletableDeferred<Unit>()
            idp.refreshGate = gate
            val calls = (1..5).map { async { c.getAccessToken() } }
            runCurrent()
            gate.complete(Unit)
            val tokens = calls.awaitAll()
            assertEquals(setOf("at-3"), tokens.toSet())
            assertEquals(1, idp.tokenRequests.count { it["grant_type"] == "refresh_token" })
        }

    @Test
    fun cancelledCallerDoesNotCancelSharedRefresh() =
        runTest {
            val c = client()
            c.signIn(browser)
            nowMillis += 3600_000
            val gate = CompletableDeferred<Unit>()
            idp.refreshGate = gate
            val a = async { c.getAccessToken() }
            val b = async { c.getAccessToken() }
            runCurrent()
            a.cancel()
            gate.complete(Unit)
            assertEquals("at-3", b.await())
        }

    @Test
    fun invalidGrantEndsTheSession() =
        runTest {
            val c = client()
            c.signIn(browser)
            idp.validRefreshTokens.clear()
            assertNull(c.getAccessToken(forceRefresh = true))
            assertFalse(c.state.value.isSignedIn)
            assertEquals(
                SSOJetErrorCode.SESSION_EXPIRED,
                c.state.value.error
                    ?.code,
            )
            assertEquals(
                "invalid_grant",
                c.state.value.error
                    ?.oauthError,
            )
            assertTrue(blobs.files.isEmpty())
        }

    @Test
    fun transientRefreshFailureKeepsTheUserSignedIn() =
        runTest {
            val c = client()
            c.signIn(browser)
            idp.refreshFailure = 503 to null
            val e = expectError(SSOJetErrorCode.REFRESH_FAILED) { c.getAccessToken(forceRefresh = true) }
            assertEquals(503, e.status)
            idp.refreshFailure = 400 to "invalid_request"
            assertEquals(
                "invalid_request",
                expectError(SSOJetErrorCode.REFRESH_FAILED) { c.getAccessToken(true) }.oauthError,
            )
            idp.refreshFailure = null
            idp.networkDown = true
            expectError(SSOJetErrorCode.NETWORK_ERROR) { c.getAccessToken(forceRefresh = true) }
            assertTrue(c.state.value.isSignedIn)
            idp.networkDown = false
            assertNotNull(c.getAccessToken(forceRefresh = true))
        }

    @Test
    fun refreshedIdTokenMustBeForTheSameUser() =
        runTest {
            val c = client()
            c.signIn(browser)
            idp.sub = "user-2"
            expectError(SSOJetErrorCode.INVALID_ID_TOKEN) { c.getAccessToken(forceRefresh = true) }
            assertEquals(
                "user-1",
                c.state.value.user
                    ?.sub,
            )
        }

    @Test
    fun refreshUpdatesTheUser() =
        runTest {
            val c = client()
            c.signIn(browser)
            idp.claimsOverride = { it["name"] = JsonPrimitive("Jane Doe") }
            c.getAccessToken(forceRefresh = true)
            assertEquals(
                "Jane Doe",
                c.state.value.user
                    ?.name,
            )
        }

    @Test
    fun malformedRefreshResponse() =
        runTest {
            val c = client()
            c.signIn(browser)
            val broken =
                SSOJetClient(
                    config(),
                    EncryptedSessionStore(blobs, aead, idp.clientId, Dispatchers.Unconfined),
                    { req, t ->
                        if (req.url.endsWith("/oauth2/token")) {
                            HttpResponse(200, """{"access_token":"x","token_type":"mac"}""".toByteArray())
                        } else {
                            idp.execute(req, t)
                        }
                    },
                    { nowMillis },
                    UnconfinedTestDispatcher(testScheduler),
                )
            expectError(SSOJetErrorCode.REFRESH_FAILED) { broken.getAccessToken(forceRefresh = true) }
        }

    @Test
    fun noRefreshTokenMeansSessionEndsAtExpiry() =
        runTest {
            val noRt =
                SSOJetClient(
                    config(),
                    EncryptedSessionStore(blobs, aead, idp.clientId, Dispatchers.Unconfined),
                    { req, t ->
                        val res = idp.execute(req, t)
                        if (req.url.endsWith("/oauth2/token")) {
                            val obj = com.ssojet.internal.parseJsonObject(res.body.decodeToString())!!
                            HttpResponse(
                                200,
                                kotlinx.serialization.json
                                    .JsonObject(obj - "refresh_token")
                                    .toString()
                                    .toByteArray(),
                            )
                        } else {
                            res
                        }
                    },
                    { nowMillis },
                    UnconfinedTestDispatcher(testScheduler),
                )
            noRt.signIn(browser)
            assertNotNull(noRt.getAccessToken())
            nowMillis += 3600_000
            assertNull(noRt.getAccessToken())
            assertEquals(
                SSOJetErrorCode.SESSION_EXPIRED,
                noRt.state.value.error
                    ?.code,
            )
        }

    @Test
    fun tokenResponsesWithoutAccessTokenOrIdToken() =
        runTest {
            for (body in listOf(
                """{"token_type":"Bearer"}""",
                """{"access_token":"a","token_type":"Bearer"}""",
                "[]",
            )) {
                val c =
                    SSOJetClient(
                        config(),
                        EncryptedSessionStore(blobs, aead, idp.clientId, Dispatchers.Unconfined),
                        {
                            req,
                            t,
                            ->
                            if (req.url.endsWith(
                                    "/oauth2/token",
                                )
                            ) {
                                HttpResponse(200, body.toByteArray())
                            } else {
                                idp.execute(req, t)
                            }
                        },
                        { nowMillis },
                        UnconfinedTestDispatcher(testScheduler),
                    )
                assertFailsWith<SSOJetException> { c.signIn(browser) }
            }
        }

    // ------------------------------------------------------------ sign out

    @Test
    fun signOutClearsLocallyRevokesAndEndsTheBrowserSession() =
        runTest {
            val c = client()
            c.signIn(browser)
            val rt = idp.validRefreshTokens.single()
            c.signOut(browser)
            assertEquals(AuthState.SignedOut, c.state.value)
            assertTrue(blobs.files.isEmpty())
            assertNull(c.getAccessToken())
            assertEquals(listOf(rt), idp.revoked)
            val logout = browser.opened.last()
            assertTrue(logout.startsWith("https://acme.auth.ssojet.com/oauth2/logout?"))
            assertTrue(logout.contains("id_token_hint="))
            assertTrue(logout.contains("post_logout_redirect_uri=com.example.app%3A%2F%2Fcallback"))
        }

    @Test
    fun signOutWithoutBrowserOrFederation() =
        runTest {
            val c = client()
            c.signIn(browser)
            val opened = browser.opened.size
            c.signOut(browser, federated = false)
            assertEquals(opened, browser.opened.size)
            c.signOut() // signed out already: nothing to do
            c.signIn(browser)
            c.signOut(null)
            assertEquals(2, idp.revoked.size)
        }

    @Test
    fun signOutIsLocalEvenWhenTheNetworkFails() =
        runTest {
            val c = client()
            c.signIn(browser)
            idp.networkDown = true
            c.signOut({ _, _ -> throw IllegalStateException("no browser") })
            assertFalse(c.state.value.isSignedIn)
            assertTrue(blobs.files.isEmpty())
        }

    @Test
    fun signOutSurvivesAFailingBrowserAndReportsClearFailure() =
        runTest {
            val c = client()
            c.signIn(browser)
            c.signOut({ _, _ -> throw IllegalStateException("no browser") })
            c.signIn(browser)
            blobs.failDeletes = true
            expectError(SSOJetErrorCode.STORAGE_UNAVAILABLE) { c.signOut() }
            assertFalse(c.state.value.isSignedIn)
            c.close()
        }

    @Test
    fun discoveryFailureIsNotCached() =
        runTest {
            val c = client()
            idp.discoveryStatus = 503
            expectError(SSOJetErrorCode.DISCOVERY_FAILED) { c.signIn(browser) }
            idp.discoveryStatus = 200
            assertIs<SignInResult.SignedIn>(c.signIn(browser))
        }

    @Test
    fun errorToString() {
        val e = SSOJetException(SSOJetErrorCode.LOGIN_FAILED, "nope")
        assertEquals("SSOJetException(LOGIN_FAILED): nope", e.toString())
    }
}
