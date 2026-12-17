package com.ssojet

import com.ssojet.internal.Discovery
import com.ssojet.internal.HTTP_OK
import com.ssojet.internal.HttpClient
import com.ssojet.internal.IdTokenCheck
import com.ssojet.internal.JsonResponse
import com.ssojet.internal.JwksCache
import com.ssojet.internal.Randomness
import com.ssojet.internal.appendQuery
import com.ssojet.internal.audiences
import com.ssojet.internal.constantTimeEquals
import com.ssojet.internal.decodeJwt
import com.ssojet.internal.fetchDiscovery
import com.ssojet.internal.matchesRedirectUri
import com.ssojet.internal.number
import com.ssojet.internal.parseQuery
import com.ssojet.internal.parseUrl
import com.ssojet.internal.string
import com.ssojet.internal.toKotlin
import com.ssojet.internal.verifyIdToken
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.CoroutineContext

/** The current time in milliseconds since the epoch. Replaceable in tests. */
public fun interface WallClock {
    public fun nowMillis(): Long
}

/**
 * The SSOJet protocol engine: authorization code flow with PKCE (S256) in the
 * system browser (RFC 8252), ID token verified on the device, tokens kept only
 * in a [SessionStore], access tokens refreshed automatically with rotation.
 *
 * Android apps use `com.ssojet.android.SSOJet`, which builds one of these
 * with Custom Tabs and Keystore-encrypted storage. Create one per app.
 *
 * Thread-safe: every method may be called from any coroutine.
 */
public class SSOJetClient(
    public val config: SSOJetConfig,
    private val store: SessionStore,
    transport: HttpTransport = UrlConnectionTransport(),
    private val clock: WallClock = WallClock { System.currentTimeMillis() },
    coroutineContext: CoroutineContext = Dispatchers.Default,
) {
    private val http = HttpClient(transport, config.timeoutMillis)
    private val random = Randomness()
    private val jwks = JwksCache(http, { discovery().jwksUri }, clock::nowMillis)

    /** Work that must outlive the caller that started it (a refresh shared by several callers). */
    private val scope = CoroutineScope(SupervisorJob() + coroutineContext)

    private val mutableState = MutableStateFlow(AuthState.Loading)

    /** The current [AuthState]; collect it to react to sign-in, sign-out and session expiry. */
    public val state: StateFlow<AuthState> = mutableState.asStateFlow()

    @Volatile private var session: StoredSession? = null

    @Volatile private var storageAvailable = false
    private val initLock = Mutex()

    @Volatile private var initialized = false
    private val discoveryLock = Mutex()

    @Volatile private var cachedDiscovery: Discovery? = null
    private val signingIn = AtomicBoolean(false)

    /** Serialises consuming a pending sign-in, so one can never be used twice. */
    private val completionLock = Mutex()
    private val refreshLock = Any()
    private var refreshing: Deferred<String?>? = null

    /** Bumped whenever the session is replaced or removed, so late results are dropped. */
    private val generation = AtomicLong()

    // ------------------------------------------------------------ startup

    /**
     * Restores the stored session. Safe to call more than once; every other
     * method calls it first. Never throws: problems end up in [state].
     */
    public suspend fun initialize() {
        if (initialized) return
        initLock.withLock {
            if (initialized) return
            restore()
            initialized = true
        }
    }

    private suspend fun restore() {
        storageAvailable = store.isAvailable()
        if (!storageAvailable) {
            mutableState.value =
                AuthState.SignedOut.copy(
                    error =
                        SSOJetException(
                            SSOJetErrorCode.STORAGE_UNAVAILABLE,
                            "Secure storage is not available on this device",
                        ),
                )
            return
        }
        val stored =
            try {
                store.loadSession()
            } catch (e: SSOJetException) {
                // E.g. the Keystore key is gone. The tokens are unreadable; start clean.
                bestEffort { store.clear() }
                mutableState.value =
                    AuthState.SignedOut.copy(
                        error =
                            SSOJetException(
                                SSOJetErrorCode.STORAGE_UNAVAILABLE,
                                "The stored session could not be read",
                                cause = e,
                            ),
                    )
                return
            }
        val claims = stored?.let { readStoredClaims(it.idToken) }
        if (stored != null && claims != null) {
            session = stored
            mutableState.value =
                AuthState(isLoaded = true, isSignedIn = true, user = userFromClaims(claims), error = null)
        } else {
            if (stored != null) bestEffort { store.clear() }
            mutableState.value = AuthState.SignedOut
        }
    }

    /**
     * Claims of an ID token this app verified before storing it. The
     * signature is not checked again (that would need the network on every
     * cold start), but a token for another issuer or client is never accepted.
     */
    private fun readStoredClaims(idToken: String): JsonObject? =
        try {
            val p = decodeJwt(idToken).payload
            val aud = audiences(p)
            if (p.string("iss") != config.issuer || aud == null || config.clientId !in aud) {
                null
            } else if (p.string("sub").isNullOrEmpty()) {
                null
            } else {
                p
            }
        } catch (_: SSOJetException) {
            null
        }

    // ------------------------------------------------------------ discovery

    private suspend fun discovery(): Discovery {
        cachedDiscovery?.let { return it }
        return discoveryLock.withLock {
            // A failure is not cached: the next call tries again.
            cachedDiscovery
                ?: fetchDiscovery(http, config.discoveryUrl, config.discoveryIssuer).also { cachedDiscovery = it }
        }
    }

    // ------------------------------------------------------------ sign in

    /**
     * Opens SSOJet in [browser] and signs the user in. Returns
     * [SignInResult.Cancelled] if the user closes the browser; throws
     * [SSOJetException] on any failure.
     *
     * If the calling coroutine is cancelled while the browser is open, the
     * sign-in stays pending for ten minutes so the redirect can still finish
     * it through [handleRedirectUrl] (Android may kill the app meanwhile).
     */
    public suspend fun signIn(
        browser: AuthBrowser,
        options: SignInOptions = SignInOptions(),
    ): SignInResult {
        initialize()
        if (!storageAvailable) {
            throw SSOJetException(
                SSOJetErrorCode.STORAGE_UNAVAILABLE,
                "Secure storage is not available; not signing in",
            )
        }
        for (k in options.params.keys) {
            if (k in SSOJetConfig.RESERVED_PARAMS) {
                throw SSOJetException(SSOJetErrorCode.INVALID_CONFIG, "signIn params may not set \"$k\"")
            }
        }
        if (!signingIn.compareAndSet(false, true)) {
            throw SSOJetException(SSOJetErrorCode.LOGIN_IN_PROGRESS, "A sign-in is already open")
        }
        try {
            val discovery = discovery()
            val pkce = random.pkce()
            val pending =
                PendingSignIn(
                    state = random.token(),
                    nonce = random.token(),
                    codeVerifier = pkce.codeVerifier,
                    redirectUri = config.redirectUri,
                    createdAtMillis = clock.nowMillis(),
                )
            val params = LinkedHashMap<String, String>(config.authorizationParams)
            params.putAll(options.params)
            options.connectionId?.let { params["connection_id"] = it }
            options.loginHint?.let { params["login_hint"] = it }
            options.prompt?.let { params["prompt"] = it }
            params["response_type"] = "code"
            params["client_id"] = config.clientId
            params["redirect_uri"] = config.redirectUri
            params["scope"] = config.scope
            params["state"] = pending.state
            params["nonce"] = pending.nonce
            params["code_challenge"] = pkce.codeChallenge
            params["code_challenge_method"] = pkce.codeChallengeMethod
            val authUrl = appendQuery(discovery.authorizationEndpoint, params)

            // Persisted (encrypted: the verifier is a secret) so the sign-in can
            // finish if the OS kills the app while the browser is in front.
            store.savePending(pending)

            val result =
                try {
                    browser.open(authUrl, config.redirectUri)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: SSOJetException) {
                    clearPendingQuietly()
                    throw e
                } catch (
                    @Suppress("TooGenericExceptionCaught") e: Exception,
                ) {
                    clearPendingQuietly()
                    throw SSOJetException(
                        SSOJetErrorCode.LOGIN_FAILED,
                        "Could not open the browser for sign-in",
                        cause = e,
                    )
                }
            return when (result) {
                is BrowserResult.Cancelled -> {
                    clearPendingQuietly()
                    SignInResult.Cancelled
                }

                is BrowserResult.Redirect -> {
                    SignInResult.SignedIn(complete(result.url, pending)!!)
                }
            }
        } finally {
            signingIn.set(false)
        }
    }

    /**
     * Finishes a sign-in from a redirect URL the app received some other way
     * (Android: the redirect activity after process death; or the app's own
     * deep-link router). Returns null when [url] is not the redirect URI or
     * no sign-in is waiting for it; throws [SSOJetException] when it fails.
     */
    public suspend fun handleRedirectUrl(url: String): SSOJetUser? {
        initialize()
        // A deep link that is not our redirect URI must not consume (and so
        // cancel) a sign-in that is still in progress.
        if (!matchesRedirectUri(url, config.redirect)) return null
        return complete(url, expected = null)
    }

    /**
     * Like [handleRedirectUrl], but never throws: a failure is published as
     * [AuthState.error]. For redirects that arrive while nobody is waiting.
     */
    public suspend fun completeInterruptedSignIn(url: String): SSOJetUser? =
        try {
            handleRedirectUrl(url)
        } catch (e: SSOJetException) {
            setError(e)
            null
        }

    /** Discards a sign-in that is waiting for the browser (the user closed it). */
    public suspend fun cancelPendingSignIn() {
        initialize()
        completionLock.withLock { clearPendingQuietly() }
    }

    /**
     * Consumes the pending sign-in (single use whatever happens next), then
     * validates the redirect, exchanges the code, verifies the ID token and
     * stores the session.
     */
    private suspend fun complete(
        url: String,
        expected: PendingSignIn?,
    ): SSOJetUser? {
        val pending =
            completionLock.withLock {
                val stored =
                    try {
                        store.loadPending()
                    } catch (_: SSOJetException) {
                        null
                    }
                if (stored != null) clearPendingQuietly()
                stored
            }
        if (pending == null) {
            if (expected == null) return null
            throw SSOJetException(SSOJetErrorCode.LOGIN_FAILED, "The sign-in was already completed or cancelled")
        }
        if (expected != null && !constantTimeEquals(expected.state, pending.state)) {
            throw SSOJetException(SSOJetErrorCode.LOGIN_FAILED, "Another sign-in replaced this one")
        }
        val age = clock.nowMillis() - pending.createdAtMillis
        if (age < 0 || age >= PENDING_TTL_MILLIS) {
            throw SSOJetException(SSOJetErrorCode.LOGIN_FAILED, "The sign-in took too long; start again")
        }
        if (pending.redirectUri != config.redirectUri) {
            throw SSOJetException(
                SSOJetErrorCode.REDIRECT_MISMATCH,
                "The sign-in was started with another redirect URI",
            )
        }
        if (!matchesRedirectUri(url, config.redirect)) {
            throw SSOJetException(SSOJetErrorCode.REDIRECT_MISMATCH, "The browser returned to an unexpected URL")
        }
        val params =
            try {
                parseQuery(parseUrl(url)?.query ?: "")
            } catch (e: IllegalArgumentException) {
                throw SSOJetException(SSOJetErrorCode.LOGIN_FAILED, "The redirect URL is malformed", cause = e)
            }

        // State first, before reading anything else the redirect claims.
        if (!constantTimeEquals(params["state"], pending.state)) {
            throw SSOJetException(
                SSOJetErrorCode.STATE_MISMATCH,
                "The sign-in response does not belong to this request",
            )
        }
        val discovery = discovery()
        // RFC 9207: when the server names itself, it must be the expected issuer.
        val iss = params["iss"]
        if (iss != null && iss != discovery.issuer) {
            throw SSOJetException(SSOJetErrorCode.LOGIN_FAILED, "The sign-in response came from another issuer")
        }
        params["error"]?.let { oauthError ->
            val description = params["error_description"]?.takeIf { it.isNotBlank() }
            throw SSOJetException(
                SSOJetErrorCode.LOGIN_FAILED,
                description ?: "SSOJet returned $oauthError",
                oauthError = oauthError,
            )
        }
        val code = params["code"]
        if (code.isNullOrEmpty()) {
            throw SSOJetException(
                SSOJetErrorCode.LOGIN_FAILED,
                "The sign-in response has no code",
            )
        }

        val res =
            http.postForm(
                discovery.tokenEndpoint,
                linkedMapOf(
                    "grant_type" to "authorization_code",
                    "code" to code,
                    "redirect_uri" to config.redirectUri,
                    "client_id" to config.clientId,
                    "code_verifier" to pending.codeVerifier,
                ),
            )
        val body = res.body
        if (res.status != HTTP_OK || body == null) {
            throw SSOJetException(
                SSOJetErrorCode.TOKEN_EXCHANGE_FAILED,
                "Token endpoint answered ${res.status}",
                oauthError = res.body?.string("error"),
                status = res.status,
            )
        }
        val tokens = readTokenResponse(body, SSOJetErrorCode.TOKEN_EXCHANGE_FAILED)
        val idToken =
            tokens.idToken
                ?: throw SSOJetException(SSOJetErrorCode.INVALID_ID_TOKEN, "The token response has no ID token")
        val claims =
            verifyIdToken(
                idToken,
                jwks,
                IdTokenCheck(
                    issuer = config.issuer,
                    clientId = config.clientId,
                    clockToleranceSeconds = config.clockToleranceSeconds,
                    nonce = pending.nonce,
                    expectedSub = null,
                    nowSeconds = clock.nowMillis() / MILLIS_PER_SECOND,
                ),
            )

        val next = StoredSession(tokens.accessToken, tokens.expiresAtMillis, tokens.refreshToken, idToken)
        generation.incrementAndGet()
        try {
            store.saveSession(next)
        } catch (e: SSOJetException) {
            throw SSOJetException(
                SSOJetErrorCode.STORAGE_UNAVAILABLE,
                "Could not store the session securely",
                cause = e,
            )
        }
        session = next
        val user = userFromClaims(claims)
        mutableState.value = AuthState(isLoaded = true, isSignedIn = true, user = user, error = null)
        return user
    }

    private class TokenResponse(
        val accessToken: String,
        val expiresAtMillis: Long,
        val refreshToken: String?,
        val idToken: String?,
    )

    private fun readTokenResponse(
        body: JsonObject,
        code: SSOJetErrorCode,
    ): TokenResponse {
        val accessToken = body.string("access_token")
        if (accessToken.isNullOrEmpty()) throw SSOJetException(code, "The token response has no access token")
        if (!body.string("token_type").equals("bearer", ignoreCase = true)) {
            throw SSOJetException(code, "The token response is not a Bearer token")
        }
        val expiresIn =
            body.number("expires_in")?.takeIf { it > 0 }?.toLong()
                ?: body.string("expires_in")?.takeIf { DIGITS.matches(it) }?.toLongOrNull()
                ?: DEFAULT_EXPIRES_IN_SECONDS
        return TokenResponse(
            accessToken = accessToken,
            expiresAtMillis = clock.nowMillis() + expiresIn * MILLIS_PER_SECOND,
            refreshToken = body.string("refresh_token")?.takeIf { it.isNotEmpty() },
            idToken = body.string("id_token")?.takeIf { it.isNotEmpty() },
        )
    }

    // ------------------------------------------------------------ tokens

    /**
     * A valid access token for calling your API, refreshed first if it
     * expires within `refreshLeewaySeconds`. Returns null when nobody is
     * signed in or the session has ended (refresh token refused). Throws
     * [SSOJetException] with [SSOJetErrorCode.NETWORK_ERROR] or
     * [SSOJetErrorCode.REFRESH_FAILED] on a transient failure, leaving the
     * user signed in.
     *
     * Concurrent callers share one refresh: with rotation, a second refresh
     * would present a refresh token the first one just used up.
     */
    public suspend fun getAccessToken(forceRefresh: Boolean = false): String? {
        initialize()
        val current = session ?: return null
        val fresh = current.expiresAtMillis - config.refreshLeewaySeconds * MILLIS_PER_SECOND > clock.nowMillis()
        if (fresh && !forceRefresh && current.accessToken.isNotEmpty()) return current.accessToken
        if (current.refreshToken == null) {
            endSession("The access token expired and there is no refresh token", null)
            return null
        }
        val job =
            synchronized(refreshLock) {
                refreshing ?: scope.async(start = CoroutineStart.LAZY) { refresh(current) }.also { d ->
                    refreshing = d
                    d.invokeOnCompletion { synchronized(refreshLock) { if (refreshing === d) refreshing = null } }
                }
            }
        job.start()
        return job.await()
    }

    private suspend fun refresh(current: StoredSession): String? {
        val gen = generation.get()
        val discovery = discovery()
        val res: JsonResponse =
            http.postForm(
                discovery.tokenEndpoint,
                linkedMapOf(
                    "grant_type" to "refresh_token",
                    "refresh_token" to current.refreshToken!!,
                    "client_id" to config.clientId,
                ),
            )
        if (gen != generation.get()) return session?.accessToken
        val body = res.body
        if (res.status != HTTP_OK || body == null) {
            val oauthError = body?.string("error")
            // RFC 6749 section 5.2: invalid_grant means the refresh token is no
            // good (expired, revoked or already used). The session is over.
            if (oauthError == "invalid_grant") {
                endSession("The session has ended; sign in again", oauthError)
                return null
            }
            throw SSOJetException(
                SSOJetErrorCode.REFRESH_FAILED,
                "Token refresh answered ${res.status}",
                oauthError = oauthError,
                status = res.status,
            )
        }
        val tokens = readTokenResponse(body, SSOJetErrorCode.REFRESH_FAILED)
        var user = mutableState.value.user
        var idToken = current.idToken
        if (tokens.idToken != null) {
            val previousSub = decodeJwt(current.idToken).payload.string("sub")
            val claims =
                verifyIdToken(
                    tokens.idToken,
                    jwks,
                    IdTokenCheck(
                        issuer = config.issuer,
                        clientId = config.clientId,
                        clockToleranceSeconds = config.clockToleranceSeconds,
                        nonce = null,
                        expectedSub = previousSub,
                        nowSeconds = clock.nowMillis() / MILLIS_PER_SECOND,
                    ),
                )
            idToken = tokens.idToken
            user = userFromClaims(claims)
        }
        if (gen != generation.get()) return session?.accessToken

        val next =
            StoredSession(
                accessToken = tokens.accessToken,
                expiresAtMillis = tokens.expiresAtMillis,
                // Rotation: SSOJet issues a new refresh token on every use and
                // the old one stops working. Keep the old one only if none came.
                refreshToken = tokens.refreshToken ?: current.refreshToken,
                idToken = idToken,
            )
        session = next
        try {
            store.saveSession(next)
        } catch (e: SSOJetException) {
            throw SSOJetException(
                SSOJetErrorCode.STORAGE_UNAVAILABLE,
                "Could not store the refreshed session",
                cause = e,
            )
        }
        val now = mutableState.value
        if (now.user != user || now.error != null) {
            mutableState.value = AuthState(isLoaded = true, isSignedIn = true, user = user, error = null)
        }
        return next.accessToken
    }

    private suspend fun endSession(
        message: String,
        oauthError: String?,
    ) {
        generation.incrementAndGet()
        session = null
        bestEffort { store.clear() }
        mutableState.value =
            AuthState.SignedOut.copy(
                error = SSOJetException(SSOJetErrorCode.SESSION_EXPIRED, message, oauthError = oauthError),
            )
    }

    // ------------------------------------------------------------ sign out

    /**
     * Deletes every stored token, then (best effort) revokes the refresh
     * token (RFC 7009) and, when [browser] is given, [federated] is true and
     * SSOJet advertises an `end_session_endpoint`, ends the SSOJet browser
     * session. The user is signed out locally even if those calls fail.
     */
    public suspend fun signOut(
        browser: AuthBrowser? = null,
        federated: Boolean = true,
    ) {
        initialize()
        val ended = session
        generation.incrementAndGet()
        session = null
        synchronized(refreshLock) { refreshing = null }
        // Local sign-out must finish even if the caller is cancelled meanwhile.
        val clearError =
            withContext(NonCancellable) {
                val failure =
                    try {
                        store.clear()
                        null
                    } catch (e: SSOJetException) {
                        e
                    }
                mutableState.value = AuthState.SignedOut
                failure
            }
        if (clearError != null) throw clearError
        if (ended == null) return

        val discovery =
            try {
                discovery()
            } catch (_: SSOJetException) {
                return
            }
        val revocation = discovery.revocationEndpoint
        if (revocation != null && ended.refreshToken != null) {
            bestEffort {
                http.postForm(
                    revocation,
                    linkedMapOf(
                        "token" to ended.refreshToken,
                        "token_type_hint" to "refresh_token",
                        "client_id" to config.clientId,
                    ),
                )
            }
        }
        val endSession = discovery.endSessionEndpoint
        if (browser != null && federated && endSession != null) {
            val url =
                appendQuery(
                    endSession,
                    linkedMapOf(
                        "client_id" to config.clientId,
                        "id_token_hint" to ended.idToken,
                        "post_logout_redirect_uri" to config.postLogoutRedirectUri,
                        "state" to random.token(),
                    ),
                )
            try {
                browser.open(url, config.postLogoutRedirectUri)
            } catch (e: CancellationException) {
                throw e
            } catch (
                @Suppress("TooGenericExceptionCaught", "SwallowedException") e: Exception,
            ) {
                // Best effort: the local session is already gone.
            }
        }
    }

    /** Stops background work. The client cannot be used afterwards. */
    public fun close() {
        scope.cancel()
    }

    // ------------------------------------------------------------ helpers

    private fun setError(error: SSOJetException) {
        mutableState.value = mutableState.value.copy(isLoaded = true, error = error)
    }

    private suspend fun clearPendingQuietly() {
        bestEffort { store.clearPending() }
    }

    /** Runs [block], ignoring any failure except cancellation. */
    private suspend inline fun bestEffort(block: () -> Unit) {
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (
            @Suppress("TooGenericExceptionCaught", "SwallowedException") e: Exception,
        ) {
            // Best effort by design.
        }
    }

    private companion object {
        const val MILLIS_PER_SECOND = 1000L

        /** Used when the token response has no `expires_in`. */
        const val DEFAULT_EXPIRES_IN_SECONDS = 300L

        /** A pending sign-in older than this is discarded. */
        const val PENDING_TTL_MILLIS = 10 * 60 * 1000L
        val DIGITS = Regex("^[0-9]{1,9}$")

        /** Claims kept out of [SSOJetUser.claims]: they describe the token, not the user. */
        val NON_USER_CLAIMS = setOf("nonce", "at_hash", "c_hash", "s_hash", "sid", "auth_time", "jti")

        fun userFromClaims(claims: JsonObject): SSOJetUser =
            SSOJetUser(
                sub = claims.string("sub")!!,
                email = claims.string("email"),
                name = claims.string("name"),
                claims = claims.filterKeys { it !in NON_USER_CLAIMS }.mapValues { it.value.toKotlin() },
            )
    }
}
