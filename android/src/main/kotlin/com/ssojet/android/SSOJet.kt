package com.ssojet.android

import android.app.Activity
import android.content.Context
import android.net.Uri
import com.ssojet.AuthState
import com.ssojet.BlobStorage
import com.ssojet.EncryptedSessionStore
import com.ssojet.HttpTransport
import com.ssojet.SSOJetClient
import com.ssojet.SSOJetConfig
import com.ssojet.SSOJetUser
import com.ssojet.SignInOptions
import com.ssojet.SignInResult
import com.ssojet.UrlConnectionTransport
import com.ssojet.android.internal.BrowserFinder
import com.ssojet.android.internal.CustomTabsBrowser
import com.ssojet.android.internal.FileBlobStorage
import com.ssojet.android.internal.KeystoreAead
import com.ssojet.android.internal.RedirectDispatcher
import com.ssojet.android.internal.RedirectEvent
import com.ssojet.android.internal.defaultBrowserFinder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import java.io.File
import java.security.MessageDigest

/**
 * SSOJet sign-in for an Android app: authorization code flow with PKCE in a
 * Custom Tab, ID token verified on the device, tokens encrypted with an
 * Android Keystore key. Create **one** per app, e.g. in `Application.onCreate`
 * or your DI graph:
 *
 * ```kotlin
 * val ssojet = SSOJet.create(context, SSOJetConfig(
 *     domain = "acme.auth.ssojet.com",
 *     clientId = "YOUR_CLIENT_ID",
 *     redirectUri = "com.example.myapp://callback",
 * ))
 * ```
 */
public class SSOJet internal constructor(
    /** The protocol engine, for anything this class does not wrap. */
    public val client: SSOJetClient,
    private val browserFinder: BrowserFinder,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    init {
        // Restore the stored session now, so `state` is loaded promptly.
        scope.launch { client.initialize() }
        // Finish sign-ins whose browser came back while nobody was waiting:
        // the app was killed meanwhile, or the caller's scope was cancelled.
        scope.launch {
            for (event in RedirectDispatcher.orphans) {
                when (event) {
                    is RedirectEvent.Redirect -> client.completeInterruptedSignIn(event.url)
                    is RedirectEvent.Cancelled -> client.cancelPendingSignIn()
                    is RedirectEvent.Failed -> client.cancelPendingSignIn()
                }
            }
        }
    }

    public val config: SSOJetConfig get() = client.config

    /** Signed in or out, the user, and the last background error. Collect it, or use the Compose helpers. */
    public val state: StateFlow<AuthState> get() = client.state

    /** The signed-in user, or null. */
    public val user: SSOJetUser? get() = client.state.value.user

    /** Waits until the stored session has been read. Never throws. */
    public suspend fun awaitLoaded() {
        client.initialize()
    }

    /**
     * Opens SSOJet in a Custom Tab from [activity] and signs the user in.
     * Returns [SignInResult.Cancelled] if the user closes the tab; throws
     * [com.ssojet.SSOJetException] on failure.
     *
     * Call it from a scope that survives configuration changes (a
     * `ViewModel`). If the scope is cancelled anyway, or Android kills the
     * app while the tab is open, the sign-in still completes when the
     * redirect arrives, and [state] reports it.
     */
    public suspend fun signIn(
        activity: Activity,
        options: SignInOptions = SignInOptions(),
    ): SignInResult = client.signIn(CustomTabsBrowser(activity, browserFinder), options)

    /**
     * A valid access token, refreshed first if it is about to expire; null
     * when nobody is signed in or the session has ended. Concurrent calls
     * share one refresh.
     */
    public suspend fun getAccessToken(forceRefresh: Boolean = false): String? = client.getAccessToken(forceRefresh)

    /**
     * Deletes every stored token, revokes the refresh token, and (when
     * [activity] is given, [federated] is true and SSOJet supports it) ends
     * the SSOJet browser session in a Custom Tab. Always signed out locally.
     */
    public suspend fun signOut(
        activity: Activity? = null,
        federated: Boolean = true,
    ) {
        client.signOut(activity?.let { CustomTabsBrowser(it, browserFinder) }, federated)
    }

    /**
     * Finishes a sign-in from a redirect your own deep-link handling
     * received. Not needed with [SSOJetRedirectActivity], which does this.
     */
    public suspend fun handleRedirect(uri: Uri): SSOJetUser? = client.handleRedirectUrl(uri.toString())

    /** Stops background work. Only for tests and apps that replace the instance. */
    public fun close() {
        scope.cancel()
        client.close()
    }

    public companion object {
        /**
         * Creates the SDK with Custom Tabs and Keystore-encrypted storage in
         * `noBackupFilesDir`. Throws [com.ssojet.SSOJetException] with
         * `INVALID_CONFIG` if [config] is unusable (it is validated when built).
         */
        @JvmStatic
        public fun create(
            context: Context,
            config: SSOJetConfig,
        ): SSOJet = create(context, config, UrlConnectionTransport())

        /** As [create], with your own [HttpTransport] (e.g. OkHttp with certificate pinning). */
        @JvmStatic
        public fun create(
            context: Context,
            config: SSOJetConfig,
            transport: HttpTransport,
        ): SSOJet {
            val app = context.applicationContext
            val id = sha256Hex("${config.domain}|${config.clientId}")
            val store =
                EncryptedSessionStore(
                    blobs = defaultBlobs(app),
                    aead = KeystoreAead("com.ssojet.session.${id.take(KEY_ALIAS_CHARS)}"),
                    namespace = "${config.domain}|${config.clientId}",
                )
            return SSOJet(SSOJetClient(config, store, transport), defaultBrowserFinder)
        }

        internal fun defaultBlobs(context: Context): BlobStorage =
            FileBlobStorage(File(context.noBackupFilesDir, "ssojet"))

        private const val KEY_ALIAS_CHARS = 32

        private fun sha256Hex(s: String): String =
            MessageDigest
                .getInstance("SHA-256")
                .digest(s.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
    }
}
