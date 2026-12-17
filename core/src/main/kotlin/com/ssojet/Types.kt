package com.ssojet

/** The signed-in user, read from the verified ID token. Same shape as in `@ssojet/react-native`. */
public data class SSOJetUser(
    /** Stable user identifier (the ID token's `sub`). */
    val sub: String,
    val email: String? = null,
    val name: String? = null,
    /**
     * Every claim about the user from the ID token, as Kotlin values: [String],
     * [Long], [Double], [Boolean], [List], [Map] or `null`. Never a token.
     */
    val claims: Map<String, Any?> = emptyMap(),
)

/** A snapshot of the client's state, published through [SSOJetClient.state]. */
public data class AuthState(
    /** False until the stored session has been read. */
    val isLoaded: Boolean,
    val isSignedIn: Boolean,
    val user: SSOJetUser?,
    /** The last error from a background operation (restoring, an interrupted sign-in, refresh), or null. */
    val error: SSOJetException?,
) {
    public companion object {
        /** Before the stored session has been read. */
        public val Loading: AuthState = AuthState(isLoaded = false, isSignedIn = false, user = null, error = null)

        /** Nobody is signed in. */
        public val SignedOut: AuthState = AuthState(isLoaded = true, isSignedIn = false, user = null, error = null)
    }
}

/** Options for a single sign-in. */
public data class SignInOptions(
    /** Send the user straight to one customer's identity provider. Sent as `connection_id`. */
    val connectionId: String? = null,
    /** Route by email domain to the right identity provider, or prefill the email. Sent as `login_hint`. */
    val loginHint: String? = null,
    /** OIDC `prompt`, e.g. `login` to make SSOJet ask for credentials again. */
    val prompt: String? = null,
    /** Extra authorization request parameters. Cannot override `state`, `nonce`, PKCE or the redirect. */
    val params: Map<String, String> = emptyMap(),
)

/** What a sign-in ends with. Failures throw [SSOJetException]. */
public sealed interface SignInResult {
    /** The user signed in. */
    public data class SignedIn(
        val user: SSOJetUser,
    ) : SignInResult

    /** The user closed the browser. */
    public data object Cancelled : SignInResult
}

/**
 * Opens a URL in the system browser and waits for it to come back to the
 * redirect URI. On Android this is Custom Tabs; tests use a fake.
 */
public fun interface AuthBrowser {
    /**
     * Opens [url] and suspends until the browser returns to [returnUri]
     * ([BrowserResult.Redirect] with the full URL) or the user closes it
     * ([BrowserResult.Cancelled]).
     */
    public suspend fun open(
        url: String,
        returnUri: String,
    ): BrowserResult
}

/** What [AuthBrowser.open] ends with. */
public sealed interface BrowserResult {
    /** The browser was sent to [url], a URL the app's redirect handler received. */
    public data class Redirect(
        val url: String,
    ) : BrowserResult

    /** The user closed the browser. */
    public data object Cancelled : BrowserResult
}
