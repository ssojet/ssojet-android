package com.ssojet

/** Why something went wrong. The same codes as `@ssojet/react-native`, in Kotlin style. */
public enum class SSOJetErrorCode {
    /** An option is unusable (missing client ID, an `http:` domain, a bad redirect URI). */
    INVALID_CONFIG,

    /** Encrypted storage (the Android Keystore) cannot be used. Tokens are never kept anywhere else. */
    STORAGE_UNAVAILABLE,

    /** A request to SSOJet did not complete (offline, timeout, DNS). */
    NETWORK_ERROR,

    /** SSOJet's OpenID configuration was missing, malformed or for another issuer. */
    DISCOVERY_FAILED,

    /** `signIn()` was called while another sign-in was still open. */
    LOGIN_IN_PROGRESS,

    /** SSOJet redirected back with an OAuth error (see [SSOJetException.oauthError]), or the response was unusable. */
    LOGIN_FAILED,

    /** The redirect's `state` is not the one this app sent. Possible CSRF; nothing was exchanged. */
    STATE_MISMATCH,

    /** The browser returned to a URL other than the configured redirect URI. */
    REDIRECT_MISMATCH,

    /** The token endpoint refused the authorization code. */
    TOKEN_EXCHANGE_FAILED,

    /** The ID token failed validation (signature, `iss`, `aud`, `exp`, `nonce`, algorithm). */
    INVALID_ID_TOKEN,

    /** Refreshing the access token failed for a reason other than an ended session. The user stays signed in. */
    REFRESH_FAILED,

    /** The refresh token was refused (expired, revoked or already used). The user is signed out. */
    SESSION_EXPIRED,

    /** No browser that supports Custom Tabs is installed. */
    BROWSER_UNAVAILABLE,
}

/**
 * Every failure the SDK reports. Messages never contain a token, a code, a
 * verifier or any other secret.
 */
public class SSOJetException(
    public val code: SSOJetErrorCode,
    message: String,
    /** The OAuth `error` value SSOJet sent, e.g. `access_denied` or `invalid_grant`. */
    public val oauthError: String? = null,
    /** HTTP status, when the error came from an HTTP response. */
    public val status: Int? = null,
    cause: Throwable? = null,
) : Exception(message, cause) {
    override fun toString(): String = "SSOJetException(${code.name}): $message"
}
