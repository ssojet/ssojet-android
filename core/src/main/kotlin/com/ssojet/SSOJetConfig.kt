package com.ssojet

import com.ssojet.internal.ParsedUrl
import com.ssojet.internal.parseUrl

/**
 * How the app talks to SSOJet. Validated when constructed: an unusable value
 * throws [SSOJetException] with [SSOJetErrorCode.INVALID_CONFIG].
 *
 * @param domain your SSOJet domain, e.g. `acme.auth.ssojet.com`. A leading `https://` is tolerated.
 * @param clientId the client ID of a **Native** application in SSOJet. There is no client secret.
 * @param redirectUri where SSOJet sends the user back, exactly as registered, e.g.
 *   `com.example.myapp://callback`, or a verified App Link such as `https://app.example.com/ssojet/callback`.
 * @param scope space-separated scopes; must include `openid`.
 * @param issuer the exact `iss` the tokens carry. Leave null unless the project uses the `/v1/`
 *   endpoints (`https://<domain>/v1/`) or a custom token issuer.
 * @param authorizationParams extra parameters for every authorization request, e.g. `ui_locales`.
 * @param postLogoutRedirectUri where SSOJet returns after a federated sign-out. Defaults to [redirectUri].
 * @param clockToleranceSeconds allowed clock skew when checking token times (0..300).
 * @param refreshLeewaySeconds refresh the access token this many seconds before it expires.
 * @param timeoutMillis timeout for each request to SSOJet.
 */
public class SSOJetConfig(
    domain: String,
    clientId: String,
    redirectUri: String,
    scope: String = DEFAULT_SCOPE,
    issuer: String? = null,
    authorizationParams: Map<String, String> = emptyMap(),
    postLogoutRedirectUri: String? = null,
    clockToleranceSeconds: Long = DEFAULT_CLOCK_TOLERANCE_SECONDS,
    refreshLeewaySeconds: Long = DEFAULT_REFRESH_LEEWAY_SECONDS,
    timeoutMillis: Int = DEFAULT_TIMEOUT_MILLIS,
) {
    public val domain: String
    public val clientId: String
    public val redirectUri: String
    public val postLogoutRedirectUri: String
    public val scope: String
    public val authorizationParams: Map<String, String>
    public val clockToleranceSeconds: Long
    public val refreshLeewaySeconds: Long
    public val timeoutMillis: Int

    /** The `iss` ID tokens must carry. */
    public val issuer: String

    /** The issuer the discovery document must declare. */
    internal val discoveryIssuer: String
    internal val discoveryUrl: String
    internal val redirect: ParsedUrl

    init {
        val d =
            requireText(domain, "domain")
                .replace(Regex("^https://", RegexOption.IGNORE_CASE), "")
                .trimEnd('/')
                .lowercase()
        if (!DOMAIN_PATTERN.matches(d)) fail("domain must be a host name such as acme.auth.ssojet.com (https only)")
        this.domain = d
        this.clientId = requireText(clientId, "clientId")
        this.redirectUri = requireText(redirectUri, "redirectUri")
        this.redirect = validateRedirectUri(this.redirectUri, "redirectUri")
        this.postLogoutRedirectUri =
            postLogoutRedirectUri?.let { requireText(it, "postLogoutRedirectUri") } ?: this.redirectUri
        validateRedirectUri(this.postLogoutRedirectUri, "postLogoutRedirectUri")

        this.scope =
            scope
                .trim()
                .split(WHITESPACE)
                .filter { it.isNotEmpty() }
                .joinToString(" ")
        if ("openid" !in this.scope.split(' ')) fail("scope must include \"openid\"")

        for (k in authorizationParams.keys) {
            if (k in RESERVED_PARAMS) fail("authorizationParams may not set \"$k\"")
        }
        this.authorizationParams = LinkedHashMap(authorizationParams)

        if (clockToleranceSeconds !in 0..MAX_CLOCK_TOLERANCE_SECONDS) {
            fail("clockToleranceSeconds must be between 0 and $MAX_CLOCK_TOLERANCE_SECONDS")
        }
        if (refreshLeewaySeconds < 0) fail("refreshLeewaySeconds must not be negative")
        if (timeoutMillis <= 0) fail("timeoutMillis must be positive")
        this.clockToleranceSeconds = clockToleranceSeconds
        this.refreshLeewaySeconds = refreshLeewaySeconds
        this.timeoutMillis = timeoutMillis

        val (iss, discIss) = resolveIssuer(d, issuer)
        this.issuer = iss
        this.discoveryIssuer = discIss
        this.discoveryUrl = "$discIss.well-known/openid-configuration"
    }

    override fun toString(): String = "SSOJetConfig(domain=$domain, clientId=$clientId, redirectUri=$redirectUri)"

    public companion object {
        public const val DEFAULT_SCOPE: String = "openid profile email offline_access"
        public const val DEFAULT_CLOCK_TOLERANCE_SECONDS: Long = 60
        public const val DEFAULT_REFRESH_LEEWAY_SECONDS: Long = 60
        public const val DEFAULT_TIMEOUT_MILLIS: Int = 15_000
        private const val MAX_CLOCK_TOLERANCE_SECONDS = 300L

        /** Parameters the SDK sets itself. Overriding them would defeat PKCE, state or nonce. */
        internal val RESERVED_PARAMS: Set<String> =
            setOf(
                "client_id",
                "redirect_uri",
                "response_type",
                "response_mode",
                "scope",
                "state",
                "nonce",
                "code_challenge",
                "code_challenge_method",
                "client_secret",
                "request",
                "request_uri",
            )

        // Schemes that are never a valid native redirect target.
        private val FORBIDDEN_SCHEMES =
            setOf("http", "javascript", "data", "file", "vbscript", "about", "blob", "content", "intent")
        private val DOMAIN_PATTERN = Regex("^[a-z0-9.-]+(:[0-9]{1,5})?$")
        private val WHITESPACE = Regex("\\s+")

        private fun fail(message: String): Nothing = throw SSOJetException(SSOJetErrorCode.INVALID_CONFIG, message)

        private fun requireText(
            value: String,
            field: String,
        ): String {
            val t = value.trim()
            if (t.isEmpty()) fail("Missing required option: $field")
            return t
        }

        /** A native redirect URI: a private-use scheme or an https App Link. */
        internal fun validateRedirectUri(
            value: String,
            field: String,
        ): ParsedUrl {
            val p = parseUrl(value) ?: fail("$field is not a valid absolute URI")
            if (p.scheme in FORBIDDEN_SCHEMES) fail("$field may not use the ${p.scheme}: scheme")
            if (p.scheme == "https" && p.host.isEmpty()) fail("$field must have a host")
            if (p.query != null || p.fragment != null) fail("$field may not contain a query or fragment")
            if (!p.hasAuthority && p.path.isEmpty()) fail("$field has no host or path")
            return p
        }

        /**
         * Same rules as the other SSOJet SDKs. Default: issuer and discovery are
         * both `https://<domain>/`. An issuer on the domain with a path (`/v1/`)
         * has its discovery under that path. Any other value is a custom token
         * issuer: discovery stays on the domain and only `iss` is checked against it.
         */
        private fun resolveIssuer(
            domain: String,
            configured: String?,
        ): Pair<String, String> {
            val root = "https://$domain/"
            if (configured == null) return root to root
            val value = configured.trim()
            if (value.isEmpty()) fail("issuer must not be empty when set")
            val p = parseUrl(value)
            val authority = p?.let { if (it.port.isEmpty()) it.host else "${it.host}:${it.port}" }
            if (p != null && p.hasAuthority && authority == domain) {
                if (p.scheme != "https") fail("issuer on the SSOJet domain must use https")
                if (p.query != null || p.fragment != null) fail("issuer must not contain a query or fragment")
                val withSlash = "https://$domain${p.path.trimEnd('/')}/"
                return withSlash to withSlash
            }
            return value to root
        }
    }
}
