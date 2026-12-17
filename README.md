# SSOJet Android SDK

**Add enterprise SSO sign-in to a native Android app.** OAuth 2.0 with PKCE in
Custom Tabs, ID tokens verified on the device, tokens encrypted with an
Android Keystore key. Kotlin, coroutines and `StateFlow`, with optional
Jetpack Compose helpers.

[![CI](https://github.com/ssojet/ssojet-android/actions/workflows/ci.yml/badge.svg)](https://github.com/ssojet/ssojet-android/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

The API mirrors [`@ssojet/react-native`](https://github.com/ssojet/ssojet-react-native):
`signIn`, `signOut`, `getAccessToken` (automatic, single-flight refresh), the
user from the ID token, and sign-ins that finish even if Android kills the app
while the browser is open.

## How it works

The app is a public OAuth client, as [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)
("OAuth 2.0 for Native Apps") describes. There is no client secret in the app.

```
App ── signIn() ──▶ Custom Tab ──▶ SSOJet (SAML, OIDC, Okta, Entra ID, ...)
    ◀── com.example.app://callback?code=...&state=... ── SSOJetRedirectActivity
App ── code + PKCE verifier ──▶ SSOJet /oauth2/token ──▶ access, refresh and ID tokens
    verifies the ID token (RS256, iss, aud, exp, nonce), encrypts and stores the tokens
```

## Modules

| Artifact | What it is |
|---|---|
| `com.ssojet:ssojet-android` | The SDK: `SSOJet`, Custom Tabs, the redirect activity, Keystore storage. Depends on `-core`. |
| `com.ssojet:ssojet-android-core` | Pure Kotlin/JVM protocol engine (`SSOJetClient`): PKCE, discovery, ID token verification, refresh, storage format. |
| `com.ssojet:ssojet-android-compose` | Optional Jetpack Compose helpers: `SSOJetProvider`, `SignedIn`, `SignedOut`, `rememberAuthState`. |

Requirements: minSdk 24 (Android 7.0); built with compileSdk 37.2 and tested for targetSdk 37; a browser that supports
Custom Tabs (Chrome, Firefox, Samsung Internet, Edge, ...).

## Configure SSOJet

In the SSOJet dashboard:

1. Create an application with type **Native**.
2. Set its token endpoint authentication method to **none** (a public client).
   Otherwise SSOJet treats the app as confidential and refuses refreshes
   without a secret, which an app must never contain.
3. Add the redirect URI as an allowed callback URL, exactly as the app sends
   it, e.g. `com.example.myapp://callback`.
4. Copy the domain (e.g. `acme.auth.ssojet.com`) and the client ID.

Use a reverse-domain scheme you own (`com.example.myapp`), not a short word
like `myapp` ([RFC 8252 §7.1](https://www.rfc-editor.org/rfc/rfc8252#section-7.1)).
PKCE protects the code even if another app registers the same scheme.

## Install

```kotlin
// app/build.gradle.kts
android {
    defaultConfig {
        // The scheme of your redirect URI. Fills the intent filter of SSOJetRedirectActivity.
        manifestPlaceholders["ssojetRedirectScheme"] = "com.example.myapp"
    }
}

dependencies {
    implementation("com.ssojet:ssojet-android:0.1.0")
    implementation("com.ssojet:ssojet-android-compose:0.1.0") // optional
}
```

Nothing else goes in your manifest: the library declares its activities, the
`INTERNET` permission and the Custom Tabs `<queries>` entry.

## Quick start

Create **one** instance for the whole app:

```kotlin
class App : Application() {
    lateinit var ssojet: SSOJet

    override fun onCreate() {
        super.onCreate()
        ssojet = SSOJet.create(this, SSOJetConfig(
            domain = "acme.auth.ssojet.com",
            clientId = "YOUR_CLIENT_ID",
            redirectUri = "com.example.myapp://callback",
        ))
    }
}
```

Sign in from a `ViewModel` (its scope survives rotation):

```kotlin
class AuthViewModel(private val ssojet: SSOJet) : ViewModel() {
    val state: StateFlow<AuthState> = ssojet.state

    fun signIn(activity: Activity) = viewModelScope.launch {
        try {
            when (val result = ssojet.signIn(activity, SignInOptions(loginHint = "jane@acme.com"))) {
                is SignInResult.SignedIn -> Log.i("auth", "hello ${result.user.email}")
                SignInResult.Cancelled -> Unit
            }
        } catch (e: SSOJetException) {
            // e.code: SSOJetErrorCode.LOGIN_FAILED, NETWORK_ERROR, BROWSER_UNAVAILABLE, ...
        }
    }

    fun signOut(activity: Activity) = viewModelScope.launch { ssojet.signOut(activity) }
}
```

Call your API:

```kotlin
val token = ssojet.getAccessToken() ?: return // null: signed out or session ended
request.header("Authorization", "Bearer $token")
```

`getAccessToken()` refreshes when the token expires within
`refreshLeewaySeconds` (default 60). Concurrent callers share one refresh,
because SSOJet rotates refresh tokens and a second refresh would present a
token the first one already used. A refused refresh token (`invalid_grant`)
signs the user out and sets `state.error` to `SESSION_EXPIRED`; a network
failure throws and leaves the user signed in.

### Jetpack Compose

```kotlin
setContent {
    SSOJetProvider(app.ssojet) {
        SignedOut { Button(onClick = { vm.signIn(this@MainActivity) }) { Text("Sign in with SSO") } }
        SignedIn { user -> Text("Signed in as ${user.email}") }
    }
}
```

`rememberAuthState()` gives the whole `AuthState` (lifecycle-aware).

### Options

`SSOJetConfig(domain, clientId, redirectUri, scope, issuer, authorizationParams,
postLogoutRedirectUri, clockToleranceSeconds, refreshLeewaySeconds, timeoutMillis)`.
The default scope is `openid profile email offline_access` (`offline_access`
gives a refresh token). Set `issuer` only for the `/v1/` endpoints
(`https://<domain>/v1/`) or a custom token issuer.

`SignInOptions(connectionId, loginHint, prompt, params)`: `connectionId` goes
straight to one customer's identity provider; `loginHint` routes by email
domain. `params` cannot override `state`, `nonce`, PKCE, scope or the redirect.

To use your own HTTP stack (OkHttp, certificate pinning), implement
`HttpTransport` and call `SSOJet.create(context, config, transport)`.

### When the app is killed during sign-in

Android may kill the app while the Custom Tab is in front. The SDK saves the
pending sign-in (state, nonce, PKCE verifier, encrypted) before opening the
tab, for up to ten minutes. When the redirect arrives in the new process,
`SSOJetRedirectActivity` hands it to the `SSOJet` instance, which finishes the
sign-in in the background; observe `state` to see the user. The same happens
if the coroutine that called `signIn` was cancelled.

### App Links instead of a custom scheme

A verified https App Link (`https://app.example.com/ssojet/callback`) cannot be
claimed by another app. Set `redirectUri` to it, publish
`/.well-known/assetlinks.json`, and add the filter to the redirect activity in
your manifest (keep `manifestPlaceholders["ssojetRedirectScheme"]` set to any
value you own):

```xml
<activity android:name="com.ssojet.android.SSOJetRedirectActivity" android:exported="true"
    tools:node="merge">
    <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="https" android:host="app.example.com" android:path="/ssojet/callback" />
    </intent-filter>
</activity>
```

Test this on real devices with each browser you support: some browsers do not
hand a server redirect to an App Link from inside a Custom Tab.

### Sign-out

`signOut(activity)` deletes the tokens first, then revokes the refresh token
(RFC 7009) and, if SSOJet's discovery document has an `end_session_endpoint`,
ends the SSOJet browser session in a Custom Tab, returning to
`postLogoutRedirectUri`. Pass no activity (or `federated = false`) to skip the
browser. The user is signed out locally whatever happens next.

## Security

- **Custom Tabs only**, never a WebView (RFC 8252 §8.12). If no browser
  supports Custom Tabs, `signIn` throws `BROWSER_UNAVAILABLE`.
- **PKCE S256, `state` and `nonce`**: fresh 256-bit values from `SecureRandom`
  for every sign-in; `state` is checked (constant time) before anything else
  in the response; repeated parameters are refused; the pending sign-in is
  single use.
- **Exact redirect matching**: scheme, host, port and path must equal the
  configured redirect URI; fragments, userinfo and odd characters are refused.
- **Mix-up defence**: discovery must declare exactly the configured issuer,
  and an `iss` response parameter (RFC 9207) must match.
- **ID token verified on the device**: RS256 only (`none`, HS* and everything
  else refused), signature against SSOJet's JWKS (keys under 2048 bits
  ignored; an unknown `kid` refetches the key set at most once per 30 s), then
  `iss`, `aud`, `azp`, `exp`, `iat`, `nbf` (60 s leeway), `nonce` and `sub`.
  A refreshed ID token must be for the same `sub`.
- **Tokens encrypted at rest** with AES-256-GCM under a non-exportable Android
  Keystore key, in one file under `noBackupFilesDir` (never in a backup). The
  file is bound to its purpose and client through GCM associated data. If the
  key is lost (e.g. Keystore reset) the user is signed out, never half signed
  in. There is no plaintext fallback.
- **https only**: every endpoint must be https, checked at discovery and
  before each request; redirects are not followed; responses are capped at 1 MiB.
- **No secrets in logs or errors**: the SDK does not log, and `toString()` of
  sessions, requests and errors never includes a token, code or verifier.

### Why not EncryptedSharedPreferences or Tink?

`androidx.security:security-crypto` (EncryptedSharedPreferences) is deprecated.
DataStore + Tink would work, but adds two dependencies (Tink alone is over a
megabyte, plus protobuf) to encrypt one small record. The SDK instead uses the
platform's Keystore AES-GCM directly (about 80 lines, `KeystoreAead`) and an
atomic file: the session is written as a single encrypted blob, so a crash
during refresh-token rotation can never leave a new access token next to an old
refresh token.

## Development

Everything builds in Docker; nothing but Docker is needed on the host:

```bash
scripts/docker-gradle.sh spotlessCheck detekt
scripts/docker-gradle.sh :core:test :android:testDebugUnitTest :compose:testDebugUnitTest
scripts/docker-gradle.sh :android:lintRelease :compose:lintRelease
scripts/docker-gradle.sh :core:koverVerify koverXmlReport
scripts/docker-gradle.sh :android:assembleRelease :compose:assembleRelease publishAllPublicationsToLocalRepository
```

The tests run against an in-process mock OpenID provider with generated RSA
keys (`core/src/testFixtures`), with real PKCE checking at its token endpoint.
They never call ssojet.com. The Android parts run under Robolectric; the
Keystore is replaced by a software JCA provider there, so see
"Verified on a device" below.

### Verified on a device (not covered by unit tests)

- Keystore key generation, encryption and decryption on API 24, 28 (StrongBox
  devices), 34 and 36; behaviour after "clear credentials" / lock-screen change.
- Custom Tab launch and return with Chrome, Firefox, Samsung Internet; closing
  the tab reports `Cancelled`.
- Process death while the tab is open ("Don't keep activities" and
  `adb shell am kill`): the sign-in finishes on return.
- App Link redirects with each browser.
- Federated sign-out returning to the app.

## License

MIT, see [LICENSE](./LICENSE).
