# Changelog

## Unreleased (0.1.0)

### Features

* `com.ssojet:ssojet-android`: SSOJet sign-in for native Android apps. Authorization code flow with PKCE (S256) in Custom Tabs, exact redirect matching through `SSOJetRedirectActivity` (custom scheme or App Link), ID token verified on the device (RS256), tokens encrypted with an Android Keystore AES-256-GCM key, automatic single-flight refresh with rotation, refresh-token revocation and federated sign-out, sign-ins that survive process death.
* `com.ssojet:ssojet-android-core`: the pure Kotlin/JVM protocol engine (`SSOJetClient`), usable with your own `AuthBrowser`, `SessionStore` and `HttpTransport`.
* `com.ssojet:ssojet-android-compose`: `SSOJetProvider`, `SignedIn`, `SignedOut`, `rememberAuthState`.
