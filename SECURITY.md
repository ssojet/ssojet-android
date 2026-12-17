# Security Policy

## Supported versions

Only the latest released version of the SSOJet Android SDK receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub private vulnerability reporting:
<https://github.com/ssojet/ssojet-android/security/advisories/new>

Include what you found, how to reproduce it, and the affected version. We aim to
acknowledge a report within 3 business days and keep you updated until it is fixed.

## Scope

Reports about any of these are especially welcome:

- completing a sign-in with a `state`, `nonce` or PKCE verifier the app did not create;
- an ID token accepted with a bad signature, another issuer or audience, an expired time, or an algorithm other than RS256;
- a token written anywhere but the Keystore-encrypted store, readable without the Keystore key, or left behind after `signOut()`;
- a redirect accepted from a URI that is not exactly the configured `redirectUri`, or a forged intent to `SSOJetRedirectActivity` that signs anyone in;
- a WebView being used, or a request carrying a token sent anywhere but SSOJet over https.

Issues in the SSOJet service itself belong with SSOJet support, not here.

## How the SDK is built to be safe

| Threat | Defence |
|---|---|
| Stolen authorization code (another app registers the scheme) | PKCE S256 on every sign-in (RFC 7636), fresh 256-bit verifier; `plain` never sent. App Links supported for a redirect no other app can claim. |
| Login CSRF / injected response | Fresh 256-bit `state`, compared in constant time before anything else is read; repeated parameters refused; the pending sign-in is single use and expires after 10 minutes. |
| Forged intent to the exported redirect activity | It only forwards `VIEW` intents; without the matching `state` (stored encrypted) nothing is exchanged. |
| ID token replay | Fresh `nonce` per sign-in, required in the ID token. |
| Forged ID token | RS256 against SSOJet's JWKS; `none`, HMAC and other algorithms refused; `crit` refused; `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `sub` checked (OIDC Core §3.1.3.7); keys under 2048 bits ignored; unknown `kid` refetches at most once per 30 s. |
| Mix-up | Discovery must declare exactly the configured issuer; `iss` response parameter (RFC 9207) must match. |
| Embedded browser credential theft | Custom Tabs only, never a WebView (RFC 8252 §8.12). |
| Token theft from storage | AES-256-GCM with a non-exportable Android Keystore key; ciphertext in `noBackupFilesDir`; associated data binds each blob to its purpose and client. No plaintext fallback. |
| Refresh token reuse | Single-flight refresh, rotation stored atomically; a refused refresh token ends the session and deletes everything. |
| Downgrade to http | All endpoints must be https, checked at discovery and before each request; redirects not followed. |
| Leaking secrets | The SDK never logs; `toString()` of sessions, requests and errors omits tokens, codes and verifiers. |
