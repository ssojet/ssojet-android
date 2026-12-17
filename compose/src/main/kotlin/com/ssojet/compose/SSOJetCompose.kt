package com.ssojet.compose

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.State
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ssojet.AuthState
import com.ssojet.SSOJetUser
import com.ssojet.android.SSOJet

/** The [SSOJet] instance provided by [SSOJetProvider]. */
public val LocalSSOJet: androidx.compose.runtime.ProvidableCompositionLocal<SSOJet?> =
    staticCompositionLocalOf { null }

/** Makes [ssojet] available to [rememberAuthState], [SignedIn] and [SignedOut] below it. */
@Composable
public fun SSOJetProvider(
    ssojet: SSOJet,
    content: @Composable () -> Unit,
) {
    CompositionLocalProvider(LocalSSOJet provides ssojet, content = content)
}

/** The provided [SSOJet]; throws if there is no [SSOJetProvider] above. */
@Composable
public fun currentSSOJet(): SSOJet =
    checkNotNull(LocalSSOJet.current) { "SSOJet is not provided: wrap the UI in SSOJetProvider(ssojet) { ... }" }

/** The [AuthState], collected while the UI is at least STARTED. */
@Composable
public fun rememberAuthState(ssojet: SSOJet = currentSSOJet()): State<AuthState> =
    ssojet.state.collectAsStateWithLifecycle()

/** Shows [content] only when a user is signed in. */
@Composable
public fun SignedIn(
    ssojet: SSOJet = currentSSOJet(),
    content: @Composable (SSOJetUser) -> Unit,
) {
    SignedInContent(rememberAuthState(ssojet).value, content)
}

@Composable
internal fun SignedInContent(
    state: AuthState,
    content: @Composable (SSOJetUser) -> Unit,
) {
    val user = state.user
    if (state.isLoaded && state.isSignedIn && user != null) content(user)
}

/** Shows [content] only once the session has been read and nobody is signed in. */
@Composable
public fun SignedOut(
    ssojet: SSOJet = currentSSOJet(),
    content: @Composable () -> Unit,
) {
    SignedOutContent(rememberAuthState(ssojet).value, content)
}

@Composable
internal fun SignedOutContent(
    state: AuthState,
    content: @Composable () -> Unit,
) {
    if (state.isLoaded && !state.isSignedIn) content()
}
