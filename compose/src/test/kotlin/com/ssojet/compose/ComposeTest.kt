package com.ssojet.compose

import android.app.Application
import androidx.compose.foundation.text.BasicText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ssojet.AuthState
import com.ssojet.SSOJetConfig
import com.ssojet.SSOJetUser
import com.ssojet.android.SSOJet
import kotlinx.coroutines.runBlocking
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

@RunWith(AndroidJUnit4::class)
class ComposeTest {
    @get:Rule
    val rule = createComposeRule()

    private val user = SSOJetUser(sub = "user-1", email = "jane@example.com")

    @Test
    fun signedInShowsOnlyForAUser() {
        rule.setContent {
            SignedInContent(AuthState(isLoaded = true, isSignedIn = true, user = user, error = null)) {
                BasicText("hello ${it.email}")
            }
            SignedOutContent(
                AuthState(isLoaded = true, isSignedIn = true, user = user, error = null),
            ) { BasicText("signed out A") }
            SignedInContent(AuthState.Loading) { BasicText("never") }
            SignedOutContent(AuthState.Loading) { BasicText("never") }
            SignedOutContent(AuthState.SignedOut) { BasicText("signed out B") }
        }
        rule.onNodeWithText("hello jane@example.com").assertExists()
        rule.onNodeWithText("signed out A").assertDoesNotExist()
        rule.onNodeWithText("never").assertDoesNotExist()
        rule.onNodeWithText("signed out B").assertExists()
    }

    @Test
    fun providerAndStateCollection() {
        val app: Application = ApplicationProvider.getApplicationContext()
        val sdk = SSOJet.create(app, SSOJetConfig("acme.auth.ssojet.com", "cid", "com.example.app://callback"))
        // Under Robolectric there is no AndroidKeyStore, so the SDK loads signed out.
        runBlocking { sdk.awaitLoaded() }
        var loaded = false
        rule.setContent {
            SSOJetProvider(sdk) {
                loaded = rememberAuthState().value.isLoaded
                SignedOut { BasicText("please sign in") }
                SignedIn { BasicText("welcome") }
            }
        }
        rule.onNodeWithText("please sign in").assertExists()
        rule.onNodeWithText("welcome").assertDoesNotExist()
        assertTrue(loaded)
        sdk.close()
    }

    @Test
    fun missingProviderFailsClearly() {
        assertFailsWith<IllegalStateException> {
            rule.setContent { currentSSOJet() }
        }
    }
}
