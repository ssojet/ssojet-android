package com.ssojet.android

import android.app.Activity
import android.app.Application
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ssojet.EncryptedSessionStore
import com.ssojet.SSOJetClient
import com.ssojet.SSOJetConfig
import com.ssojet.SSOJetErrorCode
import com.ssojet.SSOJetException
import com.ssojet.SignInResult
import com.ssojet.android.internal.AuthManagementActivity
import com.ssojet.android.internal.BrowserFinder
import com.ssojet.android.internal.RedirectDispatcher
import com.ssojet.android.internal.RedirectEvent
import com.ssojet.testing.MemoryBlobs
import com.ssojet.testing.MockIdp
import com.ssojet.testing.SoftwareAead
import com.ssojet.testing.TestUtil
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowLooper
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

@RunWith(AndroidJUnit4::class)
class SSOJetTest {
    private val app: Application = ApplicationProvider.getApplicationContext()
    private val idp = MockIdp()
    private val blobs = MemoryBlobs()
    private val aead = SoftwareAead()
    private val config = SSOJetConfig(idp.domain, idp.clientId, "com.example.app://callback")
    private val created = mutableListOf<SSOJet>()

    private fun ssojet(finder: BrowserFinder = BrowserFinder { "com.android.chrome" }): SSOJet =
        SSOJet(
            SSOJetClient(config, EncryptedSessionStore(blobs, aead, config.clientId, Dispatchers.Unconfined), idp),
            finder,
        ).also { created += it }

    @Before
    fun reset() = RedirectDispatcher.reset()

    @After
    fun close() {
        created.forEach { it.close() }
        RedirectDispatcher.reset()
    }

    /** Plays the browser: reads the authorization URL from the started activity and returns a redirect. */
    private fun authorizeFrom(activity: Activity): String {
        val started = shadowOf(activity).nextStartedActivity
        assertEquals(AuthManagementActivity::class.java.name, started.component?.className)
        val url = started.getStringExtra("com.ssojet.android.url")!!
        val params = TestUtil.query(url)
        val code = idp.authorize(params)
        return "com.example.app://callback?code=$code&state=${params["state"]}"
    }

    @Test
    fun signInThroughCustomTabs() =
        runTest {
            val sdk = ssojet()
            sdk.awaitLoaded()
            val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
            val result = async { sdk.signIn(activity) }
            runCurrent()
            ShadowLooper.idleMainLooper()
            RedirectDispatcher.deliver(RedirectEvent.Redirect(authorizeFrom(activity)))
            val signedIn = assertIs<SignInResult.SignedIn>(result.await())
            assertEquals("user-1", signedIn.user.sub)
            assertEquals("user-1", sdk.user?.sub)
            assertTrue(sdk.state.value.isSignedIn)
            assertEquals(config, sdk.config)
            assertTrue(sdk.getAccessToken()!!.startsWith("at-"))

            sdk.signOut(activity, federated = false)
            assertNull(sdk.user)
            assertEquals(1, idp.revoked.size)
        }

    @Test
    fun cancelAndBrowserFailure() =
        runTest {
            val sdk = ssojet()
            val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
            val cancelled = async { sdk.signIn(activity) }
            runCurrent()
            RedirectDispatcher.deliver(RedirectEvent.Cancelled)
            assertEquals(SignInResult.Cancelled, cancelled.await())
            val failed = async { runCatching { sdk.signIn(activity) } }
            runCurrent()
            RedirectDispatcher.deliver(RedirectEvent.Failed(android.content.ActivityNotFoundException()))
            assertEquals(
                SSOJetErrorCode.BROWSER_UNAVAILABLE,
                (failed.await().exceptionOrNull() as SSOJetException).code,
            )
        }

    @Test
    fun noCustomTabsBrowser() =
        runTest {
            val sdk = ssojet(finder = { null })
            val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
            val e = assertFailsWith<SSOJetException> { sdk.signIn(activity) }
            assertEquals(SSOJetErrorCode.BROWSER_UNAVAILABLE, e.code)
        }

    @Test
    fun orphanRedirectCompletesInTheBackground() {
        runBlocking {
            val sdk = ssojet()
            val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
            // The caller goes away while the tab is open (or the process dies).
            val job = kotlinx.coroutines.CoroutineScope(Dispatchers.Unconfined).async { sdk.signIn(activity) }
            ShadowLooper.idleMainLooper()
            val redirect = authorizeFrom(activity)
            job.cancel()
            // The process dies; a new process has a new instance, and the redirect arrives with nobody waiting.
            sdk.close()
            val revived = ssojet()
            RedirectDispatcher.deliver(RedirectEvent.Redirect(redirect))
            withTimeout(10_000) { revived.state.first { it.isSignedIn } }
            assertEquals("user-1", revived.user?.sub)
        }
    }

    @Test
    fun orphanCancelClearsThePendingSignIn() {
        runBlocking {
            val sdk = ssojet()
            val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
            val job = kotlinx.coroutines.CoroutineScope(Dispatchers.Unconfined).async { sdk.signIn(activity) }
            ShadowLooper.idleMainLooper()
            job.cancel()
            assertTrue(blobs.files.keys.any { it.startsWith("pending") })
            RedirectDispatcher.deliver(RedirectEvent.Cancelled)
            withTimeout(10_000) {
                while (blobs.files.keys.any { it.startsWith("pending") }) kotlinx.coroutines.delay(10)
            }
            RedirectDispatcher.deliver(RedirectEvent.Failed(IllegalStateException()))
        }
    }

    @Test
    fun handleRedirectFromTheAppsOwnRouter() =
        runTest {
            val sdk = ssojet()
            assertNull(sdk.handleRedirect(Uri.parse("com.example.app://callback?code=x&state=y")))
        }

    @Test
    fun createBuildsTheProductionStack() {
        // AndroidKeyStore does not exist under Robolectric: the store reports
        // itself unavailable and the SDK refuses to sign in rather than fall back.
        val sdk = SSOJet.create(app, config).also { created += it }
        runBlocking { sdk.awaitLoaded() }
        assertEquals(
            SSOJetErrorCode.STORAGE_UNAVAILABLE,
            sdk.state.value.error
                ?.code,
        )
        val custom = SSOJet.create(app, config, idp).also { created += it }
        runBlocking { custom.awaitLoaded() }
        assertTrue(custom.state.value.isLoaded)
    }
}
