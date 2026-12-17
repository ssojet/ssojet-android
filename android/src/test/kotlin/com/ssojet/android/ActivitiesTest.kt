package com.ssojet.android

import android.app.Activity
import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ssojet.android.internal.AuthManagementActivity
import com.ssojet.android.internal.RedirectDispatcher
import com.ssojet.android.internal.RedirectEvent
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

@RunWith(AndroidJUnit4::class)
class ActivitiesTest {
    private val app: Application = ApplicationProvider.getApplicationContext()

    @Before
    @After
    fun reset() = RedirectDispatcher.reset()

    @Test
    fun redirectActivityForwardsViewIntents() {
        val uri = Uri.parse("com.example.app://callback?code=c&state=s")
        val controller =
            Robolectric.buildActivity(SSOJetRedirectActivity::class.java, Intent(Intent.ACTION_VIEW, uri)).create()
        val activity = controller.get()
        val next = shadowOf(activity).nextStartedActivity
        assertEquals(ComponentName(app, AuthManagementActivity::class.java), next.component)
        assertEquals(uri, next.data)
        assertTrue(next.flags and Intent.FLAG_ACTIVITY_CLEAR_TOP != 0)
        assertTrue(next.flags and Intent.FLAG_ACTIVITY_SINGLE_TOP != 0)
        assertTrue(activity.isFinishing)
    }

    @Test
    fun redirectActivityIgnoresOtherIntents() {
        val noData =
            Robolectric
                .buildActivity(
                    SSOJetRedirectActivity::class.java,
                    Intent(Intent.ACTION_VIEW),
                ).create()
                .get()
        assertNull(shadowOf(noData).nextStartedActivity)
        assertTrue(noData.isFinishing)
        val send =
            Robolectric
                .buildActivity(SSOJetRedirectActivity::class.java, Intent(Intent.ACTION_SEND, Uri.parse("x://y")))
                .create()
                .get()
        assertNull(shadowOf(send).nextStartedActivity)
    }

    private fun startIntent(context: android.content.Context = app) =
        AuthManagementActivity.startIntent(
            context,
            "https://acme.auth.ssojet.com/oauth2/authorize?x=1",
            "com.android.chrome",
        )

    @Test
    fun managementActivityOpensTheTabThenReportsTheRedirect() {
        val waiter = RedirectDispatcher.register()
        val controller = Robolectric.buildActivity(AuthManagementActivity::class.java, startIntent()).setup()
        val tab = shadowOf(controller.get()).nextStartedActivity
        assertEquals(Intent.ACTION_VIEW, tab.action)
        assertEquals("com.android.chrome", tab.`package`)
        assertEquals("https://acme.auth.ssojet.com/oauth2/authorize?x=1", tab.dataString)
        assertTrue(tab.hasExtra("android.support.customtabs.extra.SESSION"), "a Custom Tabs intent")
        assertTrue(!waiter.isCompleted)

        controller.pause()
        controller.newIntent(AuthManagementActivity.redirectIntent(app, Uri.parse("com.example.app://callback?code=c")))
        controller.resume()
        assertEquals(RedirectEvent.Redirect("com.example.app://callback?code=c"), waiter.getCompleted())
        assertTrue(controller.get().isFinishing)
    }

    @Test
    fun closingTheTabIsACancel() {
        val waiter = RedirectDispatcher.register()
        val controller = Robolectric.buildActivity(AuthManagementActivity::class.java, startIntent()).setup()
        controller.pause().resume()
        assertEquals(RedirectEvent.Cancelled, waiter.getCompleted())
    }

    @Test
    fun survivesRecreationWithoutReopeningTheTab() {
        val waiter = RedirectDispatcher.register()
        val controller = Robolectric.buildActivity(AuthManagementActivity::class.java, startIntent()).setup()
        shadowOf(controller.get()).nextStartedActivity
        val recreated = controller.recreate()
        assertNull(shadowOf(recreated.get()).nextStartedActivity, "the tab is not opened twice")
        // Back from the tab without a redirect after recreation: cancelled.
        recreated.pause().resume()
        assertEquals(RedirectEvent.Cancelled, waiter.getCompleted())
    }

    @Test
    fun redirectAfterProcessDeathBecomesAnOrphan() {
        // A fresh management activity started only by the redirect, nobody waiting.
        Robolectric
            .buildActivity(
                AuthManagementActivity::class.java,
                AuthManagementActivity.redirectIntent(app, Uri.parse("com.example.app://callback?code=c")),
            ).setup()
        assertEquals(
            RedirectEvent.Redirect("com.example.app://callback?code=c"),
            RedirectDispatcher.orphans.tryReceive().getOrNull(),
        )
    }

    @Test
    fun missingExtrasCancel() {
        val waiter = RedirectDispatcher.register()
        Robolectric
            .buildActivity(
                AuthManagementActivity::class.java,
                Intent(app, AuthManagementActivity::class.java),
            ).setup()
        assertEquals(RedirectEvent.Cancelled, waiter.getCompleted())
    }

    @Test
    fun noBrowserActivityFails() {
        shadowOf(app).checkActivities(true)
        val waiter = RedirectDispatcher.register()
        Robolectric.buildActivity(AuthManagementActivity::class.java, startIntent()).setup()
        assertIs<RedirectEvent.Failed>(waiter.getCompleted())
        // A failure nobody waits for is dropped, not queued.
        RedirectDispatcher.deliver(RedirectEvent.Failed(IllegalStateException()))
        assertTrue(RedirectDispatcher.orphans.tryReceive().isFailure)
    }

    @Test
    fun startIntentFromNonActivityContextUsesNewTask() {
        assertTrue(startIntent(app).flags and Intent.FLAG_ACTIVITY_NEW_TASK != 0)
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        assertEquals(0, startIntent(activity).flags and Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    @Test
    fun newerWaiterReplacesOlder() {
        val first = RedirectDispatcher.register()
        val second = RedirectDispatcher.register()
        assertEquals(RedirectEvent.Cancelled, first.getCompleted())
        RedirectDispatcher.unregister(first)
        RedirectDispatcher.deliver(RedirectEvent.Redirect("x://y"))
        assertEquals(RedirectEvent.Redirect("x://y"), second.getCompleted())
    }
}
