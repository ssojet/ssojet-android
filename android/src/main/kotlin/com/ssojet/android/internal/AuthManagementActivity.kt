package com.ssojet.android.internal

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.net.toUri

/**
 * Opens the Custom Tab and stays underneath it. When it is resumed it
 * either has the redirect (delivered by [com.ssojet.android.SSOJetRedirectActivity]
 * through `onNewIntent`) or the user closed the tab. Survives process death:
 * whether the tab was opened is kept in the saved instance state.
 */
internal class AuthManagementActivity : Activity() {
    private var authStarted = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        authStarted = savedInstanceState?.getBoolean(KEY_STARTED, false) ?: false
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        val data = intent.data
        when {
            data != null -> finishWith(RedirectEvent.Redirect(data.toString()))
            !authStarted -> launchTab()
            else -> finishWith(RedirectEvent.Cancelled)
        }
    }

    private fun launchTab() {
        val url = intent.getStringExtra(EXTRA_URL)
        val browserPackage = intent.getStringExtra(EXTRA_PACKAGE)
        if (url == null || browserPackage == null) {
            finishWith(RedirectEvent.Cancelled)
            return
        }
        val tab = CustomTabsIntent.Builder().setShowTitle(true).build()
        tab.intent.setPackage(browserPackage)
        try {
            tab.launchUrl(this, url.toUri())
            authStarted = true
        } catch (e: ActivityNotFoundException) {
            finishWith(RedirectEvent.Failed(e))
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_STARTED, authStarted)
    }

    private fun finishWith(event: RedirectEvent) {
        RedirectDispatcher.deliver(event)
        finish()
    }

    companion object {
        private const val KEY_STARTED = "com.ssojet.android.authStarted"
        private const val EXTRA_URL = "com.ssojet.android.url"
        private const val EXTRA_PACKAGE = "com.ssojet.android.browserPackage"

        fun startIntent(
            context: Context,
            url: String,
            browserPackage: String,
        ): Intent =
            Intent(context, AuthManagementActivity::class.java)
                .putExtra(EXTRA_URL, url)
                .putExtra(EXTRA_PACKAGE, browserPackage)
                .apply { if (context !is Activity) addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }

        fun redirectIntent(
            context: Context,
            data: Uri,
        ): Intent =
            Intent(context, AuthManagementActivity::class.java)
                .setData(data)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
    }
}
