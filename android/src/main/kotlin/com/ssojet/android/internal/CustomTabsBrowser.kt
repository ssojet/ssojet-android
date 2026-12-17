package com.ssojet.android.internal

import android.content.Context
import androidx.browser.customtabs.CustomTabsClient
import com.ssojet.AuthBrowser
import com.ssojet.BrowserResult
import com.ssojet.SSOJetErrorCode
import com.ssojet.SSOJetException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Finds the package of a browser that supports Custom Tabs, preferring the user's default. */
internal fun interface BrowserFinder {
    fun find(context: Context): String?
}

internal val defaultBrowserFinder = BrowserFinder { CustomTabsClient.getPackageName(it, emptyList()) }

/**
 * [AuthBrowser] over Custom Tabs: the system browser, never a WebView
 * (RFC 8252 section 8.12). Starts [AuthManagementActivity] from [context]
 * and suspends until it reports the redirect or a cancel.
 */
internal class CustomTabsBrowser(
    private val context: Context,
    private val finder: BrowserFinder = defaultBrowserFinder,
) : AuthBrowser {
    override suspend fun open(
        url: String,
        returnUri: String,
    ): BrowserResult {
        val browserPackage =
            finder.find(context)
                ?: throw SSOJetException(
                    SSOJetErrorCode.BROWSER_UNAVAILABLE,
                    "No browser that supports Custom Tabs is installed",
                )
        val waiter = RedirectDispatcher.register()
        try {
            withContext(Dispatchers.Main.immediate) {
                context.startActivity(AuthManagementActivity.startIntent(context, url, browserPackage))
            }
            return when (val event = waiter.await()) {
                is RedirectEvent.Redirect -> {
                    BrowserResult.Redirect(event.url)
                }

                is RedirectEvent.Cancelled -> {
                    BrowserResult.Cancelled
                }

                is RedirectEvent.Failed -> {
                    throw SSOJetException(
                        SSOJetErrorCode.BROWSER_UNAVAILABLE,
                        "The browser could not be opened",
                        cause = event.cause,
                    )
                }
            }
        } finally {
            RedirectDispatcher.unregister(waiter)
        }
    }
}
