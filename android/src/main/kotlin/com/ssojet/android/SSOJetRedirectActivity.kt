package com.ssojet.android

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import com.ssojet.android.internal.AuthManagementActivity

/**
 * Receives SSOJet's redirect (the app's custom scheme, or an https App Link)
 * and hands it to the SDK, then closes. It forwards only `VIEW` intents with
 * a URI; the SDK then checks that the URI is exactly the configured redirect
 * URI and that its `state` belongs to a sign-in this app started, so a
 * forged intent from another app cannot sign anyone in.
 */
public class SSOJetRedirectActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val data = intent?.data
        if (intent?.action == Intent.ACTION_VIEW && data != null) {
            startActivity(AuthManagementActivity.redirectIntent(this, data))
        }
        finish()
    }
}
