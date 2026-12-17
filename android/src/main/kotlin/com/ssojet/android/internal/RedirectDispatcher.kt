package com.ssojet.android.internal

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel

/** What the management activity saw. */
internal sealed interface RedirectEvent {
    data class Redirect(
        val url: String,
    ) : RedirectEvent

    data object Cancelled : RedirectEvent

    data class Failed(
        val cause: Throwable,
    ) : RedirectEvent
}

/**
 * Hands browser results from the activities to whoever is waiting. A
 * `signIn()` that is still suspended gets its result directly; anything
 * else (the app was killed and restarted, or the caller was cancelled) is an
 * orphan that the `SSOJet` instance finishes in the background.
 */
internal object RedirectDispatcher {
    private val lock = Any()
    private var waiter: CompletableDeferred<RedirectEvent>? = null

    /** Results nobody was waiting for. Conflated: only the latest matters. */
    val orphans: Channel<RedirectEvent> = Channel(Channel.CONFLATED)

    /** Registers the single waiter; an older one is told the user cancelled. */
    fun register(): CompletableDeferred<RedirectEvent> {
        val next = CompletableDeferred<RedirectEvent>()
        val previous =
            synchronized(lock) {
                val p = waiter
                waiter = next
                p
            }
        previous?.complete(RedirectEvent.Cancelled)
        return next
    }

    fun unregister(deferred: CompletableDeferred<RedirectEvent>) {
        synchronized(lock) { if (waiter === deferred) waiter = null }
    }

    fun deliver(event: RedirectEvent) {
        val target =
            synchronized(lock) {
                val w = waiter
                waiter = null
                w
            }
        if (target == null || !target.complete(event)) {
            if (event !is RedirectEvent.Failed) orphans.trySend(event)
        }
    }

    /** For tests: forget any waiter and drop undelivered orphans. */
    fun reset() {
        synchronized(lock) { waiter = null }
        while (orphans.tryReceive().isSuccess) {
            // drain
        }
    }
}
