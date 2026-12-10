package org.opendrop.app

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** One JNI confirmation and one original dialog at a time, per sender bridge.
 * The main thread attaches and resolves the dialog; only the waiting worker
 * consumes its action. Pause/cancel may retire even a matched, unread action. */
internal class SasDialogOwner<D : Any>(
    private val elapsedMs: () -> Long,
    private val timeoutMs: Long,
) {
    class Request internal constructor(internal val startedMs: Long) {
        private val done = CountDownLatch(1)

        fun awaitSlice(): Boolean = done.await(250, TimeUnit.MILLISECONDS)
        internal fun wake() = done.countDown()
    }

    private var request: Request? = null
    private var dialog: D? = null
    private var matched = false
    private var retired = false

    @Synchronized
    fun begin(): Request? {
        if (retired || request != null || timeoutMs <= 0) return null
        val now = elapsedMs()
        if (now < 0) return null
        return Request(now).also { request = it }
    }

    private fun withinDeadline(action: Request): Boolean {
        val now = elapsedMs()
        return now >= action.startedMs && now - action.startedMs < timeoutMs
    }

    @Synchronized
    fun pending(action: Request): Boolean =
        action === request && !matched && withinDeadline(action)

    @Synchronized
    fun bind(action: Request, shown: D): Boolean {
        if (!pending(action) || dialog != null) return false
        dialog = shown
        return true
    }

    @Synchronized
    fun match(action: Request, shown: D): Boolean {
        if (!pending(action) || shown !== dialog) return false
        matched = true
        action.wake()
        return true
    }

    @Synchronized
    fun decline(action: Request) {
        // Framework dismissal after a genuine positive action is not a decline.
        if (action === request && !matched) clear(action)
    }

    @Synchronized
    fun take(action: Request): Boolean {
        if (action !== request) return false
        val accepted = matched && withinDeadline(action)
        clear(action)
        return accepted
    }

    @Synchronized
    fun finish(action: Request) {
        if (action === request) clear(action)
    }

    @Synchronized
    fun retire() {
        retired = true
        request?.let(::clear)
    }

    private fun clear(action: Request) {
        request = null
        dialog = null
        matched = false
        action.wake()
    }
}
