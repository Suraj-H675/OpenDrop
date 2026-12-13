package org.opendrop.app

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.os.Build
import android.os.Looper
import android.os.SystemClock
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.TextView

/** Standalone hosted Android 15 phase; does not start a discovery worker/socket. */
internal class NearbyRetryUiChecks(private val instrumentation: Instrumentation) {
    private val activityType = ShareIngressActivity::class.java
    private val sessions = mutableListOf<InertSession>()
    private var bound: ShareIngressActivity? = null
    private val privateInstanceFactory = activityType.getDeclaredField("discoveryFactory").apply {
        check(type == NearbyDiscoveryFactory::class.java)
        check(java.lang.reflect.Modifier.isPrivate(modifiers))
        check(!java.lang.reflect.Modifier.isStatic(modifiers))
        isAccessible = true
    }
    private val factory = NearbyDiscoveryFactory { _, unavailable ->
        checkMain()
        InertSession(unavailable).also { sessions.add(it) }
    }

    private class InertSession(private val unavailable: (String) -> Unit) : NearbyDiscoverySession {
        var starts = 0
            private set
        var closes = 0
            private set
        override fun start() {
            check(starts == 0 && closes == 0)
            starts++
        }

        override fun close() {
            check(starts == 1 && closes == 0)
            closes++
        }

        fun loseLink() = unavailable("Synthetic local network changed.")
    }

    fun checkLaunchRequest(className: String, intent: Intent) {
        checkMain()
        check(Build.VERSION.SDK_INT == 35 && "x86_64" in Build.SUPPORTED_ABIS)
        check(bound == null && className == activityType.name)
        check(intent.component?.className == activityType.name &&
              intent.component?.packageName == instrumentation.targetContext.packageName)
        check(intent.action == Intent.ACTION_MAIN && intent.data == null && intent.clipData == null)
    }

    fun installBeforeLifecycle(activity: Activity) {
        checkMain()
        val real = activityType.cast(activity)
        check(bound == null)
        privateInstanceFactory.set(real, factory)
        check(privateInstanceFactory.get(real) === factory)
        bound = real
    }

    fun requireInstalled(activity: Activity) {
        checkMain()
        check(activity === bound && privateInstanceFactory.get(activity) === factory)
    }

    fun verify() {
        check(Looper.myLooper() != Looper.getMainLooper())
        val context = instrumentation.targetContext
        val intent = Intent(context, activityType).setAction(Intent.ACTION_MAIN)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val activity = checkNotNull(activityType.cast(instrumentation.startActivitySync(intent)))
        try {
            awaitForeground(activity)
            onMain {
                requireInstalled(activity)
                check(activity.hasWindowFocus() && !activity.isFinishing)
                val root = checkNotNull(activity.findViewById<View>(android.R.id.content))
                val button = views(root).filterIsInstance<Button>()
                    .single { it.text.toString() == "Search again" }
                check(button.visibility == View.GONE && !button.isEnabled)
                val first = sessions.single()
                check(first.starts == 1 && first.closes == 0)
                first.loseLink()
                check(first.closes == 1 && sessions.size == 1)
                check(button.visibility == View.VISIBLE && button.isEnabled)
                check(views(root).filterIsInstance<TextView>()
                    .any { it.text.toString() == "Synthetic local network changed." })

                check(button.performClick()) // actual packaged Button listener, no other input
                val replacement = sessions.getOrNull(1) ?: error("no fresh session")
                check(sessions.size == 2 && replacement !== first &&
                    replacement.starts == 1 && replacement.closes == 0)
                check(button.visibility == View.GONE && !button.isEnabled)

                // A late callback from the lost round and a stale click
                // on the original widget cannot retire/restart the replacement.
                first.loseLink()
                button.performClick()
                check(sessions.size == 2 && replacement.closes == 0)
                check(button.visibility == View.GONE && !button.isEnabled)
            }
        } finally {
            onMain { if (!activity.isFinishing) activity.finish() }
            instrumentation.waitForIdleSync()
        }
        onMain {
            check(sessions.size == 2 && sessions.all { it.starts == 1 && it.closes == 1 })
        }
    }

    private fun awaitForeground(activity: ShareIngressActivity) {
        // An idle main queue does not guarantee WindowManager has delivered focus.
        val deadline = SystemClock.uptimeMillis() + 5_000
        do {
            var focused = false
            onMain {
                requireInstalled(activity)
                check(!activity.isFinishing && !activity.isDestroyed)
                focused = activity.hasWindowFocus()
            }
            if (focused) return
            SystemClock.sleep(25)
        } while (SystemClock.uptimeMillis() < deadline)
        error("Hosted activity did not gain focus")
    }

    private fun onMain(action: () -> Unit) {
        // Let Android's synchronous runnable return normally even if an assertion
        // fails. Rethrow on the instrumentation thread so verify() can finish
        // the exact Activity before returning a failed instrumentation result.
        var problem: Throwable? = null
        instrumentation.runOnMainSync {
            try {
                action()
            } catch (failure: Throwable) {
                problem = failure
            }
        }
        problem?.let { throw it }
    }

    private fun checkMain() {
        check(Looper.myLooper() == Looper.getMainLooper())
    }

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup)
            for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }
}
