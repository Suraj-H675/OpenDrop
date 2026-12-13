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
        val activity = atStep("guarded-launch") {
            checkNotNull(activityType.cast(instrumentation.startActivitySync(intent)))
        }
        try {
            atStep("foreground-focus") {
                awaitActivityState(activity) {
                    check(!activity.isFinishing && !activity.isDestroyed)
                    activity.hasWindowFocus()
                }
            }
            onMain {
                val (root, button) = atStep("initial-controls") {
                    requireInstalled(activity)
                    check(activity.hasWindowFocus() && !activity.isFinishing)
                    val root = checkNotNull(activity.findViewById<View>(android.R.id.content))
                    val button = views(root).filterIsInstance<Button>()
                        .single { it.text.toString() == "Search again" }
                    check(button.visibility == View.GONE && !button.isEnabled)
                    root to button
                }
                val first = atStep("first-session") {
                    sessions.single().also { check(it.starts == 1 && it.closes == 0) }
                }
                // Seed the result through the actual policy and render path; there is
                // no receipt sent/recovered and no send worker or bridge in this test.
                val confirmed = "The receiver confirmed delivery."
                val changed = "Synthetic local network changed."
                val finding = "Finding nearby OpenDrop devices. Unverified names cannot establish trust."
                fun visible(text: String): Boolean = views(root).filterIsInstance<TextView>()
                    .any { it.visibility == View.VISIBLE && it.text.toString() == text }
                atStep("existing-confirmed-result") {
                    seedConfirmedResult(activity)
                    check(visible(confirmed))
                }
                atStep("show-retry") {
                    first.loseLink()
                    check(first.closes == 1 && sessions.size == 1)
                    check(button.visibility == View.VISIBLE && button.isEnabled)
                    check(visible(confirmed) && visible(changed))
                    check(!visible(finding))
                }

                val replacement = atStep("restart-on-tap") {
                    check(button.performClick()) // actual packaged Button listener, no other input
                    val next = checkNotNull(sessions.getOrNull(1))
                    check(sessions.size == 2 && next !== first && next.starts == 1 && next.closes == 0)
                    check(button.visibility == View.GONE && !button.isEnabled)
                    check(visible(confirmed) && visible(finding))
                    check(!visible(changed))
                    next
                }

                // Neither a late callback nor a stale click can affect the replacement.
                atStep("ignore-stale") {
                    first.loseLink()
                    button.performClick()
                    check(sessions.size == 2 && replacement.closes == 0)
                    check(button.visibility == View.GONE && !button.isEnabled)
                    check(visible(confirmed) && visible(finding) && !visible(changed))
                }
            }
        } catch (failure: Throwable) {
            // Always attempt cleanup, but never overwrite the original failure stage.
            runCatching { finishAndAwaitDestruction(activity) }
                .exceptionOrNull()?.let(failure::addSuppressed)
            throw failure
        }
        atStep("activity-destroy") { finishAndAwaitDestruction(activity) }
        atStep("retire-sessions") {
            onMain {
                check(sessions.size == 2 && sessions.all { it.starts == 1 && it.closes == 1 })
            }
        }
    }

    private fun seedConfirmedResult(activity: ShareIngressActivity) {
        checkMain()
        val policy = activityType.getDeclaredField("nearbyStatus").apply {
            check(type == NearbyStatusPolicy::class.java)
            check(java.lang.reflect.Modifier.isPrivate(modifiers))
            isAccessible = true
        }.get(activity) as NearbyStatusPolicy
        val owner = policy.resetForOwnerAttempt()
        check(!policy.recordResult(owner, GuestReceiptResult.Confirmed("0".repeat(32), false, true), 1, 1))
        policy.retire(owner)
        activityType.getDeclaredMethod("renderStatus").also { it.isAccessible = true }.invoke(activity)
    }

    private fun finishAndAwaitDestruction(activity: ShareIngressActivity) {
        onMain {
            requireInstalled(activity)
            if (!activity.isFinishing && !activity.isDestroyed) activity.finish()
        }
        // Queue idle is not a witness that Android delivered onStop/onDestroy.
        awaitActivityState(activity) { activity.isDestroyed }
    }

    private fun awaitActivityState(activity: ShareIngressActivity, witness: () -> Boolean) {
        val deadline = SystemClock.uptimeMillis() + 5_000
        while (SystemClock.uptimeMillis() < deadline) {
            var reached = false
            onMain {
                requireInstalled(activity)
                // Queue delay cannot extend the observation deadline.
                reached = SystemClock.uptimeMillis() < deadline && witness() &&
                    SystemClock.uptimeMillis() <= deadline
            }
            val remaining = deadline - SystemClock.uptimeMillis()
            if (reached && remaining >= 0) return
            if (remaining <= 0) break
            SystemClock.sleep(minOf(25L, remaining))
        }
        error("Expected hosted activity state was not reached")
    }

    // Only call-site literals may be reported by the existing test runner.
    private inline fun <T> atStep(stage: String, action: () -> T): T =
        try { action() } catch (failure: Exception) { throw AssertionError("nearby-ui:$stage", failure) }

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
