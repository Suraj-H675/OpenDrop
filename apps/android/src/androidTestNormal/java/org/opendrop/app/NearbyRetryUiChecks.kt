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

/** Focus is additional evidence; neither phase injects a physical touch. */
internal enum class NearbyRetryPhase(val argument: String, val receipt: String, val requiresFocus: Boolean) {
    FOCUSED("nearby-retry-ui", "S1E_ANDROID_NEARBY_RETRY_UI:PASS_NO_SOCKET", true),
    PROGRAMMATIC("nearby-retry-programmatic", "S1E_ANDROID_NEARBY_RETRY_PROGRAMMATIC:PASS_NO_SOCKET", false);

    companion object {
        fun select(argument: String): NearbyRetryPhase? = entries.singleOrNull { it.argument == argument }
    }
}

internal enum class NearbyRetryReadiness(val stage: String) {
    NOT_USABLE("original-not-usable"),
    NOT_RESUMED("original-not-resumed"),
    ROOT_NOT_VISIBLE("original-root-not-visible"),
    FOCUS_MISSING("foreground-focus"),
}

internal fun nearbyRetryBlock(
    phase: NearbyRetryPhase, usable: Boolean, resumed: Boolean, visible: Boolean, focused: Boolean,
): NearbyRetryReadiness? = when {
    !usable -> NearbyRetryReadiness.NOT_USABLE
    !resumed -> NearbyRetryReadiness.NOT_RESUMED
    !visible -> NearbyRetryReadiness.ROOT_NOT_VISIBLE
    phase.requiresFocus && !focused -> NearbyRetryReadiness.FOCUS_MISSING
    else -> null
}

/** Standalone hosted Android 15 phases; neither starts a discovery worker/socket. */
internal class NearbyRetryUiChecks(
    private val instrumentation: Instrumentation,
    val phase: NearbyRetryPhase,
) {
    private val activityType = ShareIngressActivity::class.java
    private val sessions = mutableListOf<InertSession>()
    private var bound: ShareIngressActivity? = null
    // Main-thread only; true only after Android's actual original onResume returns.
    private var resumed = false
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

    fun noteResumed(activity: Activity) {
        requireInstalled(activity)
        resumed = true
    }

    fun revokeResume(activity: Activity) {
        requireInstalled(activity)
        resumed = false
    }

    private fun readiness(activity: ShareIngressActivity, root: View?): NearbyRetryReadiness? {
        requireInstalled(activity)
        val visible = root != null && root.isAttachedToWindow && root.isShown &&
            root.windowVisibility == View.VISIBLE && root.width > 0 && root.height > 0 &&
            root.rootView === activity.window.decorView
        return nearbyRetryBlock(
            phase,
            !activity.isFinishing && !activity.isDestroyed && !activity.isChangingConfigurations,
            resumed, visible, activity.hasWindowFocus(),
        )
    }

    private fun failReadiness(block: NearbyRetryReadiness?): Nothing =
        throw AssertionError("nearby-ui:${block?.stage ?: "readiness-deadline"}")

    private fun requireReadyRoot(activity: ShareIngressActivity): View {
        val root = activity.findViewById<View>(android.R.id.content)
        readiness(activity, root)?.let(::failReadiness)
        return checkNotNull(root)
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
            var blocked: NearbyRetryReadiness? = null
            awaitActivityState(activity, onTimeout = { failReadiness(blocked) }) {
                blocked = readiness(activity, activity.findViewById<View>(android.R.id.content))
                blocked == null
            }
            onMain {
                val (root, button) = atStep("initial-controls") {
                    val root = requireReadyRoot(activity)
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

                val replacement = atStep("restart-on-button-invocation") {
                    check(requireReadyRoot(activity) === root)
                    check(button.isAttachedToWindow && button.isShown && button.isEnabled)
                    check(button.performClick()) // actual packaged listener, not a physical touch
                    val next = checkNotNull(sessions.getOrNull(1))
                    check(sessions.size == 2 && next !== first && next.starts == 1 && next.closes == 0)
                    check(button.visibility == View.GONE && !button.isEnabled)
                    check(visible(confirmed) && visible(finding))
                    check(!visible(changed))
                    next
                }

                // Neither a late callback nor a stale click can affect the replacement.
                atStep("ignore-stale") {
                    check(requireReadyRoot(activity) === root)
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

    private fun awaitActivityState(
        activity: ShareIngressActivity,
        onTimeout: () -> Nothing = { error("Expected hosted activity state was not reached") },
        witness: () -> Boolean,
    ) {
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
        onTimeout()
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
