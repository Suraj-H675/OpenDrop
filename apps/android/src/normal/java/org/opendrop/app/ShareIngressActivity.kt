package org.opendrop.app

import android.app.Activity
import android.app.AlertDialog
import android.content.DialogInterface
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.os.SystemClock

/** Small functional foreground sender. Android's OS supplies the source URI
 * grants; the only production transfer path is the Rust guest engine.
 *
 * One file and one exact owner-approved Offer per TLS session; a multi-share
 * proceeds sequentially, stopping at the first rejection. No unattended
 * background send, Wi-Fi/hotspot toggle, WAN route or foreground service.
 */
class ShareIngressActivity : Activity() {
    @Volatile private var bridge: AndroidGuestBridge? = null
    @Volatile private var sending = false
    @Volatile private var foreground = false
    private lateinit var status: TextView
    private lateinit var discoveryStatus: TextView
    private lateinit var send: Button
    private lateinit var recover: Button
    private lateinit var searchAgain: Button
    private lateinit var recoveryNotice: TextView
    private val recipientChoices = RecipientChoiceOwner<AlertDialog> { it.dismiss() }
    private val recoveryQuery = RecoveryQueryPermit()
    private var resumedForInput = false
    private var discovery: NearbyDiscoverySession? = null
    // Private instance seam only; the app never selects a different factory
    // from intents, settings, global state or any user/peer input.
    private var discoveryFactory = NearbyDiscoveryFactory { candidate, unavailable ->
        NearbyLocalDiscovery(this, candidate, unavailable)
    }
    private var nearbyRetryAvailable = false
    private var needsExplicitNearbySearch = false
    private val nearby = NearbyRecipients()
    private val nearbyHandler = Handler(Looper.getMainLooper())
    private val nearbyPresence = NearbyPresenceTicker(
        nearby, SystemClock::elapsedRealtime, nearbyHandler::postDelayed, nearbyHandler::removeCallbacks,
        { updateDiscoveryStatus("Finding nearby OpenDrop devices. Unverified names cannot establish trust.") },
    ) { count ->
        updateDiscoveryStatus(if (count == 0) "No nearby receiver seen recently. Keep OpenDrop open on the receiving device."
        else "$count nearby candidate(s). Choose a recipient, then compare the ten-digit code on both devices.")
    }
    private var sources: List<SharedFile> = emptyList()
    private val nearbyStatus = NearbyStatusPolicy()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        var error: String? = null
        if (intent.action == android.content.Intent.ACTION_MAIN) {
            sources = emptyList() // recovery-only after restart; never resend automatically
        } else {
            try { sources = ShareSource.parse(intent, contentResolver) }
            catch (failure: Exception) {
                error = shareSelectionFailureNotice(failure)
            }
        }

        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 40, 32, 24)
        }
        column.addView(TextView(this).apply {
            text = "OpenDrop · Send securely"
            textSize = 22f
        })
        column.addView(TextView(this).apply {
            text = if (error == null && sources.isEmpty())
                "Recover a previous completion without uploading again. Nearby receivers appear automatically."
            else if (error == null)
                sources.joinToString("\n") { "${it.name} · ${it.mime} · ${it.declaredSize?.toString() ?: "unknown size"}" } +
                    "\n\nEach file requires a fresh receiver approval. ${ShareSource.MAX_FILE_MIB} MiB maximum per file."
            else error
            textSize = 15f
        })
        send = Button(this).apply {
            text = "Choose nearby recipient"
            isEnabled = sources.isNotEmpty()
            setOnClickListener { chooseRecipient(null) }
        }
        recover = Button(this).apply {
            text = "Recover an unresolved receipt"
            setOnClickListener { chooseRecovery() }
        }
        column.addView(send)
        column.addView(recover)
        searchAgain = Button(this).apply {
            text = "Search again"
            visibility = View.GONE
            isEnabled = false
            setOnClickListener { retryNearbySearch() }
        }
        column.addView(searchAgain)
        recoveryNotice = TextView(this).apply {
            visibility = View.GONE
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        column.addView(recoveryNotice)
        column.addView(Button(this).apply {
            text = "Cancel and close connection"
            setOnClickListener {
                cancelTransfer()
            }
        })
        status = TextView(this).apply {
            visibility = View.GONE
            textSize = 15f
        }
        discoveryStatus = TextView(this).apply {
            visibility = View.GONE
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            textSize = 15f
        }
        column.addView(status)
        column.addView(discoveryStatus)
        setContentView(ScrollView(this).apply { addView(column) })
    }

    private fun updateStatus(message: String, terminal: Boolean = false) {
        if (nearbyStatus.accept(message, terminal)) renderStatus()
    }

    private fun updateDiscoveryStatus(message: String) {
        nearbyStatus.setDiscovery(message)
        renderStatus()
    }

    private fun renderStatus() {
        runOnUiThread {
            // Read the current policy, not queued stale text from either lane.
            if (!isDestroyed) {
                showStatus(status, nearbyStatus.current())
                showStatus(discoveryStatus, nearbyStatus.currentDiscovery())
            }
        }
    }

    private fun showStatus(view: TextView, message: String) {
        view.text = message
        view.visibility = if (message.isEmpty()) View.GONE else View.VISIBLE
    }

    private fun cancelTransfer() {
        recoveryQuery.revoke()
        val current = bridge ?: return
        if (nearbyStatus.requestStop()) renderStatus()
        current.cancel()
    }

    override fun onStart() {
        super.onStart()
        foreground = true
        startDiscovery()
    }

    private fun renderNearbyRetry() {
        searchAgain.visibility = if (foreground && nearbyRetryAvailable && !sending) View.VISIBLE else View.GONE
        searchAgain.isEnabled = searchAgain.visibility == View.VISIBLE && canChooseRecipient()
    }

    private fun setNearbyRetry(available: Boolean) {
        nearbyRetryAvailable = available
        renderNearbyRetry()
    }

    private fun retryNearbySearch() {
        if (!foreground || !canChooseRecipient() || !nearbyRetryAvailable || discovery != null) return
        setNearbyRetry(false)
        needsExplicitNearbySearch = false
        send.isEnabled = sources.isNotEmpty()
        // Old route and receipt chooser clicks may already be queued. No old
        // selection grants consent or authority to a newly discovered route.
        invalidateRecipientInput()
        startDiscovery()
    }

    private fun stopDiscovery() {
        setNearbyRetry(false)
        nearbyPresence.stop()
        nearby.stop() // retire even already-queued worker callbacks before closing the socket
        discovery?.close()
        discovery = null
        updateDiscoveryStatus("")
    }

    private fun startDiscovery() {
        if (!foreground || discovery != null || sending || isFinishing || isDestroyed) return
        if (needsExplicitNearbySearch) {
            updateDiscoveryStatus("Check that the other device is still receiving, then tap Search again. Searching does not send the file.")
            setNearbyRetry(true)
            return
        }
        setNearbyRetry(false)
        val scan = nearby.start()
        nearbyPresence.start(scan)
        fun unavailable(message: String) = runOnUiThread {
            if (nearby.isCurrent(scan)) {
                stopDiscovery()
                recipientChoices.dismissNearby(scan)
                updateDiscoveryStatus(message)
                setNearbyRetry(true)
            }
        }
        val next = discoveryFactory.create({ candidate, lan, receivedAt ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    if (nearby.observe(scan, candidate, lan, receivedAt, SystemClock.elapsedRealtime()) != null) {
                        nearbyPresence.observed(scan)
                    }
                }
            }
        }, ::unavailable)
        discovery = next
        runCatching { next.start() }.onFailure {
            unavailable("Nearby search unavailable. No file was sent.")
        }
    }

    private fun chooseRecipient(recoveryId: String?) {
        if (!canChooseRecipient() || (recoveryId == null && needsExplicitNearbySearch)) return
        val candidates = nearby.choices(SystemClock.elapsedRealtime())
        val route = RecipientChoice.Route(recoveryId, candidates.firstOrNull()?.scan)
        recipientChoices.begin(route)
        if (candidates.isEmpty()) {
            // Only offer the existing-hotspot fallback. A candidate address
            // neither proves hotspot ownership nor authenticates the receiver.
            val title = if (recoveryId == null) "Share privately nearby" else "Recover result nearby"
            val lanMessage = if (needsExplicitNearbySearch)
                "Nearby search is paused. Cancel here, then tap Search again to look for a LAN receiver."
            else "No LAN receiver found."
            showChoice(route, AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(
                    "$lanMessage If this phone is already hosting a Wi-Fi hotspot, " +
                        "OpenDrop can look for a local address and briefly wait for a receiver. " +
                        "It cannot confirm or turn on your hotspot. " +
                        "Verify the ten-digit code on BOTH devices before sharing."
                )
                .setPositiveButton("Wait for nearby device") { shown, _ ->
                    startTransfer(route, shown, null, true)
                }
                .setNegativeButton("Cancel", null))
            return
        }
        // Candidate names/indices are UNTRUSTED. Selection only chooses
        // a local route, never a trusted identity or an Offer authorization.
        showChoice(route, AlertDialog.Builder(this)
            .setTitle("Select nearby recipient")
            .setItems(candidates.mapIndexed { index, _ ->
                "Nearby OpenDrop device ${index + 1} (unverified)"
            }.toTypedArray()) { shown, selected ->
                candidates.getOrNull(selected)?.let { startTransfer(route, shown, it, false) }
            }
            .setNegativeButton("Cancel", null))
    }

    override fun onResume() {
        super.onResume()
        resumedForInput = true
        nearbyPresence.resume()
        renderNearbyRetry()
    }

    override fun onPause() {
        bridge?.retireSas()
        resumedForInput = false
        invalidateRecipientInput()
        renderNearbyRetry()
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        // Another intent is never permission to finish a previous dialog's action.
        bridge?.retireSas()
        invalidateRecipientInput()
        super.onNewIntent(intent)
    }

    private fun invalidateRecipientInput() {
        recipientChoices.invalidate()
        recoveryQuery.revoke()
    }

    // Main thread only. Do not require Activity-window focus: its own AlertDialog
    // legitimately owns it while the comparison is visible.
    internal fun ownsGuestSas(requester: AndroidGuestBridge) =
        resumedForInput && sending && bridge === requester &&
            !isFinishing && !isDestroyed && !isChangingConfigurations &&
            window.decorView.isAttachedToWindow

    private fun canChooseRecipient() =
        resumedForInput && !sending && !isFinishing && !isDestroyed && !isChangingConfigurations

    private fun showChoice(choice: RecipientChoice, builder: AlertDialog.Builder) {
        if (!canChooseRecipient() || !recipientChoices.isCurrent(choice)) return
        val dialog = builder.create()
        if (!recipientChoices.bind(choice, dialog)) return
        dialog.setOnDismissListener { recipientChoices.dismissed(choice, dialog) }
        dialog.show()
    }

    private fun takeVisibleChoice(choice: RecipientChoice, shown: DialogInterface): Boolean =
        canChooseRecipient() && shown is AlertDialog && shown.isShowing &&
            recipientChoices.take(choice, shown)

    private fun chooseRecovery() {
        if (!canChooseRecipient()) return
        val lookup = RecipientChoice.Lookup()
        recipientChoices.begin(lookup)
        recoveryNotice.visibility = View.GONE
        presentRecoveryOptions({ canChooseRecipient() && recipientChoices.isCurrent(lookup) },
            { ProtectedReceiptStore(this).pendingIds() },
            showNotice = { message ->
                // Local button feedback must not replace (or be swallowed by)
                // the authenticated receipt and cleanup warning in the status view.
                recoveryNotice.text = message
                recoveryNotice.visibility = View.VISIBLE
            },
            showChoices = { entries ->
                showChoice(lookup, AlertDialog.Builder(this)
                    .setTitle("Recover one existing committed receipt")
                    .setItems(entries.toTypedArray()) { shown, selected ->
                        val id = entries.getOrNull(selected)
                        if (id != null && takeVisibleChoice(lookup, shown)) chooseRecipient(id)
                    }
                    .setNegativeButton("Cancel", null))
            })
    }

    private fun startTransfer(
        route: RecipientChoice.Route,
        shown: DialogInterface,
        selection: NearbyRecipients.Choice?,
        reverseTcp: Boolean,
    ) {
        // This is the last main-thread boundary before replacing the receipt status
        // and constructing a native bridge. A late or duplicate click has no effect.
        if (!takeVisibleChoice(route, shown)) return
        if (selection != null && !nearby.stillVisible(selection, SystemClock.elapsedRealtime())) {
            recoveryNotice.text = "That nearby device is no longer available. Choose a recipient again."
            recoveryNotice.visibility = View.VISIBLE
            return
        }
        val recipient = selection?.candidate
        val selectedRecoveryId = route.recoveryId
        val recovery = selectedRecoveryId != null
        val host = if (reverseTcp) "auto" else recipient?.address?.hostAddress
        val number = if (reverseTcp) NearbyLocalWire.transferPort else recipient?.port
        if (host.isNullOrEmpty() || number != NearbyLocalWire.transferPort) {
            updateStatus("No permitted local OpenDrop recipient was discovered.")
            return
        }
        // Only a new action that passed the route and original chooser guards
        // owns the status now. Merely opening or cancelling Recover does not.
        needsExplicitNearbySearch = false
        stopDiscovery()
        recoveryNotice.visibility = View.GONE
        val token = nearbyStatus.resetForOwnerAttempt(selectedRecoveryId)
        val localBridge = AndroidGuestBridge(this, sources, selection?.lan) { code, count ->
            val message = if (code == NearbyDiagnostic.HotspotBeaconSent)
                "${code.label} (bounded count: $count)"
            else code.label
            if (nearbyStatus.acceptDiagnosticForOwner(token, code, message)) renderStatus()
        }
        bridge = localBridge
        if (recovery) recoveryQuery.arm(route)
        sending = true
        send.isEnabled = false
        recover.isEnabled = false
        updateStatus(if (recovery) "Checking the exact committed receipt…" else "Hashing the granted source stream…")
        Thread({
            val total = if (recovery) 1 else sources.size
            var position = 1
            try {
                if (recovery) {
                    val result = recoveryQuery.query(route, localBridge::pendingRecoveryIds) { id ->
                        if (reverseTcp) GuestNative.recoverHotspot(localBridge, id, host, number)
                        else GuestNative.recoverOne(localBridge, id, host, number)
                    }
                    nearbyStatus.recordResult(token, result, 1, 1)
                    renderStatus()
                } else {
                    for ((index, source) in sources.withIndex()) {
                        position = index + 1
                        updateStatus("Preparing file ${index + 1} of ${sources.size}…")
                        val lanOpenCountBefore = localBridge.lanOpenInvocationCount()
                        val result = if (reverseTcp)
                            GuestNative.sendHotspot(localBridge, index, source.name,
                                source.declaredSize ?: -1L, host, number)
                        else GuestNative.sendOne(
                            localBridge, index, source.name, source.declaredSize ?: -1L, host, number)
                        val outcome = GuestReceiptResult.parse(result, null)
                        if (!reverseTcp) {
                            ordinaryLanPreparationFeedback(
                                result, lanOpenCountBefore, localBridge.lanOpenInvocationCount(),
                                localBridge.isCancelled(),
                            )?.let { nearbyStatus.acceptForOwner(token, it.label, it.terminalFailure) }
                        }
                        if (reverseTcp && outcome is GuestReceiptResult.Unconfirmed && !outcome.pending &&
                            !localBridge.isCancelled() && !localBridge.reachedHotspotSelection()) {
                            nearbyStatus.acceptForOwner(token, NearbyDiagnostic.PreNetworkFailed.label, true)
                        }
                        val proceed = nearbyStatus.recordResult(token, outcome, position, total)
                        renderStatus()
                        if (!proceed) break
                    }
                }
            } catch (_: Exception) {
                val message = if (reverseTcp && !localBridge.isCancelled() && !localBridge.reachedHotspotSelection())
                    NearbyDiagnostic.PreNetworkFailed.label
                else "Transfer unavailable or interrupted; no delivery confirmed."
                nearbyStatus.recordResult(token, GuestReceiptResult.Unconfirmed(message), position, total)
                renderStatus()
            } catch (_: UnsatisfiedLinkError) {
                nearbyStatus.recordResult(token, GuestReceiptResult.Unconfirmed(
                    "Native Rust guest engine is missing. This build cannot send."), position, total)
                renderStatus()
            } finally {
                localBridge.cancel()
                runOnUiThread {
                    if (bridge !== localBridge) return@runOnUiThread
                    if (!reverseTcp && nearbyStatus.needsFreshSearchAfter(token)) needsExplicitNearbySearch = true
                    nearbyStatus.retire(token)
                    bridge = null
                    sending = false
                    if (!isDestroyed) {
                        send.isEnabled = sources.isNotEmpty() && !needsExplicitNearbySearch
                        recover.isEnabled = true
                    }
                    startDiscovery()
                }
            }
        }, "opendrop-foreground-guest-sender").start()
    }

    override fun onStop() {
        // A background Activity must not silently transmit files or keep a
        // sensitive SAS dialog alive. The encrypted token, if already
        // persisted after GuestReady, survives for manual receipt recovery.
        foreground = false
        cancelTransfer()
        stopDiscovery()
        super.onStop()
    }

    override fun onDestroy() {
        invalidateRecipientInput()
        cancelTransfer()
        super.onDestroy()
    }
}
