package org.opendrop.app

/** Each foreground click owns one step, even when two clicks select the same receipt.
 * The immutable route carries the exact selection to dispatch; null means a new share. */
internal sealed interface RecipientChoice {
    class Lookup : RecipientChoice
    class Route(val recoveryId: String?, val nearbyScan: NearbyRecipients.Scan? = null) : RecipientChoice
}

/** Main-thread ownership of the single visible recipient dialog. Dialog dismissal
 * notifications may arrive after a replacement has already opened. */
internal class RecipientChoiceOwner<D : Any>(private val dismiss: (D) -> Unit) {
    private var step: RecipientChoice? = null
    private var dialog: D? = null

    fun begin(next: RecipientChoice) {
        invalidate()
        step = next
    }

    fun isCurrent(choice: RecipientChoice): Boolean = choice === step

    fun bind(choice: RecipientChoice, shown: D): Boolean {
        if (!isCurrent(choice) || dialog != null) return false
        dialog = shown
        return true
    }

    fun dismissed(choice: RecipientChoice, shown: D) {
        if (isCurrent(choice) && dialog === shown) {
            step = null
            dialog = null
        }
    }

    fun take(choice: RecipientChoice, shown: D): Boolean {
        if (!isCurrent(choice) || dialog !== shown) return false
        invalidate() // retire before dismissing, advancing stages or invoking the bridge
        return true
    }

    /** Only retire a LAN chooser that was opened from this exact scan. The
     * recovery-record list and the explicit existing-hotspot choice are separate. */
    fun dismissNearby(owner: NearbyRecipients.Scan) {
        if ((step as? RecipientChoice.Route)?.nearbyScan === owner) invalidate()
    }

    fun invalidate() {
        val old = dialog
        step = null
        dialog = null
        old?.let(dismiss)
    }
}

/** The UI may retire a recovery after the click but while the worker is reading
 * the local list. Claim once, immediately before the existing native lookup. */
internal class RecoveryQueryPermit {
    private val pending = java.util.concurrent.atomic.AtomicReference<RecipientChoice.Route?>()

    fun arm(route: RecipientChoice.Route) {
        requireNotNull(route.recoveryId)
        pending.set(route)
    }

    fun revoke() { pending.set(null) }

    fun query(
        route: RecipientChoice.Route, pendingIds: () -> List<String>, nativeReply: (String) -> String,
    ): GuestReceiptResult {
        val id = requireNotNull(route.recoveryId)
        val stopped = GuestReceiptResult.Unconfirmed("This receipt check stopped before contacting the recipient.")
        if (pending.get() !== route) return stopped
        val listed = try { id in pendingIds() } catch (_: Exception) { null }
        if (!pending.compareAndSet(route, null)) return stopped
        if (listed != true) return GuestReceiptResult.Unconfirmed(
            if (listed == null) "This phone could not read the recovery record. Do not resend the file."
            else "The selected recovery record is no longer listed. Do not resend the file.",
            pending = true,
        )
        return GuestReceiptResult.parse(nativeReply(id), id)
    }
}
