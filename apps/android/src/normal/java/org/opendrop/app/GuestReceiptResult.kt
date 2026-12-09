package org.opendrop.app

/** Result of the private, in-process guest JNI call, never a peer message. */
internal sealed interface GuestReceiptResult {
    data class Confirmed(val id: String, val recovered: Boolean, val cleanupConfirmed: Boolean) :
        GuestReceiptResult
    data class Unconfirmed(val message: String, val pending: Boolean = false) : GuestReceiptResult

    companion object {
        fun parse(reply: String?, recoveryId: String?): GuestReceiptResult {
            val code = reply?.substringBefore(':')
            val recovered = when (code) {
                "OK", "OK_CLEANUP_UNCONFIRMED" -> false
                "RECOVERED", "RECOVERED_CLEANUP_UNCONFIRMED" -> true
                "PENDING" -> return Unconfirmed(
                    "Receipt not confirmed. Use Recover to check; do not resend.", pending = true)
                "REJECTED" -> return Unconfirmed("The recipient declined or cancelled.")
                "CANCELLED" -> return Unconfirmed("The foreground operation stopped. No delivery confirmed.")
                "ERROR" -> return Unconfirmed("Transfer or recovery failed. No delivery confirmed.")
                else -> return invalid()
            }
            val id = reply.substringAfter(':', "")
            if (id.length != 32 || !id.all { it in '0'..'9' || it in 'a'..'f' } ||
                recovered != (recoveryId != null) || (recovered && id != recoveryId)) return invalid()
            return Confirmed(id, recovered, code == "OK" || code == "RECOVERED")
        }

        private fun invalid() =
            Unconfirmed("No matching receipt was confirmed. Do not resend automatically.", pending = true)
    }
}

/** Result of an explicit, local Recover lookup, not a new transfer outcome.
 * Keep feedback separate from the sticky authenticated-delivery status. */
internal fun presentRecoveryOptions(
    canPresent: () -> Boolean,
    pendingIds: () -> List<String>,
    showNotice: (String) -> Unit,
    showChoices: (List<String>) -> Unit,
) {
    if (!canPresent()) return
    val entries = try {
        pendingIds()
    } catch (_: Exception) {
        if (canPresent()) showNotice(
            "This phone could not read its recovery records. Try Recover again; do not resend the file.")
        return
    }
    if (!canPresent()) return
    if (entries.isEmpty()) showNotice(
        "No unexpired recovery records are listed on this phone. This lookup did not send a file.")
    else showChoices(entries)
}
