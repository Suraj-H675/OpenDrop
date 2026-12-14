package org.opendrop.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Injected receipt/storage results only. No device, URI, identity, or transport. */
class RecoveryStatusUncertaintyTest {
    private val id = "00112233445566778899aabbccddeeff"

    private class Attempt(policy: NearbyStatusPolicy, id: String) {
        val route = RecipientChoice.Route(id)
        val permit = RecoveryQueryPermit().apply { arm(route) }
        val token = policy.resetForOwnerAttempt(id)
    }

    private fun precedingResult(reply: String): NearbyStatusPolicy {
        val status = NearbyStatusPolicy()
        val owner = status.resetForOwnerAttempt()
        assertFalse(status.recordResult(owner, GuestReceiptResult.parse(reply, null), 1, 1))
        status.retire(owner)
        return status
    }

    private fun assertStillUnknown(text: String) {
        assertTrue(text, text.contains("did not determine whether the original file arrived"))
        assertEquals(text, 1, Regex("do not resend", RegexOption.IGNORE_CASE).findAll(text).count())
        assertFalse(text, text.contains("The receiver confirmed delivery."))
    }

    @Test fun genericOrDeclinedCheckDoesNotResolveLostReceipt() {
        for (reply in listOf("ERROR: receipt check failed", "REJECTED: cancelled")) {
            val status = precedingResult("PENDING: earlier outcome unknown")
            assertTrue(status.current().contains("do not resend"))
            val check = Attempt(status, id)
            val result = check.permit.query(check.route, { listOf(id) }) { reply }
            assertFalse(status.recordResult(check.token, result, 1, 1))
            assertStillUnknown(status.current())
        }
    }

    @Test fun terminalRouteFailureStaysVisibleButDoesNotImplyTheOriginalSendFailed() {
        val status = precedingResult("PENDING: earlier outcome unknown")
        val check = Attempt(status, id)
        val reason = NearbyDiagnostic.LanSelectionChanged
        assertTrue(status.acceptForOwner(check.token, reason.label, reason.terminalFailure))
        val result = check.permit.query(check.route, { listOf(id) }) { "ERROR: no transport" }
        assertFalse(status.recordResult(check.token, result, 1, 1))
        status.setDiscovery("Finding devices again")
        assertTrue(status.current().startsWith(reason.label))
        assertStillUnknown(status.current())
    }

    @Test fun cancelledLookupBeforeDispatchDoesNotResolveLostReceipt() {
        val status = precedingResult("PENDING: earlier outcome unknown")
        val check = Attempt(status, id)
        assertTrue(status.requestStop())
        val result = check.permit.query(check.route, {
            check.permit.revoke()
            listOf(id)
        }) { error("revoked receipt lookup must not dispatch") }
        assertFalse(status.recordResult(check.token, result, 1, 1))
        assertTrue(status.current().contains("stopped before contacting"))
        assertStillUnknown(status.current())
    }

    @Test fun missingLocalRecordRetainsItsOwnSingleCaution() {
        val status = precedingResult("PENDING: earlier outcome unknown")
        val check = Attempt(status, id)
        val result = check.permit.query(check.route, { emptyList() }) {
            error("missing receipt lookup must not dispatch")
        }
        assertFalse(status.recordResult(check.token, result, 1, 1))
        assertEquals("The selected recovery record is no longer listed. Do not resend the file.", status.current())
    }

    @Test fun exactPreviouslyConfirmedDeliveryIsNotMadeUncertainByItsCleanupCheck() {
        val status = precedingResult("OK_CLEANUP_UNCONFIRMED:$id")
        val check = Attempt(status, id)
        val result = check.permit.query(check.route, { listOf(id) }) { "ERROR: no reply" }
        assertFalse(status.recordResult(check.token, result, 1, 1))
        assertTrue(status.current().contains("Previous delivery: The receiver confirmed delivery."))
        assertTrue(status.current().contains("Current receipt check:"))
        assertFalse(status.current().contains("did not determine"))
        assertEquals(1, Regex("do not resend", RegexOption.IGNORE_CASE).findAll(status.current()).count())
    }

    @Test fun confirmedRecoveryAndUnrelatedSendDoNotInheritTheUncertaintyCaution() {
        val status = precedingResult("PENDING: earlier outcome unknown")
        val check = Attempt(status, id)
        val result = check.permit.query(check.route, { listOf(id) }) { "RECOVERED:$it" }
        assertFalse(status.recordResult(check.token, result, 1, 1))
        assertEquals("Delivery confirmed by the recovered receipt $id.", status.current())
        status.retire(check.token)
        val next = status.resetForOwnerAttempt()
        assertFalse(status.recordResult(check.token, GuestReceiptResult.parse("ERROR: late", id), 1, 1))
        assertEquals("", status.current())
        assertFalse(status.recordResult(next, GuestReceiptResult.parse("ERROR: new send", null), 1, 1))
        assertEquals("Transfer or recovery failed. No delivery confirmed.", status.current())
    }
}
