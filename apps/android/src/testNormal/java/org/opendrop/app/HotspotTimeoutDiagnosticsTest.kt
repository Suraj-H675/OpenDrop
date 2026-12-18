package org.opendrop.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Exact common UI status policy, no Android service, network, or native call. */
class HotspotTimeoutDiagnosticsTest {
    private val expired = NearbyDiagnostic.HotspotWaitExpired
    private val sent = NearbyDiagnostic.HotspotBeaconSent
    private val caveat = "This phone submitted a nearby announcement. That doesn’t show whether the other device received it."
    private val id = "0123456789abcdef0123456789abcdef"

    private fun NearbyStatusPolicy.observes(token: Any, diagnostic: NearbyDiagnostic): Boolean =
        acceptDiagnosticForOwner(token, diagnostic, diagnostic.label)
    private fun NearbyStatusPolicy.finish(token: Any, reply: String = "ERROR",
        position: Int = 1, total: Int = 1, recoveryId: String? = null) =
        recordResult(token, GuestReceiptResult.parse(reply, recoveryId), position, total)

    @Test fun submittedFactSurvivesThatTimeoutAndDiscoveryRestartAfterRetirement() {
        val policy = NearbyStatusPolicy()
        val owner = policy.resetForOwnerAttempt()
        assertTrue(policy.observes(owner, sent))
        assertTrue(policy.observes(owner, sent))
        assertTrue(policy.observes(owner, expired))
        assertFalse(policy.finish(owner))
        policy.retire(owner)
        policy.setDiscovery("Nearby is unavailable on this network.")
        assertEquals(expired.label + "\n" + caveat, policy.current())
        assertEquals("Nearby is unavailable on this network.", policy.currentDiscovery())
    }

    @Test fun absentSubmissionIsUnknownNotProofNothingWasSent() {
        val policy = NearbyStatusPolicy()
        val owner = policy.resetForOwnerAttempt()
        assertTrue(policy.observes(owner, NearbyDiagnostic.HotspotBeaconBound))
        assertTrue(policy.observes(owner, expired))
        assertFalse(policy.finish(owner))
        assertEquals(expired.label, policy.current())
    }

    @Test fun bindOrSendFailureNeverInventsASubmission() {
        for (reason in listOf(NearbyDiagnostic.HotspotBeaconBindFailed, NearbyDiagnostic.HotspotBeaconSendFailed)) {
            val policy = NearbyStatusPolicy()
            val owner = policy.resetForOwnerAttempt()
            assertTrue(policy.observes(owner, reason))
            assertFalse(policy.observes(owner, sent))
            assertFalse(policy.finish(owner))
            assertEquals(reason.label, policy.current())
        }
    }

    @Test fun lateSubmissionOrOldOwnerDoesNotDecorateTimeout() {
        val policy = NearbyStatusPolicy()
        val original = policy.resetForOwnerAttempt()
        assertTrue(policy.observes(original, sent))
        policy.retire(original)
        val next = policy.resetForOwnerAttempt()
        assertFalse(policy.observes(original, sent))
        assertTrue(policy.observes(next, expired))
        assertFalse(policy.observes(next, sent))
        assertFalse(policy.finish(next))
        assertEquals(expired.label, policy.current())
    }

    @Test fun discoveryAndIdenticalTextCannotSubstituteForTypedSubmission() {
        val policy = NearbyStatusPolicy()
        val owner = policy.resetForOwnerAttempt()
        assertTrue(policy.acceptForOwner(owner, sent.label, false))
        policy.setDiscovery(sent.label)
        assertTrue(policy.observes(owner, expired))
        assertFalse(policy.finish(owner))
        assertEquals(expired.label, policy.current())
    }

    @Test fun nativePendingOrConfirmedResultHasPriority() {
        val policy = NearbyStatusPolicy()
        for (result in listOf("PENDING", "OK:$id")) {
            val owner = policy.resetForOwnerAttempt()
            assertTrue(policy.observes(owner, sent))
            assertTrue(policy.observes(owner, expired))
            assertFalse(policy.finish(owner, result))
            assertFalse(policy.current().contains(caveat))
            assertTrue(policy.current().startsWith(
                if (result == "PENDING") "Receipt not confirmed." else "The receiver confirmed delivery."))
        }
    }

    @Test fun stopRecoveryAndMultifileAreOutsideThisDiagnostic() {
        val policy = NearbyStatusPolicy()
        var owner = policy.resetForOwnerAttempt()
        assertTrue(policy.observes(owner, sent))
        assertTrue(policy.requestStop())
        assertFalse(policy.observes(owner, expired))
        assertFalse(policy.finish(owner, "CANCELLED"))
        assertTrue(policy.current().contains("No delivery confirmed"))
        assertFalse(policy.current().contains(caveat))
        owner = policy.resetForOwnerAttempt(id)
        assertTrue(policy.observes(owner, sent))
        assertTrue(policy.observes(owner, expired))
        assertFalse(policy.finish(owner, recoveryId = id))
        assertFalse(policy.current().contains(caveat))
        for (position in 1..2) {
            owner = policy.resetForOwnerAttempt()
            assertTrue(policy.observes(owner, sent))
            assertTrue(policy.observes(owner, expired))
            assertFalse(policy.finish(owner, position = position, total = 2))
            assertFalse(policy.current().contains(caveat))
        }
    }
}
