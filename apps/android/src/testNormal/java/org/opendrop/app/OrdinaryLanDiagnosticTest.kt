package org.opendrop.app

import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** No Android services, descriptors or network. The connect block is inert. */
class OrdinaryLanDiagnosticTest {
    @Test fun successfulConnectDoesNotClaimVerification() {
        val diagnostics = mutableListOf<NearbyDiagnostic>()
        var calls = 0
        observeOrdinaryLanConnect({ diagnostics.add(it) }) { calls++ }
        assertEquals(1, calls)
        assertTrue(diagnostics.isEmpty())
    }

    @Test fun ordinaryConnectFailureAndTimeoutAreDistinctAndPreserveTheCause() {
        val cases = listOf(
            IOException("private fake address") to NearbyDiagnostic.LanConnectFailed,
            NoRouteToHostException("private fake address") to NearbyDiagnostic.LanConnectUnreachable,
            SocketTimeoutException("private fake address") to NearbyDiagnostic.LanConnectTimedOut,
        )
        for ((cause, expected) in cases) {
            val diagnostics = mutableListOf<NearbyDiagnostic>()
            val actual = runCatching {
                observeOrdinaryLanConnect({ diagnostics.add(it) }) { throw cause }
            }.exceptionOrNull()
            assertSame(cause, actual)
            assertEquals(listOf(expected), diagnostics)
            assertTrue(expected.terminalFailure)
            assertFalse(expected.label.contains("private fake address"))
        }
    }

    private class FakeNativeCause(val kind: OrdinaryLanConnectCause?) : Exception("private fake address")

    @Test fun onlyTheDirectTypedPlatformCauseRefinesConnectException() {
        val refused = FakeNativeCause(OrdinaryLanConnectCause.Refused)
        val unreachable = FakeNativeCause(OrdinaryLanConnectCause.Unreachable)
        fun connect(cause: Throwable? = null) =
            ConnectException("private fake address: textual connection refused").apply { initCause(cause) }
        val fixtures = listOf(
            connect(refused) to NearbyDiagnostic.LanConnectRefused,
            connect(unreachable) to NearbyDiagnostic.LanConnectUnreachable,
            connect(FakeNativeCause(null)) to NearbyDiagnostic.LanConnectFailed,
            connect() to NearbyDiagnostic.LanConnectFailed,
            connect(IOException("wrapper", refused)) to NearbyDiagnostic.LanConnectFailed,
            IOException("private fake address", refused) to NearbyDiagnostic.LanConnectFailed,
        )
        for ((failure, expected) in fixtures) {
            val diagnostics = mutableListOf<NearbyDiagnostic>()
            val actual = runCatching {
                observeOrdinaryLanConnect({ diagnostics.add(it) }, { (it as? FakeNativeCause)?.kind }) {
                    throw failure
                }
            }.exceptionOrNull()
            assertSame(failure, actual)
            assertEquals(listOf(expected), diagnostics)
            assertTrue(expected.terminalFailure)
            assertFalse(expected.label.contains("private fake address"))
        }
    }

    @Test fun directCauseClassifierFailureKeepsGenericStatusAndOriginalError() {
        val failure = ConnectException("private fake address").apply { initCause(FakeNativeCause(null)) }
        val diagnostics = mutableListOf<NearbyDiagnostic>()
        val actual = runCatching {
            observeOrdinaryLanConnect({ diagnostics.add(it) }, { error("unavailable") }) { throw failure }
        }.exceptionOrNull()
        assertSame(failure, actual)
        assertEquals(listOf(NearbyDiagnostic.LanConnectFailed), diagnostics)
    }

    @Test fun feedbackFailureCannotReplaceTheOriginalConnectionFailure() {
        val cause = IOException("same original error")
        val actual = runCatching {
            observeOrdinaryLanConnect({ error("observer unavailable") }) { throw cause }
        }.exceptionOrNull()
        assertSame(cause, actual)
    }

    @Test fun unrelatedNonIoFailureIsNotReportedAsAConnectionFailure() {
        val cause = IllegalStateException("wrong phase")
        val diagnostics = mutableListOf<NearbyDiagnostic>()
        val actual = runCatching {
            observeOrdinaryLanConnect({ diagnostics.add(it) }) { throw cause }
        }.exceptionOrNull()
        assertSame(cause, actual)
        assertTrue(diagnostics.isEmpty())
    }

    @Test fun genericSenderFailureBeforeLanEntryHasItsOwnFixedReason() {
        val privateDetail = "provider error: private fake address"
        val diagnostic = ordinaryLanPreparationFeedback("ERROR: $privateDetail", 0, 0, false)
        assertEquals(NearbyDiagnostic.LanPreparationFailed, diagnostic)
        assertTrue(diagnostic!!.terminalFailure)
        assertFalse(diagnostic.label.contains(privateDetail))
        assertTrue(diagnostic.label.contains("for this file"))
    }

    @Test fun lanEntryStopAndNonGenericNativeResultsAreNotPreparationFailures() {
        assertEquals(null, ordinaryLanPreparationFeedback("ERROR", 4, 5, false))
        assertEquals(null, ordinaryLanPreparationFeedback("ERROR", 4, 4, true))
        for (reply in listOf(null, "", "CANCELLED", "REJECTED", "PENDING", "OK:0123456789abcdef0123456789abcdef")) {
            assertEquals(reply, null, ordinaryLanPreparationFeedback(reply, 4, 4, false))
        }
    }

    @Test fun preparationFeedbackUsesTheCurrentFileEvenAfterPriorLanSuccess() {
        val status = NearbyStatusPolicy()
        val owner = status.resetForOwnerAttempt()
        val first = GuestReceiptResult.parse("OK:0123456789abcdef0123456789abcdef", null)
        assertTrue(status.recordResult(owner, first, 1, 2))
        val diagnostic = ordinaryLanPreparationFeedback("ERROR: do not display", 1, 1, false)!!
        assertTrue(status.acceptForOwner(owner, diagnostic.label, diagnostic.terminalFailure))
        assertFalse(status.recordResult(owner, GuestReceiptResult.parse("ERROR", null), 2, 2))
        assertTrue(status.current().startsWith(diagnostic.label))
        assertTrue(status.current().contains("Earlier files confirmed by the receiver: 1 of 2."))
    }

    @Test fun exactEarlyLanReasonSurvivesTheGenericNativeFailureAndNewDiscovery() {
        for (diagnostic in listOf(
            NearbyDiagnostic.LanRouteUnavailable,
            NearbyDiagnostic.LanSelectionChanged,
            NearbyDiagnostic.LanConnectTimedOut,
            NearbyDiagnostic.LanConnectFailed,
            NearbyDiagnostic.LanConnectRefused,
            NearbyDiagnostic.LanConnectUnreachable,
        )) {
            val status = NearbyStatusPolicy()
            val owner = status.resetForOwnerAttempt()
            assertTrue(status.acceptForOwner(owner, diagnostic.label, diagnostic.terminalFailure))
            assertFalse(status.recordResult(owner, GuestReceiptResult.parse(
                "ERROR: transfer or recovery failed safely; no success claimed", null), 1, 1))
            status.setDiscovery("Finding nearby OpenDrop devices.")
            assertEquals(diagnostic.label, status.current())
        }
    }

    @Test fun currentSingleFileConnectFailureRequiresAFreshSearchOnlyAfterItEnds() {
        val status = NearbyStatusPolicy()
        val owner = status.resetForOwnerAttempt()
        val reason = NearbyDiagnostic.LanConnectUnreachable
        assertFalse(status.needsFreshSearchAfter(owner))
        assertTrue(status.acceptDiagnosticForOwner(owner, reason, reason.label))
        assertFalse(status.needsFreshSearchAfter(owner))
        assertFalse(status.recordResult(owner, GuestReceiptResult.parse("ERROR", null), 1, 1))
        assertTrue(status.needsFreshSearchAfter(owner))
        assertEquals(reason.label, status.current())
        status.retire(owner)
        assertFalse(status.needsFreshSearchAfter(owner))
        val next = status.resetForOwnerAttempt()
        assertFalse(status.acceptDiagnosticForOwner(owner, reason, reason.label))
        assertFalse(status.needsFreshSearchAfter(next))
    }

    @Test fun aChangedOriginalLanRequiresExplicitSearchAfterTheAttemptEnds() {
        val status = NearbyStatusPolicy()
        val owner = status.resetForOwnerAttempt()
        val changed = NearbyDiagnostic.LanSelectionChanged
        assertTrue(status.acceptDiagnosticForOwner(owner, changed, changed.label))
        assertFalse(status.needsFreshSearchAfter(owner))
        assertFalse(status.recordResult(owner, GuestReceiptResult.parse("ERROR", null), 1, 1))
        assertEquals(changed.label, status.current())
        assertTrue("Retire the old choice and wait for Search again.", status.needsFreshSearchAfter(owner))

        // The UI captures this flag for the original attempt before retiring its token.
        status.retire(owner)
        assertFalse(status.needsFreshSearchAfter(owner))
        assertFalse(status.needsFreshSearchAfter(status.resetForOwnerAttempt()))
    }

    @Test fun onlyTypedConnectOrChangedSelectionForOneNewFileOfferExplicitSearch() {
        val status = NearbyStatusPolicy()
        val failureReasons = setOf(
            NearbyDiagnostic.LanSelectionChanged,
            NearbyDiagnostic.LanConnectUnreachable, NearbyDiagnostic.LanConnectFailed,
            NearbyDiagnostic.LanConnectRefused, NearbyDiagnostic.LanConnectTimedOut,
        )
        for (reason in NearbyDiagnostic.entries) {
            val owner = status.resetForOwnerAttempt()
            assertTrue(status.acceptDiagnosticForOwner(owner, reason, reason.label))
            assertFalse(status.recordResult(owner, GuestReceiptResult.parse("ERROR", null), 1, 1))
            assertEquals(reason.name, reason in failureReasons, status.needsFreshSearchAfter(owner))
        }
        val unreachable = NearbyDiagnostic.LanConnectUnreachable
        val generic = status.resetForOwnerAttempt()
        assertTrue(status.acceptForOwner(generic, unreachable.label, unreachable.terminalFailure))
        assertFalse(status.recordResult(generic, GuestReceiptResult.parse("ERROR", null), 1, 1))
        assertFalse(status.needsFreshSearchAfter(generic))
    }

    @Test fun noRetryGuidanceForRecoveryMultifilePendingReceiptOrOwnerStop() {
        val status = NearbyStatusPolicy()
        for (reason in listOf(NearbyDiagnostic.LanConnectUnreachable, NearbyDiagnostic.LanSelectionChanged)) {
            fun fail(recoveryId: String?, position: Int, total: Int, reply: String, stopped: Boolean = false): Boolean {
                val owner = status.resetForOwnerAttempt(recoveryId)
                assertTrue(status.acceptDiagnosticForOwner(owner, reason, reason.label))
                if (stopped) status.requestStop()
                assertFalse(status.recordResult(owner, GuestReceiptResult.parse(reply, recoveryId), position, total))
                return status.needsFreshSearchAfter(owner)
            }
            assertFalse(fail("0123456789abcdef0123456789abcdef", 1, 1, "ERROR"))
            assertFalse(fail(null, 1, 2, "ERROR"))
            assertFalse(fail(null, 2, 2, "ERROR"))
            assertFalse(fail(null, 1, 1, "PENDING"))
            assertTrue(status.current().contains("do not resend"))
            assertFalse(fail(null, 1, 1, "CANCELLED", stopped = true))
        }
    }

    @Test fun aLaterRecoveryOwnsItsResultWithoutInheritingThePriorSendFailure() {
        val status = NearbyStatusPolicy()
        val original = status.resetForOwnerAttempt()
        val reason = NearbyDiagnostic.LanConnectUnreachable
        assertTrue(status.acceptDiagnosticForOwner(original, reason, reason.label))
        assertFalse(status.recordResult(original, GuestReceiptResult.parse("ERROR", null), 1, 1))
        assertTrue(status.needsFreshSearchAfter(original))
        status.retire(original)

        val id = "0123456789abcdef0123456789abcdef"
        val recovery = status.resetForOwnerAttempt(id)
        assertFalse(status.acceptDiagnosticForOwner(original, reason, reason.label))
        assertFalse(status.recordResult(recovery, GuestReceiptResult.parse("RECOVERED:$id", id), 1, 1))
        assertFalse(status.needsFreshSearchAfter(original))
        assertFalse(status.needsFreshSearchAfter(recovery))
        assertTrue(status.current().startsWith("Delivery confirmed by the recovered receipt"))
    }

    @Test fun pendingReceiptAndExplicitStopRemainMoreImportantThanLanFeedback() {
        val stopped = NearbyStatusPolicy()
        val first = stopped.resetForOwnerAttempt()
        assertTrue(stopped.requestStop())
        assertFalse(stopped.acceptForOwner(first, NearbyDiagnostic.LanConnectFailed.label, true))
        assertFalse(stopped.recordResult(first, GuestReceiptResult.parse("CANCELLED", null), 1, 1))
        assertTrue(stopped.current().contains("foreground operation stopped"))
        val next = stopped.resetForOwnerAttempt()
        assertFalse(stopped.acceptForOwner(first, NearbyDiagnostic.LanConnectFailed.label, true))
        assertTrue(stopped.acceptForOwner(next, NearbyDiagnostic.LanConnectTimedOut.label, true))
        assertFalse(stopped.recordResult(next, GuestReceiptResult.parse("PENDING", null), 1, 1))
        assertTrue(stopped.current().contains("do not resend"))
    }
}
