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
