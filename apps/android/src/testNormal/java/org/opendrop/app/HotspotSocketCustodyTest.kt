package org.opendrop.app

import java.io.Closeable
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test

/** Inert resources only: no Socket, PFD, platform, peer, or transport. */
class HotspotSocketCustodyTest {
    private class Owner(private val closeFailure: Throwable? = null) : Closeable {
        var closeCalls = 0
        var detachCalls = 0

        fun detach(): Int {
            check(closeCalls == 0)
            detachCalls++
            return 37
        }

        override fun close() {
            check(detachCalls == 0)
            check(++closeCalls == 1)
            closeFailure?.let { throw it }
        }
    }

    private val socket = Owner()
    private val parcel = Owner()
    private val pending = Owner()
    private val refused = IOException("fixture commit refused")

    @Test fun exactAcceptedOwnersTransferWithoutLocalClose() {
        val native = handOffPendingHotspotSocket(
            socket,
            { assertSame(socket, it) },
            { assertSame(socket, it); parcel },
            { assertSame(parcel, it); pending },
        ) { visibleParcel, visiblePending ->
            assertSame(parcel, visibleParcel)
            assertSame(pending, visiblePending)
            visiblePending.detach()
        }
        assertEquals(37, native)
        assertEquals(1, pending.detachCalls)
        assertEquals(listOf(0, 0, 0), listOf(socket.closeCalls, parcel.closeCalls, pending.closeCalls))
    }

    @Test fun refusalAfterDupNeverDetachesAndClosesAllKnownOwnersExactlyOnce() {
        val stop = assertThrows(IOException::class.java) {
            handOffPendingHotspotSocket(socket, {}, { parcel }, { pending }) { _, _ -> throw refused }
        }
        assertSame(refused, stop)
        assertEquals(0, pending.detachCalls)
        assertEquals(listOf(1, 1, 1), listOf(socket.closeCalls, parcel.closeCalls, pending.closeCalls))
    }

    @Test fun initialRouteRefusalClosesOnlyAcceptedSocket() {
        val stop = assertThrows(IOException::class.java) {
            handOffPendingHotspotSocket(socket, { throw refused }, { error("unreachable") },
                { _: Owner -> error("unreachable") }) { _, _ -> error("unreachable") }
        }
        assertSame(refused, stop)
        assertEquals(listOf(1, 0, 0), listOf(socket.closeCalls, parcel.closeCalls, pending.closeCalls))
    }

    @Test fun wrapFailureClosesOnlyReturnedSocket() {
        val stop = assertThrows(IOException::class.java) {
            handOffPendingHotspotSocket(socket, {}, { throw refused },
                { _: Owner -> error("unreachable") }) { _, _ -> error("unreachable") }
        }
        assertSame(refused, stop)
        assertEquals(listOf(1, 0, 0), listOf(socket.closeCalls, parcel.closeCalls, pending.closeCalls))
    }

    @Test fun duplicateFailureClosesAcceptedSocketAndExistingWrapper() {
        val stop = assertThrows(IOException::class.java) {
            handOffPendingHotspotSocket(socket, {}, { parcel }, { throw refused }) { _, _ -> error("unreachable") }
        }
        assertSame(refused, stop)
        assertEquals(listOf(1, 1, 0), listOf(socket.closeCalls, parcel.closeCalls, pending.closeCalls))
    }

    @Test fun failedLateCloseIsSuppressedAndNotRetriedOrTreatedAsDisposal() {
        val dupFailure = IOException("fixture pending close unknown")
        val parcelFailure = IOException("fixture parcel close unknown")
        val original = Owner(parcelFailure)
        val duplicate = Owner(dupFailure)
        val stop = assertThrows(IOException::class.java) {
            handOffPendingHotspotSocket(socket, {}, { original }, { duplicate }) { _, _ -> throw refused }
        }
        assertSame(refused, stop)
        assertEquals(listOf(dupFailure, parcelFailure), stop.suppressed.asList())
        assertEquals(listOf(1, 1, 1), listOf(socket.closeCalls, original.closeCalls, duplicate.closeCalls))
    }
}
