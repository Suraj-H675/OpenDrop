package org.opendrop.app

import java.net.Inet4Address
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Fake clock and looper only. No dashboard, Android service, or network. */
class NearbyPresenceTickerTest {
    private class Fixture {
        val recipients = NearbyRecipients()
        var scan = recipients.start()
        var now = 100L
        var wakeCount = 0
        val tasks = linkedMapOf<Runnable, Long>()
        val visible = mutableListOf<Int>()
        val status = NearbyStatusPolicy()
        val ticker = NearbyPresenceTicker(
            recipients,
            { now },
            { task, delay ->
                wakeCount++
                tasks[task] = now + delay
                true
            },
            { task -> tasks.remove(task); Unit },
            { status.accept("Finding nearby OpenDrop devices.") },
        ) { count ->
            visible.add(count)
            status.accept("recent receivers: $count")
        }

        init { ticker.start(scan) }

        fun candidate(last: Int, seen: Long = now) {
            val peer = NearbyLocalWire.Candidate(ip(last), NearbyLocalWire.transferPort, NearbyLocalWire.receiverListener)
            if (recipients.observe(scan, peer, ObservedLan(4L, ip(20), 24), seen, now) != null)
                ticker.observed(scan)
        }

        fun advance(at: Long, dispatch: Boolean = true) {
            now = at
            if (dispatch) {
                while (true) {
                    val next = tasks.entries.firstOrNull { it.value <= now } ?: break
                    tasks.remove(next.key)
                    next.key.run()
                }
            }
        }

        fun restart() {
            ticker.stop()
            recipients.stop()
            scan = recipients.start()
            ticker.start(scan)
        }
    }

    @Test fun aSilentReceiverExpiresAtTheExistingBoundaryWithoutPolling() {
        val test = Fixture()
        test.candidate(1)
        assertEquals(listOf(1), test.visible)
        val choice = test.recipients.choices(test.now).single()
        test.advance(12_100L)
        assertTrue(test.recipients.stillVisible(choice, test.now))
        assertEquals(listOf(1), test.visible)
        test.advance(12_101L)
        assertEquals(listOf(1, 0), test.visible)
        assertFalse(test.recipients.stillVisible(choice, test.now))
        assertTrue(test.tasks.isEmpty())
    }

    @Test fun refreshedPresenceDoesNotReplaceOrFlickerAtTheExistingAlarm() {
        val test = Fixture()
        test.candidate(1)
        val first = test.tasks.keys.single()
        test.advance(1000L)
        test.candidate(1)
        test.advance(2000L)
        test.candidate(1)
        assertEquals(1, test.wakeCount)
        assertTrue(test.tasks.containsKey(first))
        test.advance(12_101L)
        assertEquals(listOf(1), test.visible)
        assertEquals(listOf(14_001L), test.tasks.values.toList())
        test.advance(14_001L)
        assertEquals(listOf(1, 0), test.visible)
    }

    @Test fun aLateButFreshObservationCanMoveTheOnlyWakeEarlier() {
        val test = Fixture()
        test.advance(400L)
        test.candidate(1)
        val old = test.tasks.keys.single()
        test.candidate(2, seen = 100L)
        assertEquals(listOf(1, 2), test.visible)
        assertEquals(listOf(12_101L), test.tasks.values.toList())
        old.run() // removed main-loop work may already have been delivered
        assertEquals(listOf(1, 2), test.visible)
        test.advance(12_101L)
        assertEquals(listOf(1, 2, 1), test.visible)
        assertEquals(listOf(12_401L), test.tasks.values.toList())
    }

    @Test fun retiredScanCannotPublishOrDisplaceAReplacement() {
        val test = Fixture()
        test.candidate(1)
        val oldScan = test.scan
        val old = test.tasks.keys.single()
        test.restart()
        test.candidate(2)
        val next = test.tasks.keys.single()
        old.run()
        test.ticker.observed(oldScan)
        assertEquals(listOf(1, 1), test.visible)
        assertEquals(listOf(next), test.tasks.keys.toList())
        test.ticker.stop()
        next.run()
        assertTrue(test.tasks.isEmpty())
        assertEquals(listOf(1, 1), test.visible)
    }

    @Test fun restartedScanRetractsTheOldPositiveEvenWithoutAnotherPacket() {
        val test = Fixture()
        test.candidate(1)
        assertEquals("recent receivers: 1", test.status.current())
        val oldWake = test.tasks.keys.single()
        test.advance(20_000L, dispatch = false)
        test.restart()
        assertEquals("Finding nearby OpenDrop devices.", test.status.current())
        oldWake.run()
        assertEquals("Finding nearby OpenDrop devices.", test.status.current())
        assertTrue(test.tasks.isEmpty())
    }

    @Test fun restartedScanDoesNotReplaceTheAuthenticatedCleanupWarning() {
        val test = Fixture()
        test.candidate(1)
        val owner = test.status.resetForOwnerAttempt()
        test.status.recordResult(owner, GuestReceiptResult.Confirmed("a".repeat(32), false, false), 1, 1)
        val previous = test.status.current()
        assertTrue(previous.contains("could not confirm cleanup"))
        assertTrue(previous.contains("Do not resend"))
        test.restart()
        assertEquals(previous, test.status.current())
    }

    @Test fun resumeRechecksAnAlarmDelayedBySleepAndDoesNotReplaceReceiptText() {
        val test = Fixture()
        test.candidate(1)
        assertTrue(test.status.accept("Delivery confirmed by the receiver.", terminalEvent = true))
        test.advance(20_000L, dispatch = false)
        test.ticker.resume()
        assertEquals(listOf(1, 0), test.visible)
        assertEquals("Delivery confirmed by the receiver.", test.status.current())
        assertTrue(test.tasks.isEmpty())
    }

    companion object {
        private fun ip(last: Int) = InetAddress.getByAddress(byteArrayOf(10, 0, 0, last.toByte())) as Inet4Address
    }
}
