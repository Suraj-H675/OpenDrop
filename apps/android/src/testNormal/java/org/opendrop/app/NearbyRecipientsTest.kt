package org.opendrop.app

import java.net.Inet4Address
import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

/** Only inert OS-format address values; these tests do not discover or contact hosts. */
class NearbyRecipientsTest {
    private val list = NearbyRecipients()
    private val scan = list.start()
    private val lan = ObservedLan(55, candidate(200).address, 24)
    private fun candidate(last: Int, role: Int = NearbyLocalWire.receiverListener) =
        NearbyLocalWire.Candidate(InetAddress.getByAddress(byteArrayOf(10, 0, 0, last.toByte())) as Inet4Address,
            NearbyLocalWire.transferPort, role)

    @Test fun queuedTimeIsNotNewEvidence() {
        assertNull(list.observe(scan, candidate(1), lan, 10, 12_011))
        assertNull(list.observe(scan, candidate(2), lan, 11, 10))
        assertNull(list.observe(scan, candidate(3, NearbyLocalWire.senderListener), lan, 10, 10))
        assertTrue(list.choices(12_011).isEmpty())
        assertEquals(1, list.observe(scan, candidate(1), lan, 11, 12_011))
        val chosen = list.choices(12_011).single()
        assertTrue(list.stillVisible(chosen, 12_011))
        assertFalse(list.stillVisible(chosen, 12_012))
    }

    @Test fun stopAndReplacementInvalidateBothQueuedReportsAndOpenChoices() {
        list.observe(scan, candidate(1), lan, 1, 1)
        val original = list.choices(1).single()
        list.stop()
        assertFalse(list.isCurrent(scan))
        assertFalse(list.stillVisible(original, 2))
        val next = list.start()
        assertNull(list.observe(scan, candidate(2), lan, 2, 3))
        assertEquals(1, list.observe(next, candidate(1), lan, 3, 3))
        assertFalse(list.stillVisible(original, 4))
        assertTrue(list.stillVisible(list.choices(4).single(), 4))
    }

    @Test fun onlyContinuousObservationsKeepASelectionUsable() {
        val receiver = candidate(1)
        list.observe(scan, receiver, lan, 1, 1)
        val selected = list.choices(1).single()
        list.observe(scan, receiver, lan, 10_001, 10_002)
        list.observe(scan, receiver, lan, 100, 10_005) // late, must not shorten freshness
        assertTrue(list.stillVisible(selected, 22_001))
        list.observe(scan, receiver, lan, 22_002, 22_002)
        assertFalse(list.stillVisible(selected, 22_002))
        assertTrue(list.stillVisible(list.choices(22_002).single(), 22_002))
    }

    @Test fun anotherLanCannotSubstituteTheSamePeerAddress() {
        val peer = candidate(1)
        val second = lan.copy(networkHandle = 56)
        list.observe(scan, peer, lan, 100, 100)
        val firstSelection = list.choices(100).single()
        assertTrue(lan.matches(55, lan.local, 24))
        assertFalse(lan.matches(56, lan.local, 24))
        assertFalse(lan.matches(55, candidate(201).address, 24))
        assertFalse(lan.matches(55, lan.local, 23))
        list.observe(scan, peer, second, 101, 101)
        assertFalse(list.stillVisible(firstSelection, 101))
        assertEquals(second, list.choices(101).single().lan)
    }

    @Test fun evictionDropsOldestObservationNotRefreshedSelectionOnEveryScan() {
        repeat(2) {
            val current = list.start()
            for (i in 1..16) list.observe(current, candidate(i), lan, i.toLong(), i.toLong())
            val original = list.choices(16)
            list.observe(current, candidate(1), lan, 17, 17)
            list.observe(current, candidate(17), lan, 18, 18)
            val retained = list.choices(18)
            assertEquals(16, retained.size)
            assertTrue(list.stillVisible(original.first { it.candidate == candidate(1) }, 18))
            assertFalse(list.stillVisible(original.first { it.candidate == candidate(2) }, 18))
            assertNull(list.observe(current, candidate(18), lan, 1, 19))
        }
    }
}
