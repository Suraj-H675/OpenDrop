package org.opendrop.app

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SasDialogOwnerTest {
    private data class Dialog(val label: String = "compare")
    private class Fixture {
        var now = 100L
        val gate = SasDialogOwner<Dialog>({ now }, 50L)
        val action = requireNotNull(gate.begin())
        val original = Dialog()
    }

    @Test fun onlyOriginalDialogCanSupplyExactlyOneMatch() = with(Fixture()) {
        assertNull(gate.begin())
        assertFalse(gate.match(action, original))
        assertTrue(gate.bind(action, original))
        assertFalse(gate.bind(action, Dialog()))
        assertFalse(gate.match(action, Dialog())) // equal data is not the same dialog
        assertTrue(gate.match(action, original))
        assertFalse(gate.match(action, original))
        gate.decline(action) // framework dismiss after positive
        assertTrue(gate.take(action))
        assertFalse(gate.take(action))
    }

    @Test fun delayedMainThreadCannotBindAnExpiredRequest() = with(Fixture()) {
        now = 150
        assertFalse(gate.pending(action))
        assertFalse(gate.bind(action, original))
        assertFalse(gate.match(action, original))
        assertFalse(gate.take(action))
    }

    @Test fun deadlineIsCheckedAtTheClickAndAgainAtWorkerTake() {
        with(Fixture()) {
            assertTrue(gate.bind(action, original))
            now = 150
            assertFalse(gate.match(action, original))
            assertFalse(gate.take(action))
        }
        with(Fixture()) {
            assertTrue(gate.bind(action, original))
            now = 149
            assertTrue(gate.match(action, original))
            now = 150
            assertFalse(gate.take(action))
        }
    }

    @Test fun invalidEarlierClockCannotApprove() = with(Fixture()) {
        assertTrue(gate.bind(action, original))
        now = 99
        assertFalse(gate.match(action, original))
        assertFalse(gate.take(action))
    }

    @Test fun retireRejectsEvenAnUnreadMatchAndCannotReviveOnResume() = with(Fixture()) {
        assertTrue(gate.bind(action, original))
        assertTrue(gate.match(action, original))
        gate.retire()
        assertFalse(gate.take(action))
        assertFalse(gate.match(action, original))
        assertNull(gate.begin())
    }

    @Test fun interruptedDialogCannotAffectNextSequentialSend() = with(Fixture()) {
        assertTrue(gate.bind(action, original))
        gate.finish(action)
        val next = requireNotNull(gate.begin())
        val replacement = Dialog()
        assertTrue(gate.bind(next, replacement))
        gate.decline(action)
        gate.finish(action)
        assertFalse(gate.match(action, original))
        assertFalse(gate.match(next, original))
        assertTrue(gate.match(next, replacement))
        assertTrue(gate.take(next))
    }

    @Test fun declineBeforeAnyMatchWakesAndRejects() = with(Fixture()) {
        assertTrue(gate.bind(action, original))
        gate.decline(action)
        assertTrue(action.awaitSlice())
        assertFalse(gate.match(action, original))
        assertFalse(gate.take(action))
    }

    @Test fun retiredOnMainCannotBeTakenByWorker() = with(Fixture()) {
        val waiting = CountDownLatch(1)
        val allowRead = CountDownLatch(1)
        val accepted = AtomicBoolean(true)
        val worker = Thread {
            waiting.countDown()
            if (allowRead.await(3, TimeUnit.SECONDS)) accepted.set(gate.take(action))
        }
        worker.start()
        try {
            assertTrue(waiting.await(3, TimeUnit.SECONDS))
            assertTrue(gate.bind(action, original))
            assertTrue(gate.match(action, original))
            gate.retire()
        } finally {
            allowRead.countDown()
            worker.join(3_000)
        }
        assertFalse(worker.isAlive)
        assertFalse(accepted.get())
    }
}
