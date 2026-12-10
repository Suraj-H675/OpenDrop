package org.opendrop.app

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class DownloadsDestinationTest {
    private val bytes = "generated fixture".toByteArray()
    private fun digest(data: ByteArray = bytes) = MessageDigest.getInstance("SHA-256").digest(data)

    private class FakeRow : DownloadsDestination.PendingRow {
        val locator = DownloadsDestination.LocalRowLocator("external_primary", 123)
        override val identity = DownloadsReconciler.RowIdentity(locator, "epoch-1", 1, "fixture.txt", "text/plain", "private.txt")
        val steps = mutableListOf<String>()
        var disk = byteArrayOf()
        var corrupt = false
        var syncFails = false
        var visibilityFails = false

        override fun writeAndSync(write: (OutputStream) -> Unit) {
            steps += "write"
            disk = ByteArrayOutputStream().also(write).toByteArray()
            if (corrupt) disk[0] = 0
            steps += "sync"
            check(!syncFails)
        }

        override fun read(): InputStream {
            steps += "read"
            return disk.inputStream()
        }

        override fun expose(size: Long, digest: ByteArray) {
            steps += "expose"
            if (visibilityFails) throw DownloadsDestination.VisibilityUncertain()
        }
    }

    private fun destination(row: FakeRow) = DownloadsDestination { _, _ ->
        row.steps += "insert"
        row
    }

    private fun stage(row: FakeRow, input: ByteArray = bytes) =
        destination(row).stage("fixture.txt", "text/plain", bytes.size.toLong(), digest(), input.inputStream())

    @Test fun readbackAndSyncPrecedeOneVisibilityAttempt() {
        val row = FakeRow()
        val pending = stage(row)
        assertEquals(row.locator, pending.locator)
        assertEquals(listOf("insert", "write", "sync", "read"), row.steps)
        pending.exposeAfterJournalIntent()
        assertThrows(IllegalStateException::class.java) { pending.exposeAfterJournalIntent() }
        assertEquals(listOf("insert", "write", "sync", "read", "expose"), row.steps)
    }

    @Test fun corruptWrittenBytesOrFailedSyncNeverYieldVisibility() {
        val corrupt = FakeRow().apply { this.corrupt = true }
        assertThrows(DownloadsDestination.DigestMismatch::class.java) { stage(corrupt) }
        assertEquals(listOf("insert", "write", "sync", "read"), corrupt.steps)
        val unsynced = FakeRow().apply { syncFails = true }
        assertThrows(IllegalStateException::class.java) { stage(unsynced) }
        assertEquals(listOf("insert", "write", "sync"), unsynced.steps)
    }

    @Test fun emptyFileCanBeVerifiedBeforeVisibility() {
        val row = FakeRow()
        val empty = byteArrayOf()
        val pending = destination(row).stage("empty.txt", "text/plain", 0L, digest(empty), empty.inputStream())
        assertEquals(listOf("insert", "write", "sync", "read"), row.steps)
        pending.exposeAfterJournalIntent()
        assertEquals("expose", row.steps.last())
    }

    @Test fun unsafeNameOrContentTypeFailsBeforeInsert() {
        val row = FakeRow()
        val target = destination(row)
        for (name in listOf("../fixture", ".nomedia", "trailing.", "x\\y", "x\u0000", "é".repeat(128))) {
            assertThrows(IllegalArgumentException::class.java) {
                target.stage(name, "text/plain", bytes.size.toLong(), digest(), bytes.inputStream())
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            target.stage("fixture", "*/*", bytes.size.toLong(), digest(), bytes.inputStream())
        }
        assertThrows(IllegalArgumentException::class.java) {
            target.stage("fixture", "text/plain", 64L * 1024 * 1024 + 1, digest(), bytes.inputStream())
        }
        assertEquals(emptyList<String>(), row.steps)
    }

    @Test fun shortAndLongStreamsNeverYieldVisibility() {
        for (bad in listOf(bytes.copyOf(bytes.size - 1), bytes + 1.toByte())) {
            val row = FakeRow()
            assertThrows(IllegalStateException::class.java) { stage(row, bad) }
            assertEquals(listOf("insert", "write"), row.steps)
        }
    }

    @Test fun ambiguityConsumesLeaseWithoutRetry() {
        val row = FakeRow().apply { visibilityFails = true }
        val pending = stage(row)
        assertThrows(DownloadsDestination.VisibilityUncertain::class.java) { pending.exposeAfterJournalIntent() }
        assertThrows(IllegalStateException::class.java) { pending.exposeAfterJournalIntent() }
        assertEquals(1, row.steps.count { it == "expose" })
    }
}
