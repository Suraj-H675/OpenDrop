package org.opendrop.app

import java.io.InputStream
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DownloadsReconcilerTest {
    private val bytes = "generated storage fixture".toByteArray()
    private val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
    private val locator = DownloadsDestination.LocalRowLocator("external_primary", 123L)

    private val pendingName = PendingDownloadName.create("fixture.txt")

    private inner class Fake : DownloadsReconciler.Provider {
        override var supported = true
        override val owner = "org.opendrop.app"
        override val path = "Download/OpenDrop/"
        var version = "epoch-1"
        var current: DownloadsReconciler.Row? = DownloadsReconciler.Row(locator, 29, 30, owner,
            path, pendingName, "text/plain", pending = true, trashed = false, bytes.size.toLong())
        var content = bytes
        var opens = 0
        var afterOpen: () -> Unit = {}
        override fun version() = version
        override fun row(locator: DownloadsDestination.LocalRowLocator) = current
        override fun open(locator: DownloadsDestination.LocalRowLocator): InputStream {
            opens++
            return content.inputStream().also { afterOpen() }
        }
    }

    private fun capture(reconciler: DownloadsReconciler): DownloadsReconciler.RowIdentity? {
        val destination = DownloadsDestination { _, _ ->
            object : DownloadsDestination.PendingRow {
                override val identity = DownloadsReconciler.RowIdentity(locator, "epoch-1", 29L,
                    "fixture.txt", "text/plain", pendingName)
                override fun writeAndSync(write: (java.io.OutputStream) -> Unit) {
                    java.io.ByteArrayOutputStream().use(write)
                }
                override fun read() = bytes.inputStream()
                override fun expose(size: Long, digest: ByteArray) = error("read-only test")
            }
        }
        val lease = destination.stage("fixture.txt", "text/plain", bytes.size.toLong(), digest, bytes.inputStream())
        return reconciler.capture(lease, "fixture.txt", "text/plain")
    }

    @Test fun aFreshInstanceObservesOnlyExactBytesAndVisibility() {
        val provider = Fake()
        val identity = checkNotNull(capture(DownloadsReconciler(provider)))
        assertEquals(DownloadsReconciler.RowIdentity(locator, "epoch-1", 29L, "fixture.txt", "text/plain", pendingName), identity)
        val restart = DownloadsReconciler(provider)
        assertEquals(DownloadsReconciler.Observation.MATCHED_PENDING, restart.observe(identity, bytes.size.toLong(), digest))
        provider.current = provider.current!!.copy(pending = false, name = "fixture.txt", generationModified = 34)
        assertEquals(DownloadsReconciler.Observation.MATCHED_VISIBLE, restart.observe(identity, bytes.size.toLong(), digest))
        assertNull(capture(restart))
    }

    @Test fun invalidPlatformOrPersistedIdentityCannotOpenRows() {
        val provider = Fake()
        val reconciler = DownloadsReconciler(provider)
        val identity = checkNotNull(capture(reconciler))
        for (wrong in listOf(identity.copy(providerVersion = "old"),
            identity.copy(generationAdded = 1), identity.copy(name = "changed.txt"),
            identity.copy(mime = "image/png"), identity.copy(locator = locator.copy(volume = "external")),
            identity.copy(locator = locator.copy(id = -1)))) {
            assertNull(reconciler.observe(wrong, bytes.size.toLong(), digest))
        }
        provider.supported = false
        assertNull(capture(reconciler))
        assertNull(reconciler.observe(identity, bytes.size.toLong(), digest))
        assertEquals(0, provider.opens)
    }

    @Test fun wrongOwnerTrashIdPathOrSizeCannotOpenRows() {
        val provider = Fake()
        val reconciler = DownloadsReconciler(provider)
        val identity = checkNotNull(capture(reconciler))
        val row = provider.current!!
        for (wrong in listOf(null, row.copy(owner = "other.app"), row.copy(trashed = true),
            row.copy(path = "Download/elsewhere/"), row.copy(pending = false, indexedSize = 1),
            row.copy(locator = locator.copy(id = 124)))) {
            provider.current = wrong
            assertNull(reconciler.observe(identity, bytes.size.toLong(), digest))
        }
        assertEquals(0, provider.opens)
    }

    @Test fun anIdenticalReplacementCannotBecomeTheOriginalLeaseAtCapture() {
        val p = Fake()
        val r = DownloadsReconciler(p)
        val original = p.current!!
        for (row in listOf(original.copy(generationAdded = original.generationAdded + 1),
            original.copy(owner = "other.app"),
            original.copy(name = PendingDownloadName.create("fixture.txt")),
            original.copy(name = "fixture.txt"))) {
            p.current = row
            assertNull(capture(r))
        }
        p.current = original
        p.version = "different-volume-version"
        assertNull(capture(r))
        assertEquals(0, p.opens)
    }

    @Test fun stagingNamesAreDistinctBoundToExactFinalNameAndSafeForMediaStore() {
        for (intended in listOf("notes.txt", "交付.txt", "archive", "a." + "b".repeat(245))) {
            val first = PendingDownloadName.create(intended)
            val next = PendingDownloadName.create(intended)
            org.junit.Assert.assertNotEquals(first, next)
            org.junit.Assert.assertTrue(first.length <= 160 && PendingDownloadName.matches(first, intended))
            org.junit.Assert.assertFalse(PendingDownloadName.matches(first, intended + "x"))
            org.junit.Assert.assertFalse(PendingDownloadName.matches(first + "/unsafe", intended))
        }
    }

    @Test fun pendingSizeComesFromTheStoredBytesNotAnUnscannedColumn() {
        val provider = Fake()
        val reconciler = DownloadsReconciler(provider)
        val row = provider.current!!
        for (unindexed in listOf(null, 0L)) {
            provider.current = row.copy(indexedSize = unindexed)
            val identity = checkNotNull(capture(reconciler))
            assertEquals(DownloadsReconciler.Observation.MATCHED_PENDING,
                reconciler.observe(identity, bytes.size.toLong(), digest))
            assertNull(reconciler.observe(identity, bytes.size.toLong() + 1, digest))
            provider.current = row.copy(indexedSize = unindexed, pending = false)
            assertNull(reconciler.observe(identity, bytes.size.toLong(), digest))
        }
    }

    @Test fun exactLengthAndDigestAreBothRequired() {
        val provider = Fake()
        val reconciler = DownloadsReconciler(provider)
        val identity = checkNotNull(capture(reconciler))
        for (wrong in listOf(bytes.copyOf(bytes.size - 1), bytes + 0.toByte(),
            bytes.copyOf().apply { this[0] = 0 })) {
            provider.content = wrong
            assertNull(reconciler.observe(identity, bytes.size.toLong(), digest))
        }
        assertEquals(3, provider.opens)
    }

    @Test fun changesDuringAReadAreNotStableEvidence() {
        val provider = Fake()
        val reconciler = DownloadsReconciler(provider)
        val identity = checkNotNull(capture(reconciler))
        val row = provider.current!!
        for (change in listOf<() -> Unit>(
            { provider.current = row.copy(generationModified = 34) },
            { provider.current = row.copy(pending = false) },
            { provider.current = null },
            { provider.version = "recreated-provider" },
            { error("provider failed while opening") },
        )) {
            provider.version = "epoch-1"
            provider.current = row
            provider.afterOpen = change
            assertNull(reconciler.observe(identity, bytes.size.toLong(), digest))
        }
        assertEquals(5, provider.opens)
    }
}
