package org.opendrop.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ReceivedFilesViewTest {
    private val first = ReceivedFile("1".repeat(32), "Résumé.txt", 10, "a".repeat(64))
    private val second = first.copy(objectId = "2".repeat(32), sizeBytes = 12)

    @Test fun onlyOpaqueCanonicalIdsAndExactReadModeCanReachTheCatalog() {
        val invalid = listOf("", "1".repeat(33), "A".repeat(32), "../object", "content://another/file",
            "1".repeat(31) + "/", ReceivedFilesView.ROOT_ID)
        for (id in invalid) {
            assertFalse(ReceivedFilesView.canRead(id, "r"))
            assertNull(ReceivedFilesView.find(id) { error("invalid ID reached catalog") })
        }
        for (mode in listOf("rw", "rwt", "w", "wt", "wa", "R", "")) {
            assertFalse(ReceivedFilesView.canRead(first.objectId, mode))
        }
        assertTrue(ReceivedFilesView.canRead(first.objectId, "r"))
    }

    @Test fun equalNamesKeepDistinctExactObjectsAndOnlyTheRootListsChildren() {
        assertEquals(listOf(first, second), ReceivedFilesView.rows(ReceivedFilesView.ROOT_ID) {
            listOf(first, second)
        })
        assertEquals(emptyList<ReceivedFile>(), ReceivedFilesView.rows(first.objectId) {
            error("file tried to enumerate children")
        })
        assertEquals("Résumé.txt", first.offerName)
    }

    @Test fun anAmbiguousDuplicateDoesNotReplaceAnotherCommittedRow() {
        assertEquals(listOf(second), ReceivedFilesView.rows(ReceivedFilesView.ROOT_ID) {
            listOf(first, second, first.copy(offerName = "unrelated"))
        })
        assertNull(ReceivedFilesView.find(first.objectId) { second })
        assertNull(ReceivedFilesView.find(first.objectId) { null })
        assertEquals(first, ReceivedFilesView.find(first.objectId) { first })
    }

    @Test fun invalidProjectionDataIsRefusedRatherThanRenamedOrTruncated() {
        for (name in listOf("", "../x", "a\\b", "a:b", "a\u0000b", "name. ", "é".repeat(128))) {
            assertThrows(IllegalArgumentException::class.java) { first.copy(offerName = name) }
        }
        assertThrows(IllegalArgumentException::class.java) { first.copy(sizeBytes = -1) }
        assertThrows(IllegalArgumentException::class.java) {
            first.copy(sizeBytes = ReceivedFilesView.MAX_FILE_BYTES + 1)
        }
        assertThrows(IllegalArgumentException::class.java) { first.copy(sha256 = "X".repeat(64)) }
    }
}
