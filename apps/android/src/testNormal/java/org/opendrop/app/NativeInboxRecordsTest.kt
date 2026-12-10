package org.opendrop.app

import java.io.FileNotFoundException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class NativeInboxRecordsTest {
    private fun id(value: Int) = value.toString(16).padStart(32, '0')

    private fun row(cursor: Int, obj: Int = cursor, bytes: String = "12") =
        arrayOf(id(cursor), id(obj), "example.txt", bytes, "f".repeat(64))

    private fun page(first: Int, last: Int) = (first..last).flatMap { row(it).toList() }.toTypedArray()

    @Test fun nativeCursorAdvancesAndMatchingDisplayNamesRemainSeparate() {
        val calls = mutableListOf<String>()
        val records = NativeInboxRecords.list { cursor ->
            calls.add(cursor)
            when (cursor) {
                "" -> page(1, 64)
                id(64) -> row(65)
                else -> error("unrecognized cursor")
            }
        }
        assertEquals(listOf("", id(64)), calls)
        assertEquals((1..65).map(::id), records.map(ReceivedFile::objectId))
        assertEquals(setOf("example.txt"), records.map(ReceivedFile::offerName).toSet())
    }

    @Test fun boundariesRefuseAnOverLimitListingAndPermitExactLimit() {
        val max = NativeInboxRecords.MAX_FILES
        fun next(cursor: String, over: Boolean): Array<String> {
            val last = cursor.takeLast(8).ifEmpty { "0" }.toInt(16)
            return if (last == max) {
                if (over) row(max + 1) else emptyArray()
            } else page(last + 1, last + NativeInboxRecords.PAGE_SIZE)
        }
        val exact = NativeInboxRecords.list { next(it, false) }
        assertEquals(max, exact.size)
        assertEquals(id(max), exact.last().objectId)
        assertThrows(FileNotFoundException::class.java) { NativeInboxRecords.list { next(it, true) } }
    }

    @Test fun incompleteOversizeRepeatedOrNullPagesReturnNoListing() {
        for (bad in listOf(null, arrayOf("not a row"), page(1, 65), row(2) + row(1), row(1) + row(2, 1))) {
            assertThrows(FileNotFoundException::class.java) { NativeInboxRecords.list { bad } }
        }
        assertThrows(FileNotFoundException::class.java) { NativeInboxRecords.list { page(1, 64) } }
        assertThrows(FileNotFoundException::class.java) {
            NativeInboxRecords.list { cursor ->
                if (cursor.isEmpty()) page(1, 64) else row(65, 1)
            }
        }
    }

    @Test fun notFoundIsDistinctFromWrongObjectMalformedRowOrFailedNativeRead() {
        assertNull(NativeInboxRecords.find("not an ID") { error("invalid object reached JNI") })
        assertNull(NativeInboxRecords.find(id(1)) { emptyArray() })
        assertEquals(id(1), NativeInboxRecords.find(id(1)) { row(2, 1) }?.objectId)
        for (bad in listOf(null, row(2), row(1) + row(2), row(1).toList().toTypedArray<String?>().apply {
            this[2] = null
        })) {
            assertThrows(FileNotFoundException::class.java) { NativeInboxRecords.find(id(1)) { bad } }
        }
    }

    @Test fun byteCountMustBeCanonicalNonnegativeBoundedDecimal() {
        for (bad in listOf("+1", "001", "-0", "-1", " 1", "١", "9223372036854775809", "67108865")) {
            assertThrows(FileNotFoundException::class.java) {
                NativeInboxRecords.find(id(1)) { row(1, bytes = bad) }
            }
        }
        assertEquals(0L, NativeInboxRecords.find(id(1)) { row(1, bytes = "0") }?.sizeBytes)
        assertEquals(67108864L, NativeInboxRecords.find(id(1)) { row(1, bytes = "67108864") }?.sizeBytes)
    }
}
