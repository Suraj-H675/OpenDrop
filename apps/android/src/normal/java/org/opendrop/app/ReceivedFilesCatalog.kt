package org.opendrop.app

import android.os.CancellationSignal
import android.os.ParcelFileDescriptor

/** Read-only projection of the recipient's durable journal. The ID names an
 * app-private object, never a peer-provided pathname or an Android URI. */
internal data class ReceivedFile(
    val objectId: String,
    val offerName: String,
    val sizeBytes: Long,
    val sha256: String,
) {
    init {
        require(ReceivedFilesView.isObjectId(objectId))
        require(sha256.length == 64 && sha256.all(ReceivedFilesView::isLowerHex))
        require(sizeBytes in 0..ReceivedFilesView.MAX_FILE_BYTES)
        // Rust is authoritative for filename rules; refuse malformed projection
        // data rather than substitute a different name for a committed offer.
        require(offerName.isNotEmpty() && offerName.toByteArray(Charsets.UTF_8).size <= 255)
        require(!offerName.startsWith('.') && !offerName.endsWith('.') && !offerName.endsWith(' '))
        require(offerName.none { it.isISOControl() || it == '/' || it == '\\' || it == ':' })
    }
}

internal interface ReceivedFilesCatalog {
    // Both queries derive from verified committed rows, never directory scans,
    // pending intent, or a copy of receipt state. Errors must fail closed.
    fun listCommitted(): List<ReceivedFile>
    fun findCommitted(objectId: String): ReceivedFile?

    // Recheck the entire record against the authoritative commit. Open the
    // exact pinned original, verify its actual bytes and digest, and return an
    // owned, read-only regular-file descriptor at offset zero. If verification
    // fails (including on cancellation), retain no descriptor for this caller.
    fun openVerifiedReadOnly(expected: ReceivedFile, signal: CancellationSignal?): ParcelFileDescriptor
}

internal object ReceivedFilesView {
    const val ROOT_ID = "opendrop-inbox"
    const val MAX_FILE_BYTES = 64L * 1024 * 1024
    const val TITLE = "OpenDrop received files"
    const val UNINSTALL_NOTICE = "Files kept only in OpenDrop are removed when you uninstall."

    fun isLowerHex(c: Char): Boolean = c in '0'..'9' || c in 'a'..'f'
    fun isObjectId(id: String): Boolean = id.length == 32 && id.all(::isLowerHex)
    fun canRead(documentId: String, mode: String): Boolean = mode == "r" && isObjectId(documentId)

    /** Equal filenames are distinct. Ambiguous duplicates of one object ID
     * must not create multiple rows or shadow one another. */
    fun rows(parent: String, enumerate: () -> List<ReceivedFile>): List<ReceivedFile> {
        if (parent != ROOT_ID) return emptyList()
        val records = enumerate()
        val counts = records.groupingBy(ReceivedFile::objectId).eachCount()
        return records.filter { counts.getValue(it.objectId) == 1 }
    }

    fun find(documentId: String, lookup: (String) -> ReceivedFile?): ReceivedFile? {
        if (!isObjectId(documentId)) return null
        return lookup(documentId)?.takeIf { it.objectId == documentId }
    }
}
