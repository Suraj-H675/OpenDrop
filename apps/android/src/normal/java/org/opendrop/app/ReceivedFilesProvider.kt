package org.opendrop.app

import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.FileNotFoundException

/** Presentation only. Register a concrete subclass once the durable catalog
 * exists across process restarts. The normal manifest must require
 * android.permission.MANAGE_DOCUMENTS and scoped URI grants. */
internal abstract class ReceivedFilesProvider : DocumentsProvider() {
    protected abstract val catalog: ReceivedFilesCatalog

    override fun onCreate(): Boolean = true

    override fun queryRoots(projection: Array<out String>?): Cursor =
        MatrixCursor(projection ?: ROOT_COLUMNS).apply {
            newRow().add(Root.COLUMN_ROOT_ID, ReceivedFilesView.ROOT_ID)
                .add(Root.COLUMN_DOCUMENT_ID, ReceivedFilesView.ROOT_ID)
                .add(Root.COLUMN_TITLE, ReceivedFilesView.TITLE)
                .add(Root.COLUMN_SUMMARY, ReceivedFilesView.UNINSTALL_NOTICE)
                .add(Root.COLUMN_FLAGS, Root.FLAG_LOCAL_ONLY)
        }

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor {
        val found = if (documentId == ReceivedFilesView.ROOT_ID) null else committed(documentId)
        return MatrixCursor(projection ?: DOCUMENT_COLUMNS).apply {
            if (found != null) addFile(found)
            else newRow().add(Document.COLUMN_DOCUMENT_ID, ReceivedFilesView.ROOT_ID)
                .add(Document.COLUMN_DISPLAY_NAME, ReceivedFilesView.TITLE)
                .add(Document.COLUMN_MIME_TYPE, Document.MIME_TYPE_DIR)
                .add(Document.COLUMN_FLAGS, Document.FLAG_DIR_BLOCKS_OPEN_DOCUMENT_TREE)
        }
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        if (parentDocumentId != ReceivedFilesView.ROOT_ID) throw unavailable()
        val rows = ReceivedFilesView.rows(parentDocumentId, catalog::listCommitted)
        return MatrixCursor(projection ?: DOCUMENT_COLUMNS).apply {
            rows.forEach { addFile(it) }
        }
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?,
    ): ParcelFileDescriptor {
        if (!ReceivedFilesView.canRead(documentId, mode)) throw unavailable()
        signal?.throwIfCanceled()
        val expected = committed(documentId)
        val descriptor = catalog.openVerifiedReadOnly(expected, signal)
        var handedOff = false
        try {
            // Prevent an erroneous catalog adapter from giving Files a write
            // grant or a stream that cannot represent the verified local file.
            val fd = descriptor.fileDescriptor
            val status = Os.fstat(fd)
            if (Os.fcntlInt(fd, OsConstants.F_GETFL, 0) and OsConstants.O_ACCMODE != OsConstants.O_RDONLY ||
                !OsConstants.S_ISREG(status.st_mode) || status.st_size != expected.sizeBytes ||
                Os.lseek(fd, 0, OsConstants.SEEK_CUR) != 0L
            ) throw unavailable()
            signal?.throwIfCanceled()
            handedOff = true
            return descriptor
        } catch (_: ErrnoException) {
            throw unavailable()
        } finally {
            if (!handedOff) runCatching { descriptor.close() }
        }
    }

    private fun find(documentId: String): ReceivedFile? =
        ReceivedFilesView.find(documentId, catalog::findCommitted)

    private fun committed(documentId: String): ReceivedFile = find(documentId) ?: throw unavailable()

    private fun MatrixCursor.addFile(file: ReceivedFile) {
        newRow().add(Document.COLUMN_DOCUMENT_ID, file.objectId)
            .add(Document.COLUMN_DISPLAY_NAME, file.offerName)
            .add(Document.COLUMN_SIZE, file.sizeBytes)
            // No content sniff, thumbnail, automatic launch or writable flags.
            .add(Document.COLUMN_MIME_TYPE, "application/octet-stream")
            .add(Document.COLUMN_FLAGS, 0)
    }

    private fun unavailable() = FileNotFoundException("OpenDrop received file unavailable")

    private companion object {
        val ROOT_COLUMNS = arrayOf(
            Root.COLUMN_ROOT_ID, Root.COLUMN_DOCUMENT_ID, Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY, Root.COLUMN_FLAGS,
        )
        val DOCUMENT_COLUMNS = arrayOf(
            Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_SIZE, Document.COLUMN_MIME_TYPE, Document.COLUMN_FLAGS,
        )
    }
}
