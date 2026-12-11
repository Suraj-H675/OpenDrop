package org.opendrop.app

import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import java.io.FileNotFoundException

/** Manifest entry for the native-backed read-only Android Files view. Access
 * to the app-private storage root never comes from a caller or document URI. */
internal class AndroidAppReceivedFilesProvider : ReceivedFilesProvider() {
    override val catalog: ReceivedFilesCatalog
        get() {
            val app = context ?: throw inboxUnavailable()
            if (app.isDeviceProtectedStorage) throw inboxUnavailable()
            return AndroidReceivedFilesCatalog(app.filesDir.path)
        }
}

/** The existing normal native library is the only production backing. */
internal object ReceivedFilesNative {
    init { System.loadLibrary("opendrop_android_guest") }

    @JvmStatic external fun catalogPage(root: String, cursor: String): Array<String>?
    @JvmStatic external fun catalogFind(root: String, objectId: String): Array<String>?
    @JvmStatic external fun openVerified(
        root: String,
        objectId: String,
        exactName: String,
        expectedBytes: Long,
        sha256: String,
        cancellation: CancellationSignal?,
    ): Int
}

private class AndroidReceivedFilesCatalog(private val root: String) : ReceivedFilesCatalog {
    override fun listCommitted(): List<ReceivedFile> = NativeInboxRecords.list { cursor ->
        nativeCall { ReceivedFilesNative.catalogPage(root, cursor) }
    }

    override fun findCommitted(objectId: String): ReceivedFile? = NativeInboxRecords.find(objectId) {
        nativeCall { ReceivedFilesNative.catalogFind(root, objectId) }
    }

    override fun openVerifiedReadOnly(
        expected: ReceivedFile,
        signal: CancellationSignal?,
    ): ParcelFileDescriptor {
        signal?.throwIfCanceled()
        val raw = nativeCall {
            ReceivedFilesNative.openVerified(root, expected.objectId, expected.offerName,
                expected.sizeBytes, expected.sha256, signal)
        }
        if (raw < 0) {
            signal?.throwIfCanceled()
            throw inboxUnavailable()
        }
        // Adopt immediately. Cancellation after a native success must not
        // leak the FD or return it to a caller who has stopped waiting.
        val descriptor = ParcelFileDescriptor.adoptFd(raw)
        var handedOff = false
        try {
            signal?.throwIfCanceled()
            handedOff = true
            return descriptor
        } finally {
            if (!handedOff) runCatching { descriptor.close() }
        }
    }

    private inline fun <T> nativeCall(action: () -> T): T = try {
        action()
    } catch (_: LinkageError) {
        throw inboxUnavailable()
    } catch (_: FileNotFoundException) {
        throw inboxUnavailable()
    }
}

private fun inboxUnavailable() = FileNotFoundException("OpenDrop received files are unavailable")

/** Strict projection decoding. Transfer cursors are internal and are never
 * returned to the Android Files client. The same filename may occur twice;
 * the same object ID or cursor may not. */
internal object NativeInboxRecords {
    const val PAGE_SIZE = 64
    const val MAX_FILES = 4096
    private const val FIELDS = 5

    fun list(fetch: (String) -> Array<out String?>?): List<ReceivedFile> {
        val files = mutableListOf<ReceivedFile>()
        val ids = mutableSetOf<String>()
        var cursor = ""
        while (true) {
            val page = checked(fetch(cursor), PAGE_SIZE)
            if (page.size / FIELDS > MAX_FILES - files.size) {
                throw FileNotFoundException("OpenDrop has too many received files to list safely")
            }
            for (i in page.indices step FIELDS) {
                val current = field(page, i)
                if (!ReceivedFilesView.isObjectId(current) || current <= cursor) throw inboxUnavailable()
                val file = fileAt(page, i)
                if (!ids.add(file.objectId)) throw inboxUnavailable()
                files.add(file)
                cursor = current
            }
            if (page.size < PAGE_SIZE * FIELDS) return files
            // A full final page may have exactly MAX_FILES; the next request
            // may return empty but cannot expose a partial over-limit listing.
        }
    }

    fun find(objectId: String, fetch: () -> Array<out String?>?): ReceivedFile? {
        if (!ReceivedFilesView.isObjectId(objectId)) return null
        val row = checked(fetch(), 1)
        if (row.isEmpty()) return null
        if (!ReceivedFilesView.isObjectId(field(row, 0))) throw inboxUnavailable()
        return fileAt(row, 0).also { if (it.objectId != objectId) throw inboxUnavailable() }
    }

    private fun checked(result: Array<out String?>?, limit: Int): Array<out String?> =
        result?.takeIf { it.size <= limit * FIELDS && it.size % FIELDS == 0 }
            ?: throw inboxUnavailable()

    private fun field(values: Array<out String?>, i: Int): String = values[i] ?: throw inboxUnavailable()

    private fun fileAt(values: Array<out String?>, i: Int): ReceivedFile {
        val encoded = field(values, i + 3)
        val bytes = encoded.toLongOrNull()?.takeIf { it.toString() == encoded } ?: throw inboxUnavailable()
        return try {
            ReceivedFile(field(values, i + 1), field(values, i + 2), bytes, field(values, i + 4))
        } catch (_: IllegalArgumentException) {
            throw inboxUnavailable()
        }
    }
}
