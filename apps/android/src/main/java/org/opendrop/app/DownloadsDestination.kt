package org.opendrop.app

import android.content.ContentResolver
import android.content.ContentUris
import android.content.ContentValues
import android.os.Build
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.provider.MediaStore
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

/**
 * Scoped Downloads adapter (API 29+). Nothing here grants transfer consent.
 * A successful visibility update is not a durable receipt or permission to
 * ACK. The receive engine must separately journal intent and reconcile an
 * ambiguous provider outcome by exact identity and verified bytes.
 */
internal class DownloadsDestination(
    private val insert: (String, String) -> PendingRow,
) {
    constructor(resolver: ContentResolver) : this({ name, mime -> insertRow(resolver, name, mime) })

    internal class DigestMismatch : IllegalStateException("Downloads bytes did not match SHA-256")

    internal class VisibilityUncertain(cause: Throwable? = null) :
        IllegalStateException("Downloads visibility could not be confirmed; do not retry or delete", cause)

    // An identifier for a future local intent, not authority. Never trust an
    // ID alone across provider reset or reuse; reconcile exact identity and bytes.
    internal data class LocalRowLocator(val volume: String, val id: Long)

    internal interface PendingRow {
        val locator: LocalRowLocator
        fun writeAndSync(write: (OutputStream) -> Unit)
        fun read(): InputStream
        fun expose()
    }

    // Supply a completed local source. This is not a network reader or an offer authorizer.
    fun stage(name: String, mime: String, size: Long, sha256: ByteArray, source: InputStream): VerifiedPending {
        require(name.isNotBlank() && name == name.trim() && !name.startsWith('.') &&
            name.toByteArray(Charsets.UTF_8).size <= 255 &&
            name.none { it in "/\\:*?\"<>|" || Character.isISOControl(it) }) { "Unsafe file name" }
        require(mime.length <= 127 && concreteMime.matches(mime)) { "Invalid MIME type" }
        require(size in 0..(64L * 1024 * 1024) && sha256.size == 32) { "Invalid expected bytes or SHA-256" }
        val expected = sha256.copyOf()
        val row = insert(name, mime)
        row.writeAndSync { out -> copyExact(source, size) { buffer, count -> out.write(buffer, 0, count) } }
        val digest = MessageDigest.getInstance("SHA-256")
        row.read().use { bytes ->
            copyExact(bytes, size) { buffer, count -> digest.update(buffer, 0, count) }
        }
        if (!MessageDigest.isEqual(expected, digest.digest())) throw DigestMismatch()
        return OnceVerifiedPending(row.locator) { row.expose() }
    }

    // An in-memory capability, never recreated from the read-only locator
    // or exposed through a public Android component. Consume it before any provider operation:
    // a thrown update can mean visibility changed; never retry or delete.
    internal sealed interface VerifiedPending {
        val locator: LocalRowLocator
        fun exposeAfterJournalIntent()
    }

    private class OnceVerifiedPending(
        override val locator: LocalRowLocator,
        private val expose: () -> Unit,
    ) : VerifiedPending {
        private var used = false

        @Synchronized
        override fun exposeAfterJournalIntent() {
            check(!used) { "Downloads visibility already attempted" }
            used = true
            expose()
        }
    }

    companion object {
        private val concreteMime = Regex("[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*")

        private fun copyExact(input: InputStream, wanted: Long, consume: (ByteArray, Int) -> Unit) {
            val buffer = ByteArray(8192)
            var remaining = wanted
            while (remaining > 0) {
                val n = input.read(buffer, 0, minOf(remaining, buffer.size.toLong()).toInt())
                check(n > 0) { "Downloads length did not match expected bytes" }
                consume(buffer, n)
                remaining -= n
            }
            check(input.read() == -1) { "Downloads length did not match expected bytes" }
        }

        private fun insertRow(resolver: ContentResolver, name: String, mime: String): PendingRow {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                throw UnsupportedOperationException("Requires scoped MediaStore downloads")
            }
            val path = "${Environment.DIRECTORY_DOWNLOADS}/OpenDrop/"
            val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
            val uri = resolver.insert(collection, ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                put(MediaStore.MediaColumns.MIME_TYPE, mime)
                put(MediaStore.MediaColumns.RELATIVE_PATH, path)
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }) ?: error("Android refused to create a pending Downloads item")
            val id = ContentUris.parseId(uri)
            check(id > 0 && uri == ContentUris.withAppendedId(collection, id)) { "Unexpected Downloads item identity" }
            return object : PendingRow {
                override val locator = LocalRowLocator(MediaStore.VOLUME_EXTERNAL_PRIMARY, id)

                private fun checkPending() {
                    val columns = arrayOf(MediaStore.MediaColumns.IS_PENDING,
                        MediaStore.MediaColumns.DISPLAY_NAME, MediaStore.MediaColumns.RELATIVE_PATH,
                        MediaStore.MediaColumns.MIME_TYPE)
                    val matches = resolver.query(uri, columns, null, null, null)?.use { row ->
                        row.moveToFirst() && row.getInt(0) == 1 && row.getString(1) == name &&
                            row.getString(2) == path && row.getString(3) == mime && !row.moveToNext()
                    }
                    check(matches == true) { "Downloads pending item no longer matches the destination" }
                }

                override fun writeAndSync(write: (OutputStream) -> Unit) {
                    checkPending()
                    val fd = resolver.openFileDescriptor(uri, "wt") ?: error("Pending Downloads item unavailable")
                    ParcelFileDescriptor.AutoCloseOutputStream(fd).use { out ->
                        write(out)
                        out.flush()
                        out.fd.sync()
                    }
                }

                override fun read(): InputStream {
                    checkPending()
                    val fd = resolver.openFileDescriptor(uri, "r") ?: error("Pending Downloads item unavailable")
                    return ParcelFileDescriptor.AutoCloseInputStream(fd)
                }

                override fun expose() {
                    checkPending()
                    val values = ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }
                    val changed = try {
                        resolver.update(uri, values, "${MediaStore.MediaColumns.IS_PENDING} = ?", arrayOf("1"))
                    } catch (failure: Exception) {
                        throw VisibilityUncertain(failure)
                    }
                    if (changed != 1) throw VisibilityUncertain()
                }
            }
        }
    }
}
