package org.opendrop.app

import android.content.ContentResolver
import android.content.ContentUris
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import java.io.InputStream
import java.security.MessageDigest

/**
 * Read-only observations for a trusted, local receive journal. Persist the
 * capture from the original pending lease, never synthesize it at restart.
 * A match is not publication, an ACK, or authority to write/delete a row.
 */
internal class DownloadsReconciler(private val provider: Provider) {
    constructor(context: Context) : this(AndroidProvider(context))

    internal data class RowIdentity(
        val locator: DownloadsDestination.LocalRowLocator,
        val providerVersion: String,
        val generationAdded: Long,
        val name: String,
        val mime: String,
        val pendingName: String,
    )

    internal enum class Observation { MATCHED_PENDING, MATCHED_VISIBLE }

    internal data class Row(
        val locator: DownloadsDestination.LocalRowLocator,
        val generationAdded: Long,
        val generationModified: Long,
        val owner: String,
        val path: String,
        val name: String,
        val mime: String,
        val pending: Boolean,
        val trashed: Boolean,
        val indexedSize: Long?,
    )

    internal interface Provider {
        val supported: Boolean
        val owner: String
        val path: String
        fun version(): String?
        fun row(locator: DownloadsDestination.LocalRowLocator): Row?
        fun open(locator: DownloadsDestination.LocalRowLocator): InputStream?
    }

    private fun valid(locator: DownloadsDestination.LocalRowLocator) =
        locator.volume == MediaStore.VOLUME_EXTERNAL_PRIMARY && locator.id > 0

    private fun matches(row: Row, locator: DownloadsDestination.LocalRowLocator, name: String, mime: String) =
        row.locator == locator && row.owner == provider.owner && provider.owner.isNotBlank() &&
            row.path == provider.path && row.name == name && row.mime == mime && !row.trashed &&
            row.generationAdded > 0 && row.generationModified >= row.generationAdded

    /**
     * Capture the row observed for the live staging lease, not proof of a user's
     * consent. The private staging name and first generation come from the
     * original insert, never from the row that happens to occupy the ID now.
     */
    fun capture(lease: DownloadsDestination.VerifiedPending, name: String, mime: String): RowIdentity? {
        val id = lease.identity
        if (!provider.supported || !valid(id.locator) || id.name != name || id.mime != mime ||
            !PendingDownloadName.matches(id.pendingName, name)) return null
        return observeSafely {
            val row = provider.row(id.locator) ?: return@observeSafely null
            id.takeIf { row.pending && matches(row, id.locator, id.pendingName, mime) &&
                row.generationAdded == id.generationAdded && provider.version() == id.providerVersion }
        }
    }

    fun observe(identity: RowIdentity, bytes: Long, sha256: ByteArray): Observation? {
        if (!provider.supported || !valid(identity.locator) || identity.providerVersion.isBlank() ||
            identity.name.isBlank() || !PendingDownloadName.matches(identity.pendingName, identity.name) || identity.mime.isBlank() ||
            bytes !in 0..(64L * 1024 * 1024) || sha256.size != 32) return null
        val expected = sha256.copyOf()
        return observeSafely {
            val locator = identity.locator
            if (provider.version() != identity.providerVersion) return@observeSafely null
            val before = provider.row(locator) ?: return@observeSafely null
            val expectedName = if (before.pending) identity.pendingName else identity.name
            if (!matches(before, locator, expectedName, identity.mime) ||
                before.generationAdded != identity.generationAdded ||
                // MediaStore indexes file length on publication. A pending
                // item may have no indexed size; never infer its byte length.
                (!before.pending && before.indexedSize != bytes) ||
                provider.version() != identity.providerVersion) return@observeSafely null
            val actual = provider.open(locator)?.use { hashExact(it, bytes) } ?: return@observeSafely null
            // Re-read full row, including pending/trash state and modified generation.
            if (!MessageDigest.isEqual(actual, expected) || provider.row(locator) != before ||
                provider.version() != identity.providerVersion) return@observeSafely null
            if (before.pending) Observation.MATCHED_PENDING else Observation.MATCHED_VISIBLE
        }
    }

    private inline fun <T> observeSafely(block: () -> T?): T? = try {
        block()
    } catch (_: Exception) {
        // Unsupported/inaccessible/missing/racing provider is not evidence.
        null
    }

    private fun hashExact(input: InputStream, bytes: Long): ByteArray? {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        var left = bytes
        while (left > 0) {
            val count = input.read(buffer, 0, minOf(left, buffer.size.toLong()).toInt())
            if (count <= 0) return null
            digest.update(buffer, 0, count)
            left -= count
        }
        return if (input.read() == -1) digest.digest() else null
    }

    internal class AndroidProvider(context: Context) : Provider {
        private val app = context.applicationContext
        private val resolver = app.contentResolver
        override val supported: Boolean get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
        override val owner: String get() = app.packageName
        override val path: String get() = "${Environment.DIRECTORY_DOWNLOADS}/OpenDrop/"

        override fun version(): String? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
            return MediaStore.getVersion(app, MediaStore.VOLUME_EXTERNAL_PRIMARY)
        }

        private fun uri(locator: DownloadsDestination.LocalRowLocator): Uri? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R ||
                locator.volume != MediaStore.VOLUME_EXTERNAL_PRIMARY || locator.id <= 0) return null
            return ContentUris.withAppendedId(MediaStore.Downloads.getContentUri(locator.volume), locator.id)
        }

        override fun row(locator: DownloadsDestination.LocalRowLocator): Row? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
            val uri = uri(locator) ?: return null
            val columns = arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.VOLUME_NAME,
                MediaStore.MediaColumns.GENERATION_ADDED, MediaStore.MediaColumns.GENERATION_MODIFIED,
                MediaStore.MediaColumns.OWNER_PACKAGE_NAME, MediaStore.MediaColumns.RELATIVE_PATH,
                MediaStore.MediaColumns.DISPLAY_NAME, MediaStore.MediaColumns.MIME_TYPE,
                MediaStore.MediaColumns.IS_PENDING, MediaStore.MediaColumns.IS_TRASHED, MediaStore.MediaColumns.SIZE)
            val args = Bundle().apply {
                putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_INCLUDE)
                putInt(MediaStore.QUERY_ARG_MATCH_TRASHED, MediaStore.MATCH_INCLUDE)
            }
            return resolver.query(uri, columns, args, null)?.use { cursor ->
                if (!cursor.moveToFirst() || (0 until columns.lastIndex).any { cursor.isNull(it) }) return@use null
                val pending = cursor.getInt(8)
                val trashed = cursor.getInt(9)
                if (pending !in 0..1 || trashed !in 0..1) return@use null
                val row = Row(DownloadsDestination.LocalRowLocator(cursor.getString(1), cursor.getLong(0)),
                    cursor.getLong(2), cursor.getLong(3), cursor.getString(4), cursor.getString(5),
                    cursor.getString(6), cursor.getString(7), pending == 1, trashed == 1,
                    if (cursor.isNull(10)) null else cursor.getLong(10))
                if (cursor.moveToNext()) null else row
            }
        }

        override fun open(locator: DownloadsDestination.LocalRowLocator): InputStream? =
            uri(locator)?.let(resolver::openInputStream)
    }
}
