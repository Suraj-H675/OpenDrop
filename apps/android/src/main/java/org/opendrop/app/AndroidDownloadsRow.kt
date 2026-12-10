package org.opendrop.app

import android.content.ContentProviderOperation
import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.ParcelFileDescriptor
import android.provider.MediaStore
import java.io.InputStream
import java.io.OutputStream

/**
 * The temporary display name is local, random and never shown as the intended
 * destination. It distinguishes this insert even if MediaStore resets and an
 * ID is reused for another pending copy of the very same file. No overwrite,
 * delete, or implicit retry. Only the original live lease can request exposure.
 */
@android.annotation.TargetApi(Build.VERSION_CODES.R)
internal class AndroidDownloadsRow private constructor(
    private val app: Context,
    private val provider: DownloadsReconciler.AndroidProvider,
    override val identity: DownloadsReconciler.RowIdentity,
) : DownloadsDestination.PendingRow {
    private val resolver = app.contentResolver
    private val uri = ContentUris.withAppendedId(MediaStore.Downloads.getContentUri(identity.locator.volume),
        identity.locator.id)

    private fun pending(): DownloadsReconciler.Row {
        val row = provider.row(identity.locator)
        check(row != null && row.locator == identity.locator &&
            row.owner == provider.owner && row.path == provider.path &&
            row.generationAdded == identity.generationAdded && row.generationModified >= row.generationAdded &&
            row.name == identity.pendingName && row.mime == identity.mime && row.pending && !row.trashed &&
            provider.version() == identity.providerVersion) { "Original pending Downloads item is unavailable" }
        return row
    }

    override fun writeAndSync(write: (OutputStream) -> Unit) {
        val before = pending()
        // 'wt' can destroy an unrelated replacement during open, even when a
        // subsequent identity check rejects it. Pin a non-truncating fd first.
        val fd = checkNotNull(resolver.openFileDescriptor(uri, "rw"))
        ParcelFileDescriptor.AutoCloseOutputStream(fd).use { out ->
            check(pending() == before && fd.statSize == 0L) { "Downloads staging changed" }
            write(out)
            out.flush()
            out.fd.sync()
        }
    }

    override fun read(): InputStream {
        val before = pending()
        val fd = checkNotNull(resolver.openFileDescriptor(uri, "r"))
        try {
            check(pending() == before) { "Downloads staging changed" }
            return ParcelFileDescriptor.AutoCloseInputStream(fd)
        } catch (failure: Throwable) {
            fd.close()
            throw failure
        }
    }

    override fun expose(size: Long, digest: ByteArray) {
        val original = pending()
        val inspector = DownloadsReconciler(provider)
        check(inspector.observe(identity, size, digest) == DownloadsReconciler.Observation.MATCHED_PENDING &&
            pending() == original) { "Original Downloads item no longer contains the verified bytes" }
        val where = listOf("_id", "volume_name", "generation_added", "generation_modified",
            "owner_package_name", "relative_path", "_display_name", "mime_type", "is_pending", "is_trashed")
            .joinToString(" AND ") { "$it = ?" }
        val args = arrayOf(identity.locator.id.toString(), identity.locator.volume,
            identity.generationAdded.toString(), original.generationModified.toString(),
            provider.owner, provider.path, identity.pendingName, identity.mime, "1", "0")
        try {
            val assertOriginal = ContentProviderOperation.newAssertQuery(uri)
                .withSelection(where, args).withExpectedCount(1).build()
            val noKnownCollision = ContentProviderOperation.newAssertQuery(
                MediaStore.Downloads.getContentUri(identity.locator.volume))
                .withSelection("relative_path = ? AND _display_name = ?", arrayOf(provider.path, identity.name))
                .withExpectedCount(0).build()
            val publish = ContentProviderOperation.newUpdate(uri)
                .withSelection(where, args).withExpectedCount(1)
                .withValue(MediaStore.MediaColumns.DISPLAY_NAME, identity.name)
                .withValue(MediaStore.MediaColumns.IS_PENDING, 0).build()
            resolver.applyBatch(MediaStore.AUTHORITY, arrayListOf(assertOriginal, noKnownCollision, publish))
            // A provider can normalize a name, report an ambiguous result or
            // publish a different entry. None licenses a receipt for this offer.
            if (inspector.observe(identity, size, digest) != DownloadsReconciler.Observation.MATCHED_VISIBLE)
                throw DownloadsDestination.VisibilityUncertain()
        } catch (failure: Exception) {
            throw DownloadsDestination.VisibilityUncertain(failure)
        }
    }

    companion object {
        fun insert(context: Context, name: String, mime: String): AndroidDownloadsRow {
            check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) { "Receiving requires Android 11 or later" }
            val app = context.applicationContext
            val provider = DownloadsReconciler.AndroidProvider(app)
            val version = checkNotNull(provider.version()).also { check(it.isNotBlank()) }
            // Preserve the requested extension for MediaStore's MIME policy. A
            // silently changed name/type is not this lease.
            val staging = PendingDownloadName.create(name)
            val volume = MediaStore.VOLUME_EXTERNAL_PRIMARY
            val collection = MediaStore.Downloads.getContentUri(volume)
            val uri = checkNotNull(app.contentResolver.insert(collection, ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, staging)
                put(MediaStore.MediaColumns.MIME_TYPE, mime)
                put(MediaStore.MediaColumns.RELATIVE_PATH, provider.path)
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }))
            val id = ContentUris.parseId(uri)
            check(id > 0 && uri == ContentUris.withAppendedId(collection, id)) { "Unexpected Downloads identity" }
            val locator = DownloadsDestination.LocalRowLocator(volume, id)
            val row = checkNotNull(provider.row(locator))
            val identity = DownloadsReconciler.RowIdentity(locator, version, row.generationAdded, name, mime, staging)
            return AndroidDownloadsRow(app, provider, identity).also {
                check(row.generationAdded > 0 && it.pending() == row)
            }
        }
    }
}
