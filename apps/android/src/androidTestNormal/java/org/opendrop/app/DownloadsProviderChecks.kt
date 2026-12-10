package org.opendrop.app

import android.content.ContentResolver
import android.content.ContentUris
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.provider.MediaStore
import java.security.MessageDigest
import java.util.UUID

/** Installed normal app and real Android storage provider, with only generated
 * content in a disposable emulator. No Activity, network, peer, or receipt. */
internal fun verifyDownloadsProvider(target: Context) {
    check(Build.VERSION.SDK_INT == 35 && target.packageName == "org.opendrop.app")
    val resolver = target.contentResolver
    val store = DownloadsDestination(resolver)
    val volume = MediaStore.VOLUME_EXTERNAL_PRIMARY
    val downloads = MediaStore.Downloads.getContentUri(volume)
    val name = "OpenDrop-QA-${UUID.randomUUID()}"
    val payload = "Synthetic OpenDrop storage check\n".repeat(512).encodeToByteArray()
    val hash = MessageDigest.getInstance("SHA-256").digest(payload)

    data class Row(val id: Long, val pending: Boolean)
    fun readRow(file: String): Row? {
        val args = Bundle().apply {
            putString(ContentResolver.QUERY_ARG_SQL_SELECTION, "${MediaStore.MediaColumns.DISPLAY_NAME} = ?")
            putStringArray(ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS, arrayOf(file))
            putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_INCLUDE)
        }
        val columns = arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.IS_PENDING,
            MediaStore.MediaColumns.OWNER_PACKAGE_NAME, MediaStore.MediaColumns.RELATIVE_PATH)
        return checkNotNull(resolver.query(downloads, columns, args, null)).use { rows ->
            if (!rows.moveToFirst()) return@use null
            check(rows.getString(2) == target.packageName && rows.getString(3) == "Download/OpenDrop/")
            Row(rows.getLong(0), rows.getInt(1) == 1).also { check(!rows.moveToNext()) }
        }
    }

    val good = "$name-good.txt"
    val bad = "$name-bad.txt"
    check(readRow(good) == null && readRow(bad) == null)
    val verified = store.stage(good, "text/plain", payload.size.toLong(), hash, payload.inputStream())
    val original = checkNotNull(readRow(good))
    check(original.pending && verified.locator.id == original.id && verified.locator.volume == volume)
    // Storage adapter only. There is no simulated transfer consent or remote ACK.
    verified.exposeAfterJournalIntent()
    check(readRow(good) == Row(original.id, false))
    val uri = ContentUris.withAppendedId(downloads, original.id)
    check(checkNotNull(resolver.openInputStream(uri)).use { it.readBytes() }.contentEquals(payload))
    check(runCatching { verified.exposeAfterJournalIntent() }.isFailure)
    check(readRow(good) == Row(original.id, false))
    val wrong = hash.copyOf().apply { this[0] = (this[0].toInt() xor 1).toByte() }
    val rejected = runCatching { store.stage(bad, "text/plain", payload.size.toLong(), wrong, payload.inputStream()) }
    check(rejected.exceptionOrNull() is DownloadsDestination.DigestMismatch)
    val unpublished = checkNotNull(readRow(bad))
    check(unpublished.pending && unpublished.id != original.id)
    val rejectedUri = ContentUris.withAppendedId(downloads, unpublished.id)
    check(checkNotNull(resolver.openInputStream(rejectedUri)).use { it.readBytes() }.contentEquals(payload))
    // Both rows belong to this fresh disposable emulator and disappear with
    // the virtual device. Never teach the production adapter broad deletion.
}
