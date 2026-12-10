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
    val store = DownloadsDestination(target)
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
    check(readRow(good) == null)
    val original = checkNotNull(readRow(verified.identity.pendingName))
    check(original.pending && verified.locator.id == original.id && verified.locator.volume == volume)
    // Storage adapter only. There is no simulated transfer consent or remote ACK.
    verified.exposeAfterJournalIntent()
    check(readRow(good) == Row(original.id, false))
    val uri = ContentUris.withAppendedId(downloads, original.id)
    check(checkNotNull(resolver.openInputStream(uri)).use { it.readBytes() }.contentEquals(payload))
    check(runCatching { verified.exposeAfterJournalIntent() }.isFailure)
    check(readRow(good) == Row(original.id, false))
    // A second staging lease for the same target cannot replace the visible
    // original, silently select "(1)", or publish its own pending row.
    val collision = store.stage(good, "text/plain", payload.size.toLong(), hash, payload.inputStream())
    check(collision.locator != verified.locator)
    check(runCatching { collision.exposeAfterJournalIntent() }.isFailure)
    check(readRow(good) == Row(original.id, false))
    check(readRow(collision.identity.pendingName) == Row(collision.locator.id, true))
    // Real provider mutation between independent readback and publication:
    // change exactly this test-owned pending row (not a user file). No final
    // file, no second attempt, and no removal of the changed item.
    val driftName = "$name-drift.txt"
    val drift = store.stage(driftName, "text/plain", payload.size.toLong(), hash, payload.inputStream())
    val driftUri = ContentUris.withAppendedId(downloads, drift.locator.id)
    checkNotNull(resolver.openOutputStream(driftUri, "wt")).use { it.write("changed".encodeToByteArray()) }
    check(runCatching { drift.exposeAfterJournalIntent() }.isFailure)
    check(readRow(driftName) == null && readRow(drift.identity.pendingName) == Row(drift.locator.id, true))
    check(runCatching { drift.exposeAfterJournalIntent() }.isFailure)
    val wrong = hash.copyOf().apply { this[0] = (this[0].toInt() xor 1).toByte() }
    val rejected = runCatching { store.stage(bad, "text/plain", payload.size.toLong(), wrong, payload.inputStream()) }
    check(rejected.exceptionOrNull() is DownloadsDestination.DigestMismatch)
    check(readRow(bad) == null)
    // Preserve negative evidence: this failed stage is still pending, with
    // its original bytes, not a different file simply absent by final name.
    // Filter only the cryptographically unique synthetic staging prefix.
    val prefix = PendingDownloadName.offerPrefix(bad)
    val args = Bundle().apply {
        putString(ContentResolver.QUERY_ARG_SQL_SELECTION, "_display_name LIKE ? AND owner_package_name = ?")
        putStringArray(ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS, arrayOf("$prefix%", target.packageName))
        putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_INCLUDE)
    }
    val badPending = checkNotNull(resolver.query(downloads, arrayOf("_display_name"), args, null)).use {
        check(it.moveToFirst())
        it.getString(0).also { staging -> check(PendingDownloadName.matches(staging, bad) && !it.moveToNext()) }
    }
    val unpublished = checkNotNull(readRow(badPending))
    check(unpublished.pending && unpublished.id != original.id)
    val rejectedUri = ContentUris.withAppendedId(downloads, unpublished.id)
    check(checkNotNull(resolver.openInputStream(rejectedUri)).use { it.readBytes() }.contentEquals(payload))
}
