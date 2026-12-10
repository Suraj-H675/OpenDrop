package org.opendrop.app

import android.content.ContentUris
import android.content.Context
import android.os.Bundle
import android.os.Process
import android.provider.MediaStore
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.UUID

// This file is private synthetic instrumentation state, NOT a product transfer journal.
private const val WITNESS = "downloads-restart-instrumentation-v1"
private fun payload(index: Int) = ByteArray(4096 + index) { (it * 17 + index).toByte() }
private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)

// Tell CI which invariant was absent without logging row IDs, paths or content.
private fun captureFailure(app: Context, id: Long, name: String): Nothing {
    val volume = MediaStore.VOLUME_EXTERNAL_PRIMARY
    val uri = ContentUris.withAppendedId(MediaStore.Downloads.getContentUri(volume), id)
    val columns = arrayOf("volume_name", "owner_package_name", "relative_path", "_display_name",
        "mime_type", "is_pending", "is_trashed", "generation_added", "generation_modified")
    val args = Bundle().apply {
        putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_INCLUDE)
        putInt(MediaStore.QUERY_ARG_MATCH_TRASHED, MediaStore.MATCH_INCLUDE)
    }
    val reason = app.contentResolver.query(uri, columns, args, null)?.use { row ->
        if (!row.moveToFirst()) return@use "row absent"
        columns.indices.firstOrNull { row.isNull(it) }?.let { return@use "null " + columns[it] }
        val expected = listOf(volume, app.packageName, "Download/OpenDrop/", name, "text/plain")
        expected.indices.firstOrNull { row.getString(it) != expected[it] }?.let { return@use "wrong " + columns[it] }
        when {
            row.getInt(5) != 1 || row.getInt(6) != 0 -> "pending/trash flags"
            row.getLong(7) <= 0 || row.getLong(8) < row.getLong(7) -> "row generations"
            else -> "provider version, duplicates or transient metadata"
        }
    } ?: "provider unavailable"
    throw AssertionError("pending identity: " + reason)
}

internal fun prepareDownloadsRestart(app: Context) {
    val saved = File(app.filesDir, WITNESS)
    check(!saved.exists())
    val destination = DownloadsDestination(app)
    val inspector = DownloadsReconciler(app)
    // Leave one row pending; expose another with its original in-process capability.
    // The next process must distinguish the two without publishing either.
    val identities = (0..1).map { i ->
        val bytes = payload(i)
        val name = "OpenDrop-Restart-${UUID.randomUUID()}.txt"
        val lease = destination.stage(name, "text/plain", bytes.size.toLong(), hash(bytes), bytes.inputStream())
        val captured = inspector.capture(lease, name, "text/plain")
            ?: captureFailure(app, lease.locator.id, lease.identity.pendingName)
        if (i == 1) lease.exposeAfterJournalIntent()
        captured
    }
    check(identities[0].locator != identities[1].locator)
    // Finish and fsync before the runner force-stops this disposable application.
    saved.outputStream().use { file ->
        DataOutputStream(file).run {
            writeInt(1)
            writeInt(Process.myPid())
            writeLong(Process.getStartElapsedRealtime())
            for (it in identities) {
                writeUTF(it.locator.volume)
                writeLong(it.locator.id)
                writeUTF(it.providerVersion)
                writeLong(it.generationAdded)
                writeUTF(it.name)
                writeUTF(it.mime)
                writeUTF(it.pendingName)
            }
            flush()
        }
        file.fd.sync()
    }
}

internal fun verifyDownloadsRestart(app: Context) {
    val inspector = DownloadsReconciler(app)
    val identities = DataInputStream(File(app.filesDir, WITNESS).inputStream()).use { input ->
        check(input.readInt() == 1)
        val previousPid = input.readInt()
        val previousStart = input.readLong()
        check(Process.myPid() != previousPid || Process.getStartElapsedRealtime() != previousStart)
        List(2) {
            DownloadsReconciler.RowIdentity(
                DownloadsDestination.LocalRowLocator(input.readUTF(), input.readLong()),
                input.readUTF(), input.readLong(), input.readUTF(), input.readUTF(), input.readUTF(),
            )
        }.also { check(input.read() == -1) }
    }
    identities.forEachIndexed { i, identity ->
        val bytes = payload(i)
        val count = bytes.size.toLong()
        val digest = hash(bytes)
        val expected = if (i == 0) DownloadsReconciler.Observation.MATCHED_PENDING
            else DownloadsReconciler.Observation.MATCHED_VISIBLE
        if (inspector.observe(identity, count, digest) != expected)
            throw AssertionError("restart visibility/bytes mismatch for row $i")
        check(inspector.observe(identity.copy(providerVersion = identity.providerVersion + "-wrong"), count, digest) == null)
        check(inspector.observe(identity.copy(generationAdded = identity.generationAdded + 1), count, digest) == null)
        check(inspector.observe(identity.copy(name = "not-the-original.txt"), count, digest) == null)
        check(inspector.observe(identity, count + 1L, digest) == null)
        check(inspector.observe(identity, count, digest.copyOf().apply { this[0] = (this[0].toInt() xor 1).toByte() }) == null)
        // Wrong evidence has no authority to alter visibility or the stored bytes.
        if (inspector.observe(identity, count, digest) != expected)
            throw AssertionError("restart visibility/bytes mismatch for row $i")
    }
}
