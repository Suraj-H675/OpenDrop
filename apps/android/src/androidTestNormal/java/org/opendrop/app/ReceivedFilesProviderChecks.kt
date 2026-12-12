package org.opendrop.app

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.os.Build
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.security.MessageDigest

/** Real package/ART, provider and filesystem. Only synthetic local data in CI;
 * seeded journal phases are not simulated consent, network delivery or ACKs. */
internal object ReceivedFilesProviderChecks {
    private const val authority = "org.opendrop.app.received"
    private const val rootId = "opendrop-inbox"
    private val first = "1".repeat(32)
    private val second = "2".repeat(32)
    private val pending = "3".repeat(32)
    private val wrong = "4".repeat(32)
    private val bytes = "OpenDrop verified-object fixture".encodeToByteArray()

    private fun requireCheck(ok: Boolean, name: String) {
        if (!ok) throw AssertionError(name)
    }

    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 255) }

    private fun fixtureRoot(app: Context) = File(app.filesDir, "opendrop-received-v1")

    private fun visible(app: Context): Map<String, String> {
        val id = DocumentsContract.Document.COLUMN_DOCUMENT_ID
        val name = DocumentsContract.Document.COLUMN_DISPLAY_NAME
        val cursor = app.contentResolver.query(
            DocumentsContract.buildChildDocumentsUri(authority, rootId),
            arrayOf(id, name), null, null, null,
        ) ?: throw AssertionError("registered provider returned no child cursor")
        return cursor.use { rows ->
            buildMap {
                while (rows.moveToNext()) requireCheck(put(rows.getString(0), rows.getString(1)) == null,
                    "no duplicate document ID")
            }
        }
    }

    private fun requireNativeCatalog(app: Context, expectedRows: Int) {
        val native = try {
            ReceivedFilesNative.catalogPage(app.filesDir.path, "")
        } catch (problem: FileNotFoundException) {
            val stage = when (problem.message) {
                "catalog-app-root-invalid", "catalog-app-root-unavailable",
                "catalog-object-directory-missing", "catalog-object-directory-unavailable",
                "catalog-journal-path-alias", "catalog-journal-cannot-open",
                "catalog-journal-read-only-error", "catalog-journal-io-error",
                "catalog-journal-database-error", "catalog-journal-metadata-rejected",
                "catalog-committed-row-invalid" -> problem.message
                else -> "native catalog refused storage without a recognized category"
            }
            throw AssertionError(stage)
        }
            ?: throw AssertionError("native app-private catalog returned no result")
        requireCheck(native.size == 5 * expectedRows, "native catalog did not return the expected rows")
    }

    fun prepare(app: Context, checkpoint: (String) -> Unit) {
        checkpoint("new-files-root")
        val dir = fixtureRoot(app)
        requireCheck(!dir.exists(), "fresh fixture inbox is absent")
        checkpoint("empty-native-catalog")
        requireNativeCatalog(app, 0)
        checkpoint("empty-provider-query")
        requireCheck(visible(app).isEmpty() && !dir.exists(), "empty Files browse is read-only")
        checkpoint("create-private-files-fixture")
        val staging = File(dir, "staging")
        val objects = File(dir, "objects")
        requireCheck(dir.mkdir() && staging.mkdir() && objects.mkdir(), "new private fixture layout only")
        for (privateDir in listOf(dir, staging, objects)) Os.chmod(privateDir.path, 0b111000000)
        // Use framework SQLite only to build an inert source fixture. The
        // product JNI links a distinct SQLite: never have both implementations
        // open the same database in this process.
        val fixture = File(dir, "fixture-writer.sqlite")
        requireCheck(fixture.createNewFile(), "new synthetic journal only")
        Os.chmod(fixture.path, 0b110000000)
        SQLiteDatabase.openDatabase(fixture.path, null, SQLiteDatabase.OPEN_READWRITE).use { db ->
            db.execSQL("CREATE TABLE transfers (id TEXT PRIMARY KEY,peer TEXT,manifest TEXT,name TEXT," +
                "bytes INTEGER,sha TEXT,phase TEXT,destination_ref TEXT)")
        }
        val flags = SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.ENABLE_WRITE_AHEAD_LOGGING
        SQLiteDatabase.openDatabase(fixture.path, null, flags).use { db ->
            checkpoint("writer-journal-wal")
            db.rawQuery("PRAGMA journal_mode", null).use { mode ->
                requireCheck(mode.moveToFirst() && mode.getString(0) == "wal",
                    "fixture journal uses WAL")
            }
            val beforeRows = fixture.readBytes()

            fun entry(id: String, actual: ByteArray, expected: ByteArray, phase: String) {
                val obj = File(objects, id)
                requireCheck(obj.createNewFile(), "new synthetic object only")
                Os.chmod(obj.path, 0b110000000)
                FileOutputStream(obj).use { it.write(actual); it.fd.sync() }
                val info = Os.stat(obj.path)
                val local = "android-inbox-v1/" + id + ":" + info.st_dev + ":" + info.st_ino
                db.execSQL("INSERT INTO transfers VALUES (?,?,?,?,?,?,?,?)", arrayOf(
                    id, "a".repeat(64), "b".repeat(64), "same-name.txt", expected.size,
                    sha(expected), phase, local,
                ))
            }
            entry(first, bytes, bytes, "committed")
            entry(second, byteArrayOf(), byteArrayOf(), "committed")
            entry(pending, bytes, bytes, "intent")
            val bad = bytes.copyOf().apply { this[0] = 0 }
            entry(wrong, bad, bytes, "committed")
            checkpoint("snapshot-uncheckpointed-wal")
            val wal = File(dir, "fixture-writer.sqlite-wal")
            requireCheck(fixture.readBytes().contentEquals(beforeRows) && wal.length() > 32,
                "the records are in the WAL, not the main file")
            // This test has one idle writer and no other access to its fixture.
            // Keep the matching DB/WAL pair; never copy a live shared-memory file.
            val journal = File(dir, "journal.sqlite")
            val journalWal = File(dir, "journal.sqlite-wal")
            fixture.copyTo(journal)
            wal.copyTo(journalWal)
            for (file in listOf(journal, journalWal)) Os.chmod(file.path, 0b110000000)
        }
        requireCheck(SQLiteDatabase.deleteDatabase(fixture), "remove the test-only source journal")
        checkVisibleAndReadOnly(app, checkpoint)
    }

    fun checkVisibleAndReadOnly(app: Context, checkpoint: (String) -> Unit) {
        checkpoint("committed-native-catalog")
        requireNativeCatalog(app, 3)
        checkpoint("committed-provider-query")
        val rows = visible(app)
        requireCheck(rows.keys == setOf(first, second, wrong) && rows.values.all { it == "same-name.txt" },
            "only committed rows, duplicate names do not collide")
        val resolver = app.contentResolver
        fun uri(id: String) = DocumentsContract.buildDocumentUri(authority, id)
        fun read(id: String, step: String): ByteArray {
            checkpoint(step)
            val descriptor = resolver.openFileDescriptor(uri(id), "r")
                ?: throw AssertionError("registered provider returned no file descriptor")
            return ParcelFileDescriptor.AutoCloseInputStream(descriptor)
                .use {
                    if (Build.VERSION.SDK_INT >= 30) {
                        val flags = Os.fcntlInt(it.fd, OsConstants.F_GETFL, 0)
                        requireCheck(flags and OsConstants.O_ACCMODE == OsConstants.O_RDONLY,
                            "actual handed-off descriptor is read-only")
                    }
                    it.readBytes()
                }
        }
        fun refused(id: String, mode: String, signal: CancellationSignal? = null): Boolean =
            runCatching { resolver.openFileDescriptor(uri(id), mode, signal)?.use { true } ?: false }
                .getOrDefault(false).not()
        requireCheck(read(first, "open-non-empty-file").contentEquals(bytes) &&
            read(second, "open-empty-file").isEmpty(), "actual exact bytes, including zero bytes")
        checkpoint("refuse-writes-pending-invalid-and-cancelled")
        requireCheck(refused(first, "w") && refused(first, "rw"), "Files rejects write or truncate")
        requireCheck(refused(pending, "r") && refused(wrong, "r"), "hidden intent and wrong bytes cannot open")
        requireCheck(refused("../staging/" + pending, "r"), "non-document ID cannot open")
        requireCheck(refused(first, "r", CancellationSignal().apply { cancel() }), "cancelled open refused")
        requireCheck(read(first, "reread-after-refusals").contentEquals(bytes),
            "refusals did not change exact object")
    }
}
