package org.opendrop.app

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.MessageDigest

/**
 * Installed test APK witness for the file-move / journal-intent boundary.
 *
 * A separate app-UID fixture uses real framework SQLite and the Rust no-replace
 * move primitive. After the existing hosted force-stop, a test-only transaction
 * resolves only verified fixture data. Normal native Files is the independent
 * observer. This is not the dormant receiver's journal implementation, a
 * power-loss test, consent, peer admission, a transfer, or a receipt.
 */
internal object PrivateInboxRestartTest {
    private const val rootName = "opendrop-ci-journal-restart-v1"
    private const val inboxName = "opendrop-received-v1"
    private const val expectedName = "restart-fixture.bin"
    private const val privateDirectory = 0b111000000
    private const val privateFile = 0b110000000
    private const val permissionMask = 0xfff
    private val peer = "a".repeat(64)
    private val manifest = "b".repeat(64)
    private val payload = "restart fixture content".encodeToByteArray()
    private val wrongPayload = payload.copyOf().apply { this[0] = 0 }
    private val digest = sha(payload)
    private val unmoved = "1".repeat(32)
    private val mismatch = "2".repeat(32)
    private val exact = "3".repeat(32)
    private val ids = listOf(unmoved, mismatch, exact)

    init {
        System.loadLibrary("android_inbox_storage_fixture")
    }

    @JvmStatic private external fun moveAndSync(root: String): Int
    @JvmStatic private external fun qualifyNativeJournal(root: String, fresh: Boolean): Int

    private class Layout(app: Context) {
        val root = File(app.filesDir, rootName)
        val inbox = File(root, inboxName)
        val staging = File(inbox, "staging")
        val objects = File(inbox, "objects")
        val journal = File(inbox, "journal.sqlite")
        val native = File(root, "opendrop-ci-native-inbox-v1")
        val directories = listOf(root, inbox, staging, objects)
    }

    private data class ObjectWitness(val device: Long, val inode: Long, val hash: String) {
        fun reference(id: String) = "android-inbox-v1/$id:$device:$inode"
    }

    private data class IntentRow(val id: String, val phase: String, val reference: String)
    private data class NativeJournalIdentity(val device: Long, val journal: Long, val writer: Long)


    private fun requireCheck(ok: Boolean, name: String) {
        if (!ok) throw AssertionError(name)
    }

    private fun sha(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 255) }

    fun prepare(app: Context) {
        requireCheck(!app.isDeviceProtectedStorage, "fixture requires credential-protected files")
        val layout = Layout(app)
        for (dir in layout.directories) {
            requireCheck(dir.mkdir(), "fresh dedicated fixture directory required")
            Os.chmod(dir.path, privateDirectory)
            checkOwnedDirectory(dir)
        }

        val rustJournal = checkNative(layout, fresh = true)
        val staged = ids.associateWith { id ->
            val source = File(layout.staging, id)
            requireCheck(source.createNewFile(), "new fixture stage required")
            Os.chmod(source.path, privateFile)
            FileOutputStream(source).use {
                it.write(if (id == mismatch) wrongPayload else payload)
                it.fd.sync()
            }
            observe(source, makeDurable = false)
        }
        syncDirectory(layout.staging)
        syncDirectory(layout.inbox)
        syncDirectory(layout.root)
        syncDirectory(app.filesDir, checkMode = false)
        requireCheck(layout.journal.createNewFile(), "new fixture journal required")
        Os.chmod(layout.journal.path, privateFile)

        openJournal(layout).use { db ->
            transaction(db) {
                db.execSQL("CREATE TABLE transfers (id TEXT PRIMARY KEY, peer TEXT, manifest TEXT, " +
                    "name TEXT, bytes INTEGER, sha TEXT, phase TEXT, destination_ref TEXT)")
                db.execSQL("CREATE TABLE fixture_writer (pid INTEGER NOT NULL, started INTEGER NOT NULL, " +
                    "native_device INTEGER NOT NULL, native_journal INTEGER NOT NULL, native_writer INTEGER NOT NULL)")
                db.execSQL("INSERT INTO fixture_writer VALUES (?,?,?,?,?)", arrayOf(
                    Process.myPid(), Process.getStartElapsedRealtime(), rustJournal.device,
                    rustJournal.journal, rustJournal.writer,
                ))
                for (id in ids) {
                    db.execSQL("INSERT INTO transfers VALUES (?,?,?,?,?,?,?,?)", arrayOf(
                        id, peer, manifest, expectedName, payload.size, digest, "intent",
                        staged.getValue(id).reference(id),
                    ))
                }
            }
            requireCheck(rows(db) == ids.map { IntentRow(it, "intent", staged.getValue(it).reference(it)) },
                "durable intents bind the staged inodes")
        }
        syncDirectory(layout.inbox)
        requireCheck(moveAndSync(layout.root.path) == 1, "native no-replace fixture move failed")
        checkMovedFixture(layout, staged)

        // The existing hosted harness force-stops the installed app after
        // this phase completes. No journal transition has been attempted.
        requireCheck(ReceivedFilesNative.catalogPage(layout.root.path, "")?.isEmpty() == true,
            "moved but uncommitted fixture objects must not be visible")
    }

    fun restart(app: Context) {
        val layout = Layout(app)
        requireCheck(!app.isDeviceProtectedStorage, "fixture requires credential-protected files")
        layout.directories.forEach { checkOwnedDirectory(it) }
        val before = fixtureWitnesses(layout)
        requireCheck(ReceivedFilesNative.catalogPage(layout.root.path, "")?.isEmpty() == true,
            "uncommitted objects remain hidden in the new process")

        val rustJournal = checkNative(layout, fresh = false)
        openJournal(layout).use { db ->
            db.rawQuery("SELECT pid,started,native_device,native_journal,native_writer FROM fixture_writer",
                null).use {
                requireCheck(it.moveToFirst() && it.getInt(0) != Process.myPid() &&
                    it.getLong(1) < Process.getStartElapsedRealtime(),
                    "fixture recovery did not start in a distinct Android process")
                requireCheck(NativeJournalIdentity(it.getLong(2), it.getLong(3), it.getLong(4)) == rustJournal &&
                    !it.moveToNext(), "native journal and writer lease did not reopen the same inodes")
            }
            requireCheck(rows(db) == ids.map { IntentRow(it, "intent", before.getValue(it).reference(it)) },
                "original exact intent rows were not retained")
            requireCheck(settleFixture(db, layout) == 1, "exactly one eligible intent must settle")
        }
        val settled = ids.map { IntentRow(it, if (it == exact) "committed" else "intent",
            before.getValue(it).reference(it)) }
        openJournal(layout).use { db ->
            requireCheck(rows(db) == settled, "only exact local readback can become fixture committed")
            requireCheck(settleFixture(db, layout) == 0 && rows(db) == settled,
                "repeated local check is idempotent")
        }
        checkMovedFixture(layout, before)

        // Do not overlap framework SQLite with the product's bundled SQLite
        // on the same DB in one process. The writer is closed at this point.
        val projected = arrayOf(exact, exact, expectedName, payload.size.toString(), digest)
        requireCheck(ReceivedFilesNative.catalogPage(layout.root.path, "")?.contentEquals(projected) == true,
            "normal Files must project only the verified committed fixture")
        val fd = ReceivedFilesNative.openVerified(layout.root.path, exact, expectedName,
            payload.size.toLong(), digest, null)
        requireCheck(fd >= 0, "normal Files must reopen the verified object")
        ParcelFileDescriptor.AutoCloseInputStream(ParcelFileDescriptor.adoptFd(fd)).use { input ->
            val stat = Os.fstat(input.fd)
            val flags = Os.fcntlInt(input.fd, OsConstants.F_GETFL, 0)
            requireCheck(flags and OsConstants.O_ACCMODE == OsConstants.O_RDONLY &&
                stat.st_dev == before.getValue(exact).device && stat.st_ino == before.getValue(exact).inode &&
                input.readBytes().contentEquals(payload), "normal readback must be exact and read-only")
        }
    }

    private fun checkNative(layout: Layout, fresh: Boolean): NativeJournalIdentity {
        if (fresh) {
            requireCheck(layout.native.mkdir(), "fresh separate native journal root required")
            Os.chmod(layout.native.path, privateDirectory)
        }
        checkOwnedDirectory(layout.native)
        requireCheck(qualifyNativeJournal(layout.native.path, fresh) == 1,
            "Rust writer/lease qualification did not complete")
        val inbox = File(layout.native, inboxName)
        checkOwnedDirectory(inbox)
        val journal = File(inbox, "journal.sqlite")
        val writer = File(inbox, "writer.lock")
        val file = Os.lstat(journal.path)
        val lock = Os.lstat(writer.path)
        requireCheck(file.st_dev == lock.st_dev && listOf(file, lock).all {
            OsConstants.S_ISREG(it.st_mode) && it.st_uid == Process.myUid() &&
                it.st_nlink == 1L && it.st_mode and permissionMask == privateFile
        }, "native journal or writer lease lost its app-owned identity")
        // Native writer and catalog are already closed before this plain read.
        val header = ByteArray(20)
        RandomAccessFile(journal, "r").use { it.readFully(header) }
        requireCheck(header[18] == 2.toByte() && header[19] == 2.toByte(),
            "native journal is not persisted in SQLite WAL mode")
        return NativeJournalIdentity(file.st_dev, file.st_ino, lock.st_ino)
    }

    private fun settleFixture(db: SQLiteDatabase, layout: Layout): Int = transaction(db) {
        var changes = 0
        for (row in rows(db)) {
            if (row.phase != "intent" || lstat(File(layout.staging, row.id)) != null) continue
            val path = File(layout.objects, row.id)
            if (lstat(path) == null) continue
            val observed = observe(path, makeDurable = true)
            if (observed.reference(row.id) != row.reference || observed.hash != digest) continue
            syncDirectory(layout.objects)
            syncDirectory(layout.staging)
            db.compileStatement("UPDATE transfers SET phase='committed' WHERE id=? AND peer=? AND " +
                "manifest=? AND name=? AND bytes=? AND sha=? AND phase='intent' AND destination_ref=?")
                .use { update ->
                    update.bindString(1, row.id)
                    update.bindString(2, peer)
                    update.bindString(3, manifest)
                    update.bindString(4, expectedName)
                    update.bindLong(5, payload.size.toLong())
                    update.bindString(6, digest)
                    update.bindString(7, row.reference)
                    val updated = update.executeUpdateDelete()
                    requireCheck(updated == 1, "exact fixture row changed during settlement")
                    changes += updated
                }
        }
        changes
    }

    private fun checkMovedFixture(layout: Layout, expected: Map<String, ObjectWitness>) {
        requireCheck(fixtureWitnesses(layout) == expected,
            "fixture movement or settlement changed an original inode or bytes")
    }

    private fun fixtureWitnesses(layout: Layout): Map<String, ObjectWitness> {
        requireCheck(layout.staging.list()?.toSet() == setOf(unmoved) &&
            layout.objects.list()?.toSet() == setOf(mismatch, exact),
            "exact staged and published object counts must remain unchanged")
        return ids.associateWith { id ->
            observe(File(if (id == unmoved) layout.staging else layout.objects, id),
                makeDurable = false).also {
                requireCheck(it.hash == if (id == mismatch) sha(wrongPayload) else digest,
                    "fixture bytes changed before local reconciliation")
            }
        }
    }

    private fun rows(db: SQLiteDatabase): List<IntentRow> =
        db.rawQuery("SELECT id,peer,manifest,name,bytes,sha,phase,destination_ref FROM transfers ORDER BY id",
            null).use { cursor ->
            buildList {
                while (cursor.moveToNext()) {
                    val id = cursor.getString(0)
                    val phase = cursor.getString(6)
                    requireCheck(id in ids && cursor.getString(1) == peer && cursor.getString(2) == manifest &&
                        cursor.getString(3) == expectedName && cursor.getLong(4) == payload.size.toLong() &&
                        cursor.getString(5) == digest && phase in setOf("intent", "committed"),
                        "fixture journal fields differ")
                    add(IntentRow(id, phase, cursor.getString(7)))
                }
            }
        }

    private fun openJournal(layout: Layout): SQLiteDatabase {
        val stat = Os.lstat(layout.journal.path)
        requireCheck(stat.st_uid == Process.myUid() && OsConstants.S_ISREG(stat.st_mode) &&
            stat.st_mode and permissionMask == privateFile && stat.st_nlink == 1L,
            "fixture journal is not an owned private file")
        requireCheck(Build.VERSION.SDK_INT >= 28, "hosted fixture requires configurable SQLite sync")
        val params = SQLiteDatabase.OpenParams.Builder()
            .setOpenFlags(SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.ENABLE_WRITE_AHEAD_LOGGING)
            .setSynchronousMode("FULL")
            .build()
        val db = SQLiteDatabase.openDatabase(layout.journal, params)
        try {
            db.rawQuery("PRAGMA synchronous", null).use {
                requireCheck(it.moveToFirst() && it.getInt(0) == 2, "fixture requires FULL journal sync")
            }
            db.rawQuery("PRAGMA journal_mode", null).use {
                requireCheck(it.moveToFirst() && it.getString(0) == "wal", "fixture requires WAL")
            }
            return db
        } catch (error: Throwable) {
            db.close()
            throw error
        }
    }

    private inline fun <T> transaction(db: SQLiteDatabase, block: () -> T): T {
        db.beginTransactionNonExclusive()
        try {
            return block().also { db.setTransactionSuccessful() }
        } finally {
            db.endTransaction()
        }
    }

    private fun lstat(path: File): StructStat? = try {
        Os.lstat(path.path)
    } catch (error: ErrnoException) {
        if (error.errno == OsConstants.ENOENT) null else throw error
    }

    private fun checkOwnedDirectory(path: File) {
        val info = Os.lstat(path.path)
        requireCheck(info.st_uid == Process.myUid() && OsConstants.S_ISDIR(info.st_mode) &&
            info.st_mode and permissionMask == privateDirectory, "fixture directory is not owned and private")
    }

    private fun syncDirectory(path: File, checkMode: Boolean = true) {
        if (checkMode) checkOwnedDirectory(path)
        val named = Os.lstat(path.path)
        val fd = Os.open(path.path, OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or
            OsConstants.O_CLOEXEC, 0)
        try {
            val opened = Os.fstat(fd)
            requireCheck(OsConstants.S_ISDIR(opened.st_mode) && opened.st_uid == Process.myUid() &&
                opened.st_dev == named.st_dev && opened.st_ino == named.st_ino,
                "fixture directory changed before sync")
            Os.fsync(fd)
        } finally {
            Os.close(fd)
        }
    }

    private fun observe(path: File, makeDurable: Boolean): ObjectWitness {
        val fd = Os.open(path.path, OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC, 0)
        try {
            val before = Os.fstat(fd)
            requireCheck(before.st_uid == Process.myUid() && OsConstants.S_ISREG(before.st_mode) &&
                before.st_mode and permissionMask == privateFile && before.st_nlink == 1L &&
                before.st_size == payload.size.toLong(), "fixture object is not the expected owned file")
            val bytes = ByteArray(payload.size)
            var used = 0
            while (used < bytes.size) {
                val size = Os.read(fd, bytes, used, bytes.size - used)
                requireCheck(size > 0, "fixture object unexpectedly ended")
                used += size
            }
            requireCheck(Os.read(fd, ByteArray(1), 0, 1) == 0, "fixture object grew during readback")
            val after = Os.fstat(fd)
            requireCheck(before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
                before.st_size == after.st_size && before.st_mtim == after.st_mtim &&
                before.st_ctim == after.st_ctim, "fixture object changed during readback")
            if (makeDurable) Os.fsync(fd)
            return ObjectWitness(after.st_dev, after.st_ino, sha(bytes))
        } finally {
            Os.close(fd)
        }
    }
}
