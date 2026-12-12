package org.opendrop.app

import android.content.Context
import android.system.Os
import java.io.File
import java.nio.file.Files

/** API capability only, with a library available exclusively to the
 * instrumentation APK. This does not test consent or a receive transaction. */
internal object PrivateInboxMoveTest {
    init {
        System.loadLibrary("android_inbox_storage_fixture")
    }

    @JvmStatic private external fun probe(root: String): Int

    fun verify(app: Context): String {
        require(!app.isDeviceProtectedStorage)
        val root = Files.createTempDirectory(app.filesDir.toPath(), "opendrop-move-fixture-").toFile()
        val result = try {
            Os.chmod(root.path, 0b111000000)
            probe(root.path)
        } finally {
            // Fixed names started absent. No recursive removal and no
            // inspection of any other app directory, document or fixture.
            remove(File(root, "staging/data"))
            remove(File(root, "objects/occupied"))
            remove(File(root, "objects/received"))
            remove(File(root, "staging"))
            remove(File(root, "objects"))
            remove(root)
        }
        return when (result) {
            1 -> "SUPPORTED"
            2 -> "UNAVAILABLE"
            3 -> throw AssertionError("private no-replace move disagreed with the local storage contract")
            else -> throw AssertionError("private move storage fixture could not complete")
        }
    }

    private fun remove(path: File) {
        if (path.exists() && !path.delete()) throw AssertionError("private fixture cleanup failed")
    }
}
