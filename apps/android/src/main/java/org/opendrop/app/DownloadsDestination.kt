package org.opendrop.app

import android.content.Context
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

/**
 * Scoped Downloads adapter with original-row identity (API 30+). Nothing here grants transfer consent.
 * A successful visibility update is not a durable receipt or permission to
 * ACK. The receive engine must separately journal intent and reconcile an
 * ambiguous provider outcome by exact identity and verified bytes.
 */
internal class DownloadsDestination(
    private val insert: (String, String) -> PendingRow,
) {
    constructor(app: Context) : this({ name, mime -> AndroidDownloadsRow.insert(app, name, mime) })

    internal class DigestMismatch : IllegalStateException("Downloads bytes did not match SHA-256")

    internal class VisibilityUncertain(cause: Throwable? = null) :
        IllegalStateException("Downloads visibility could not be confirmed; do not retry or delete", cause)

    // An identifier for a future local intent, not authority. Never trust an
    // ID alone across provider reset or reuse; reconcile exact identity and bytes.
    internal data class LocalRowLocator(val volume: String, val id: Long)

    internal interface PendingRow {
        val identity: DownloadsReconciler.RowIdentity
        fun writeAndSync(write: (OutputStream) -> Unit)
        fun read(): InputStream
        fun expose(size: Long, digest: ByteArray)
    }

    // Supply a completed local source. This is not a network reader or an offer authorizer.
    fun stage(name: String, mime: String, size: Long, sha256: ByteArray, source: InputStream): VerifiedPending {
        require(name.isNotBlank() && name == name.trim() && !name.startsWith('.') && !name.endsWith('.') &&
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
        return OnceVerifiedPending(row.identity) { row.expose(size, expected) }
    }

    // An in-memory capability, never recreated from the read-only locator
    // or exposed through a public Android component. Consume it before any provider operation:
    // a thrown update can mean visibility changed; never retry or delete.
    internal sealed interface VerifiedPending {
        val identity: DownloadsReconciler.RowIdentity
        val locator: LocalRowLocator get() = identity.locator
        fun exposeAfterJournalIntent()
    }

    private class OnceVerifiedPending(
        override val identity: DownloadsReconciler.RowIdentity,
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
    }
}
