package org.opendrop.app

import java.security.MessageDigest
import java.util.UUID

/** The opaque pending name identifies this insertion AND commits to the
 * intended final name. Neither user-supplied filenames nor stale row IDs
 * can be treated as staging references. Never displayed to a recipient. */
internal object PendingDownloadName {
    fun offerPrefix(finalName: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(finalName.toByteArray(Charsets.UTF_8))
        return "OpenDrop-pending-" + digest.joinToString("") { "%02x".format(it.toInt() and 255) } + "-"
    }

    fun create(finalName: String): String {
        val extension = finalName.substringAfterLast('.', "")
            .takeIf { it.matches(Regex("[A-Za-z0-9]{1,16}")) }
        return offerPrefix(finalName) + UUID.randomUUID() + if (extension == null) "" else ".$extension"
    }

    fun matches(staging: String, finalName: String): Boolean {
        val prefix = offerPrefix(finalName)
        if (!staging.startsWith(prefix)) return false
        val suffix = staging.substring(prefix.length)
        return suffix.matches(Regex("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?:\\.[A-Za-z0-9]{1,16})?"))
    }
}
