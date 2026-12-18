package org.opendrop.app

import java.io.Closeable

/**
 * Keep the accepted hotspot socket and both returned Java handles until the
 * original bridge's guarded handoff. A denied handoff closes each acquired
 * owner once; a failed close is not proof of disposal and is never retried.
 *
 * commit must perform all fallible guards before detaching and only publish
 * the Java owners after detach, as on the existing ordinary LAN path.
 */
internal inline fun <S : Closeable, D : Closeable> handOffPendingHotspotSocket(
    socket: S,
    qualify: (S) -> Unit,
    wrap: (S) -> D,
    duplicate: (D) -> D,
    commit: (D, D) -> Int,
): Int {
    var parcel: D? = null
    var pending: D? = null
    try {
        qualify(socket)
        val wrapped = wrap(socket)
        parcel = wrapped
        val candidate = duplicate(wrapped)
        pending = candidate
        return commit(wrapped, candidate)
    } catch (failure: Throwable) {
        closeAfterHotspotRefusal(pending, failure)
        closeAfterHotspotRefusal(socket, failure)
        closeAfterHotspotRefusal(parcel, failure)
        throw failure
    }
}

internal fun closeAfterHotspotRefusal(owned: Closeable?, failure: Throwable) {
    try {
        owned?.close()
    } catch (unconfirmed: Throwable) {
        if (unconfirmed !== failure) failure.addSuppressed(unconfirmed)
    }
}
