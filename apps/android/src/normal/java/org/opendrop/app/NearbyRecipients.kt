package org.opendrop.app

import java.net.Inet4Address

/** Identity of the OS link that produced an anonymous route, never a peer identity. */
internal data class ObservedLan(val networkHandle: Long, val local: Inet4Address, val prefix: Int) {
    fun matches(handle: Long, address: java.net.InetAddress, bits: Int) =
        networkHandle == handle && local == address && prefix == bits

    /** Ordinary selected LAN only. A final .0 or .255 is not a host boundary
     * unless the prefix says so; this is eligibility, not peer authentication. */
    fun permitsPeer(peer: Inet4Address): Boolean {
        if (!NearbyLocalWire.sameLink(local, peer, prefix)) return false
        val hostMask = (1 shl (32 - prefix)) - 1
        fun isHost(address: Inet4Address): Boolean {
            val bits = address.address.fold(0) { acc, byte -> (acc shl 8) or (byte.toInt() and 0xff) }
            return (bits and hostMask) in 1 until hostMask
        }
        return isHost(local) && isHost(peer)
    }
}

/** Main-thread list of routes, not identities. A selection lives only as long
 * as its listener and a continuous series of fresh observations on that link. */
internal class NearbyRecipients {
    class Scan
    class Choice(val candidate: NearbyLocalWire.Candidate, val lan: ObservedLan, val scan: Scan)
    private data class Entry(val choice: Choice, var seen: Long)
    private var scan: Scan? = null
    private val entries = mutableMapOf<NearbyLocalWire.Candidate, Entry>()

    fun start(): Scan {
        stop()
        return Scan().also { scan = it }
    }

    fun stop() {
        scan = null
        entries.clear()
    }

    fun isCurrent(owner: Scan) = scan === owner

    private val freshnessMilliseconds = 12_000L

    private fun fresh(seen: Long, now: Long) =
        seen >= 0 && now >= seen && now - seen <= freshnessMilliseconds

    private fun expire(now: Long) {
        entries.entries.removeAll { !fresh(it.value.seen, now) }
    }

    fun observe(owner: Scan, candidate: NearbyLocalWire.Candidate, lan: ObservedLan, seen: Long, now: Long): Int? {
        if (!isCurrent(owner) || candidate.role != NearbyLocalWire.receiverListener ||
            !fresh(seen, now) || !lan.permitsPeer(candidate.address)) return null
        expire(now)
        val existing = entries[candidate]
        if (existing == null || existing.choice.lan != lan) {
            if (existing == null && entries.size == 16) {
                val oldest = entries.minBy { it.value.seen }
                if (seen < oldest.value.seen) return null
                entries.remove(oldest.key)
            }
            entries[candidate] = Entry(Choice(candidate, lan, owner), seen)
        } else if (seen > existing.seen) {
            existing.seen = seen
        }
        return entries.size
    }

    fun choices(now: Long): List<Choice> {
        expire(now)
        return entries.values.map { it.choice }
    }

    data class Presence(val count: Int, val refreshAfterMillis: Long?)

    fun presence(owner: Scan, now: Long): Presence? {
        if (!isCurrent(owner)) return null
        expire(now)
        val next = entries.values.minOfOrNull { freshnessMilliseconds - (now - it.seen) + 1 }
        return Presence(entries.size, next)
    }

    fun stillVisible(choice: Choice, now: Long): Boolean {
        expire(now)
        return entries[choice.candidate]?.choice === choice
    }
}

/** Main-thread UI count only. A passive expiry wake neither searches nor grants a route. */
internal class NearbyPresenceTicker(
    private val recipients: NearbyRecipients,
    private val clock: () -> Long,
    private val post: (Runnable, Long) -> Boolean,
    private val remove: (Runnable) -> Unit,
    private val publishStarting: () -> Unit,
    private val publish: (Int) -> Unit,
) {
    private var scan: NearbyRecipients.Scan? = null
    private var publishedCount: Int? = null
    private var wake: Runnable? = null
    private var wakesAt = 0L

    fun start(owner: NearbyRecipients.Scan) {
        if (!recipients.isCurrent(owner)) return
        stop()
        scan = owner
        // A retained positive count belongs to the retired scan even if
        // this new scan receives no packets.
        publishStarting()
    }

    fun stop() {
        val old = wake
        wake = null
        scan = null
        publishedCount = null
        old?.let(remove)
    }

    fun resume() {
        if (publishedCount != null) scan?.let(::observed)
    }

    fun observed(owner: NearbyRecipients.Scan) {
        if (scan !== owner) return
        val now = clock()
        val state = recipients.presence(owner, now) ?: return
        if (publishedCount != state.count) {
            publishedCount = state.count
            publish(state.count)
        }
        val delay = state.refreshAfterMillis
        // elapsedRealtime includes sleep, while Handler delay uses uptime.
        // Re-sample after lifecycle resume and at every queued wake.
        val due = if (delay == null || delay > Long.MAX_VALUE - now) null else now + delay
        if (due != null && wake != null && wakesAt <= due) return
        val old = wake
        wake = null
        old?.let(remove)
        if (due == null || delay == null) return
        val next = object : Runnable {
            override fun run() {
                if (wake !== this || scan !== owner) return
                wake = null
                observed(owner)
            }
        }
        wake = next
        wakesAt = due
        if (!post(next, delay)) wake = null
    }
}
