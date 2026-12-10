package org.opendrop.app

import java.net.Inet4Address

/** Identity of the OS link that produced an anonymous route, never a peer identity. */
internal data class ObservedLan(val networkHandle: Long, val local: Inet4Address, val prefix: Int) {
    fun matches(handle: Long, address: java.net.InetAddress, bits: Int) =
        networkHandle == handle && local == address && prefix == bits
}

/** Main-thread list of routes, not identities. A selection lives only as long
 * as its listener and a continuous series of fresh observations on that link. */
internal class NearbyRecipients {
    class Scan
    class Choice(val candidate: NearbyLocalWire.Candidate, val lan: ObservedLan)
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

    private fun fresh(seen: Long, now: Long) =
        seen >= 0 && now >= seen && now - seen <= 12_000L

    private fun expire(now: Long) {
        entries.entries.removeAll { !fresh(it.value.seen, now) }
    }

    fun observe(owner: Scan, candidate: NearbyLocalWire.Candidate, lan: ObservedLan, seen: Long, now: Long): Int? {
        if (!isCurrent(owner) || candidate.role != NearbyLocalWire.receiverListener ||
            !fresh(seen, now)) return null
        expire(now)
        val existing = entries[candidate]
        if (existing == null || existing.choice.lan != lan) {
            if (existing == null && entries.size == 16) {
                val oldest = entries.minBy { it.value.seen }
                if (seen < oldest.value.seen) return null
                entries.remove(oldest.key)
            }
            entries[candidate] = Entry(Choice(candidate, lan), seen)
        } else if (seen > existing.seen) {
            existing.seen = seen
        }
        return entries.size
    }

    fun choices(now: Long): List<Choice> {
        expire(now)
        return entries.values.map { it.choice }
    }

    fun stillVisible(choice: Choice, now: Long): Boolean {
        expire(now)
        return entries[choice.candidate]?.choice === choice
    }
}
