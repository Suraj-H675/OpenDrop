package org.opendrop.app

import java.net.Inet4Address
import java.net.InetAddress

internal data class LocalAddress(val ip: InetAddress, val prefix: Int)
internal data class LocalInterface(val name: String, val physical: Boolean, val addresses: List<LocalAddress>)
internal data class ClientNetworkBinding(val name: String?, val addresses: Set<InetAddress>)
internal data class HotspotRoute(val interfaceName: String, val local: Inet4Address, val prefix: Int)

internal sealed interface HotspotSelection {
    data class Candidate(val route: HotspotRoute) : HotspotSelection
    data class Unavailable(val reason: NearbyDiagnostic) : HotspotSelection
}

/** The manual fallback may bind one candidate, never a known Wi-Fi/Ethernet client
 * interface. Absence of a visible client binding does not attest hotspot ownership.
 */
internal fun selectHotspotRoute(
    interfaces: List<LocalInterface>,
    clients: List<ClientNetworkBinding>,
    peer: InetAddress?,
): HotspotSelection {
    val unknown = HotspotSelection.Unavailable(NearbyDiagnostic.HotspotClientInventoryUnresolved)
    val names = interfaces.map { it.name }.toSet()
    if (names.size != interfaces.size || names.any { it.isBlank() }) return unknown
    // Resolve ownership before filtering by IP family, prefix or interface type.
    // A client identified via one address must veto *all* addresses of that interface.
    val owners = mutableMapOf<InetAddress, MutableSet<String>>()
    for (iface in interfaces) for (entry in iface.addresses) {
        owners.getOrPut(entry.ip) { mutableSetOf() }.add(iface.name)
    }
    val excluded = mutableSetOf<String>()
    for (client in clients) {
        var owner = client.name?.takeUnless { it.isBlank() }
        if (owner != null && owner !in names) return unknown
        for (address in client.addresses) {
            val found = owners[address]?.singleOrNull() ?: return unknown
            if (owner != null && owner != found) return unknown
            owner = found
        }
        excluded += owner ?: return unknown
    }

    val candidates = interfaces.filter { iface ->
        iface.physical && iface.name !in excluded &&
            (iface.name.startsWith("wlan") || iface.name.startsWith("ap") ||
                iface.name.startsWith("swlan") || iface.name.startsWith("tether"))
    }.flatMap { iface ->
        iface.addresses.mapNotNull { (address, prefix) ->
            val local = address as? Inet4Address ?: return@mapNotNull null
            if (local.isSiteLocalAddress && prefix in 16..30 &&
                (peer == null || (peer is Inet4Address && NearbyLocalWire.sameLink(local, peer, prefix)))) {
                HotspotRoute(iface.name, local, prefix)
            } else null
        }
    }.distinct()
    val candidate = candidates.singleOrNull()
        ?: return HotspotSelection.Unavailable(classifyHotspotInterfaceCount(candidates.size))
    // The listener binds by address, not interface name. It must have exactly
    // one owner even when a second owner isn't itself an eligible candidate.
    if (owners[candidate.local]?.size != 1) {
        return HotspotSelection.Unavailable(NearbyDiagnostic.HotspotInterfaceAmbiguous)
    }
    return HotspotSelection.Candidate(candidate)
}
