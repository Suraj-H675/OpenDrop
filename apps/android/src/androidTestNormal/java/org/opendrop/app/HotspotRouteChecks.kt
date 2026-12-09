package org.opendrop.app

import java.net.Inet4Address
import java.net.InetAddress

/** Pure role-selection regressions: synthetic address bytes only. No network, DNS or Android service. */
internal fun checkHotspotRouteInventory() {
    fun ip(subnet: Int, host: Int) =
        InetAddress.getByAddress(byteArrayOf(10, 14, subnet.toByte(), host.toByte())) as Inet4Address
    fun iface(name: String, vararg ips: InetAddress) =
        LocalInterface(name, true, ips.map { LocalAddress(it, if (it is Inet4Address) 24 else 64) })
    fun client(name: String?, vararg ips: InetAddress) = ClientNetworkBinding(name, ips.toSet())
    val primary = ip(1, 7)
    val alias = ip(1, 8)
    val v6 = InetAddress.getByAddress(ByteArray(16).apply { this[0] = 0xfd.toByte(); this[15] = 1 })
    val station = iface("wlan0", primary, alias, v6)
    val apAddress = ip(3, 1)
    val ap = iface("ap0", apAddress)
    val both = listOf(station, ap)
    val chosen = HotspotSelection.Candidate(HotspotRoute("ap0", apAddress, 24))
    val missing = HotspotSelection.Unavailable(NearbyDiagnostic.HotspotInterfaceMissing)
    val ambiguous = HotspotSelection.Unavailable(NearbyDiagnostic.HotspotInterfaceAmbiguous)
    val unknown = HotspotSelection.Unavailable(NearbyDiagnostic.HotspotClientInventoryUnresolved)

    // Owning the interface excludes every sibling IP, regardless of how the OS identified the client.
    for (uplink in listOf(client("wlan0"), client(null, primary), client(null, v6),
        client(null, alias, primary), client("wlan0", primary))) {
        check(selectHotspotRoute(listOf(station), listOf(uplink), null) == missing)
        check(selectHotspotRoute(both, listOf(uplink), null) == chosen)
    }
    // Incomplete or conflicting OS snapshots are not evidence that the remaining AP is isolated.
    for (unresolved in listOf(client(null), client(null, ip(9, 99)), client("wlanGone"),
        client("wlanGone", primary), client("wlan0", apAddress), client(null, primary, apAddress),
        client(null, primary, ip(9, 99)))) {
        check(selectHotspotRoute(both, listOf(unresolved), null) == unknown)
    }
    check(selectHotspotRoute(listOf(station.copy(addresses = station.addresses.take(2)), ap),
        listOf(client(null, v6)), null) == unknown)
    check(selectHotspotRoute(both + iface("eth0", primary), listOf(client(null, primary)), null) == unknown)

    // Noncandidate interfaces still count as address owners, even if only the AP can be offered.
    check(selectHotspotRoute(listOf(ap, iface("eth0", primary)), listOf(client(null, primary)), null) == chosen)
    check(selectHotspotRoute(listOf(ap, iface("eth0", apAddress)), listOf(client("eth0")), null) == ambiguous)
    check(selectHotspotRoute(listOf(ap, iface("swlan0", apAddress)), emptyList(), null) == ambiguous)
    check(selectHotspotRoute(listOf(ap, iface("wlan1", ip(4, 1))), emptyList(), null) == ambiguous)

    val stationClient = listOf(client("wlan0"))
    check(selectHotspotRoute(both, stationClient, ip(3, 50)) == chosen)
    check(selectHotspotRoute(both, stationClient, ip(4, 50)) == missing)
    check(selectHotspotRoute(both, stationClient, apAddress) == missing)
    check(selectHotspotRoute(listOf(ap.copy(physical = false)), emptyList(), null) == missing)
    check(selectHotspotRoute(listOf(ap.copy(addresses = listOf(LocalAddress(apAddress, 31)))), emptyList(), null) == missing)
    // A newly observed client role or changed prefix cannot pass the original candidate comparison.
    check(selectHotspotRoute(both, stationClient + client("ap0"), null) != chosen)
    check(selectHotspotRoute(listOf(ap.copy(addresses = listOf(LocalAddress(apAddress, 23)))), emptyList(), null) != chosen)
}
