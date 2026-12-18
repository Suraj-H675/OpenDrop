package org.opendrop.app

import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.os.Build
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.system.ErrnoException
import android.system.OsConstants
import android.view.WindowManager
import android.widget.TextView
import java.io.InputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** App-owned Android trust, ContentResolver and LAN-route boundary.
 *
 * The ordinary client uses a selected Wi-Fi/Ethernet Network's socket factory.
 * The explicit existing-hotspot fallback binds one private local address, never
 * a known client interface. Neither route changes network configuration or trusts
 * the peer on the strength of its address.
 */
class AndroidGuestBridge internal constructor(
    private val activity: Activity,
    private val shares: List<SharedFile>,
    private val selectedLan: ObservedLan?,
    private val onDiagnostic: (NearbyDiagnostic, Int) -> Unit,
) {
    constructor(
        activity: Activity,
        shares: List<SharedFile>,
        onDiagnostic: (NearbyDiagnostic, Int) -> Unit = { _, _ -> },
    ) : this(activity, shares, null, onDiagnostic)

    private val cancelled = AtomicBoolean(false)
    private val lanOpenInvocations = AtomicInteger(0)
    private val sasDialog = SasDialogOwner<AlertDialog>(SystemClock::elapsedRealtime, 120_000L)
    // JNI compares this exact bridge-owned throwable. A provider exception,
    // even one of the same type or text during a stop, is not this signal.
    private val stoppedSource = java.io.IOException("Foreground source preparation stopped")
    fun ownsSourceStop(cause: Throwable): Boolean = cause === stoppedSource

    private fun requireSourceOwner() {
        if (cancelled.get()) throw stoppedSource
    }

    private val identity = GuestIdentity(activity)
    private val receipts = ProtectedReceiptStore(activity)
    private var activeSocket: Socket? = null
    private var activeParcel: ParcelFileDescriptor? = null
    @Volatile private var activeListener: ServerSocket? = null
    @Volatile private var activeBeacon: NearbyHotspotBeacon? = null
    @Volatile private var connectingSocket: Socket? = null
    @Volatile private var sourceStream: InputStream? = null
    @Volatile private var hotspotSelectionReached = false

    fun isCancelled(): Boolean = cancelled.get()

    fun reachedHotspotSelection(): Boolean = hotspotSelectionReached

    internal fun lanOpenInvocationCount(): Int = lanOpenInvocations.get()

    private fun report(code: NearbyDiagnostic, count: Int = 0) {
        // A diagnostic failure cannot authorize a route, trust or file transfer.
        runCatching { onDiagnostic(code, count) }
    }

    fun installationId(): String = identity.installationId()
    fun publicSpki(): ByteArray = identity.publicSpki()
    fun signP256Sha256(message: ByteArray): ByteArray = identity.signP256Sha256(message)
    fun sealRecovery(id: String, expiresMs: Long, plaintext: ByteArray): Boolean =
        receipts.sealRecovery(id, expiresMs, plaintext)
    fun unsealRecovery(id: String): ByteArray? = receipts.unsealRecovery(id)
    fun clearRecovery(id: String): Boolean = receipts.clearRecovery(id)
    fun latestRecovery(): String? = receipts.latestPending()
    fun pendingRecoveryIds(): List<String> = receipts.pendingIds()

    @Synchronized
    fun openSource(index: Int) {
        check(index in shares.indices) { "Source no longer permitted" }
        requireSourceOwner()
        closeSource()
        sourceStream = ShareSource.openForRead(activity.contentResolver, shares[index])
    }

    fun sourceChunk(max: Int): ByteArray? {
        check(max in 1..32768)
        val source = synchronized(this) {
            requireSourceOwner()
            sourceStream ?: error("No open content URI")
        }
        // Don't hold the lifecycle lock across provider I/O or infer why its read failed.
        val data = ByteArray(max)
        val count = source.read(data)
        check(count != 0) { "Content provider did not make progress" }
        return if (count == -1) null else data.copyOf(count)
    }

    @Synchronized
    fun closeSource() {
        runCatching { sourceStream?.close() }
        sourceStream = null
    }

    private fun numericPrivateIPv4(text: String): Inet4Address {
        val pieces = text.split('.')
        require(pieces.size == 4 && pieces.all { it.isNotEmpty() && it.length <= 3
            && it.all(Char::isDigit) && (it.length == 1 || it[0] != '0') }) {
            "Enter a numeric private IPv4 address; no DNS/WAN"
        }
        val bytes = pieces.map { part ->
            val n = part.toInt()
            require(n in 0..255) { "Invalid IPv4" }
            n
        }
        val localOnly = bytes[0] == 10 ||
            (bytes[0] == 172 && bytes[1] in 16..31) ||
            (bytes[0] == 192 && bytes[1] == 168)
        require(localOnly) { "Public, loopback and WAN routes prohibited" }
        return InetAddress.getByAddress(bytes.map(Int::toByte).toByteArray()) as Inet4Address
    }

    // Keep the original handset-hotspot and unselected endpoint guard.
    private fun privateIPv4(text: String): InetAddress = numericPrivateIPv4(text).also { address ->
        require((address.address[3].toInt() and 0xff) in 1..254) {
            "Public, loopback and WAN routes prohibited"
        }
    }

    private fun reportLanFailure(code: NearbyDiagnostic) {
        if (!cancelled.get()) report(code)
    }

    private fun classifyDirectConnectCause(cause: Throwable): OrdinaryLanConnectCause? =
        when ((cause as? ErrnoException)?.errno) {
            OsConstants.ECONNREFUSED -> OrdinaryLanConnectCause.Refused
            OsConstants.EHOSTUNREACH, OsConstants.ENETUNREACH -> OrdinaryLanConnectCause.Unreachable
            else -> null
        }

    fun openLanSocket(host: String, port: Int): Int {
        // Count entry before any guard or I/O: even a rejected route is not preparation.
        lanOpenInvocations.incrementAndGet()
        check(!cancelled.get()) { "Foreground sender was cancelled" }
        require(port in 1..65535)
        val peer = if (selectedLan == null) privateIPv4(host) else numericPrivateIPv4(host).also {
            require(selectedLan.permitsPeer(it)) {
                reportLanFailure(NearbyDiagnostic.LanRouteUnavailable)
                "Peer is not an eligible host on the originally selected local link"
            }
        }
        val manager = activity.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        // NetworkCapabilities + a real directly-connected route are required.
        // A network whose only private route is a VPN/default gateway cannot
        // be used to accidentally send through cellular or an Internet path.
        val available = manager.allNetworks.filter { network ->
            val capabilities = manager.getNetworkCapabilities(network) ?: return@filter false
            val hasLanTransport = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            val links = manager.getLinkProperties(network) ?: return@filter false
            hasLanTransport && !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                // RouteInfo.hasGateway() is API 29; use the API 21
                // gateway property for every supported Android version.
                // An absent/unspecified gateway is directly connected.
                links.routes.any { route ->
                    route.matches(peer) && !route.isDefaultRoute &&
                        (route.gateway?.isAnyLocalAddress != false)
                }
        }
        require(available.size == 1) {
            reportLanFailure(NearbyDiagnostic.LanRouteUnavailable)
            "No unambiguous Wi-Fi/Ethernet route directly to this peer; cellular fallback disabled"
        }
        closeNetwork()
        val route = available.single()
        val socket = if (selectedLan == null) route.socketFactory.createSocket() else {
            val links = manager.getLinkProperties(route)
            check(links != null &&
                links.linkAddresses.any { selectedLan.matches(route.networkHandle, it.address, it.prefixLength) }
            ) {
                reportLanFailure(NearbyDiagnostic.LanSelectionChanged)
                "The selected nearby device's network changed. Choose a recipient again."
            }
            // Keep the original network uniqueness check above. Now check
            // the most specific visible route of that exact network only.
            val matches = links.routes.filter { it.matches(peer) }.map {
                OrdinaryLanRouteMatch(
                    it.destination.prefixLength,
                    it.`interface`,
                    it.gateway?.isAnyLocalAddress == false,
                    when {
                        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU -> OrdinaryLanRouteKind.LegacyUntyped
                        it.type == RouteInfo.RTN_UNICAST -> OrdinaryLanRouteKind.Unicast
                        else -> OrdinaryLanRouteKind.Unusable
                    },
                )
            }
            openOrdinaryLanSocketOnDirectRoute(links.interfaceName, selectedLan.prefix, matches, {
                reportLanFailure(NearbyDiagnostic.LanRouteUnavailable)
            }) {
                route.socketFactory.createSocket()
            }
        }
        var parcel: ParcelFileDescriptor? = null
        var duplicate: ParcelFileDescriptor? = null
        var handedOff = false
        try {
            synchronized(this) {
                check(!cancelled.get() && connectingSocket == null &&
                    activeSocket == null && activeListener == null)
                connectingSocket = socket
            }
            observeOrdinaryLanConnect(::reportLanFailure, ::classifyDirectConnectCause) {
                socket.connect(InetSocketAddress(peer, port), 8000)
            }
            check(!cancelled.get()) { "Foreground session was cancelled" }
            socket.soTimeout = 250
            // fromSocket may borrow the Socket's fd before API 29. Keep both
            // Java owners alive on success and duplicate for Rust's sole owner.
            val wrapped = ParcelFileDescriptor.fromSocket(socket)
            parcel = wrapped
            val pending = wrapped.dup()
            duplicate = pending
            return synchronized(this) {
                check(!cancelled.get() && connectingSocket === socket)
                // Until these checks pass Java still owns and can close the
                // duplicate. Nothing fallible follows detachment on success.
                val descriptor = pending.detachFd()
                activeSocket = socket
                activeParcel = wrapped
                connectingSocket = null
                handedOff = true
                descriptor
            }
        } finally {
            if (!handedOff) {
                runCatching { duplicate?.close() }
                runCatching { socket.close() }
                runCatching { parcel?.close() }
                synchronized(this) {
                    if (connectingSocket === socket) connectingSocket = null
                }
            }
        }
    }

    private fun inspectHotspotRoute(peer: InetAddress?): HotspotSelection {
        val unresolved = HotspotSelection.Unavailable(NearbyDiagnostic.HotspotClientInventoryUnresolved)
        return try {
            val manager = activity.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val clients = manager.allNetworks.mapNotNull { network ->
                val caps = manager.getNetworkCapabilities(network) ?: return unresolved
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return@mapNotNull null
                val links = manager.getLinkProperties(network) ?: return unresolved
                ClientNetworkBinding(links.interfaceName, links.linkAddresses.map { it.address }.toSet())
            }
            val interfaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: return unresolved
            selectHotspotRoute(interfaces.map { iface ->
                LocalInterface(
                    iface.name.orEmpty(), iface.isUp && !iface.isLoopback && !iface.isVirtual && !iface.isPointToPoint,
                    iface.interfaceAddresses.map { LocalAddress(it.address, it.networkPrefixLength.toInt()) },
                )
            }, clients, peer)
        } catch (_: Exception) {
            HotspotSelection.Unavailable(NearbyDiagnostic.HotspotInterfaceInspectionFailed)
        }
    }

    /** TCP ACCEPTOR, but TLS CLIENT and logical FILE SENDER. Nothing binds
     * until the owner explicitly selects the one-shot hotspot-host action.
     * Never trust the cellular default Network or an AP-dependent NetworkAgent.
     * A concrete interface address, direct subnet and exact peer are mandatory.
     */
    fun acceptHotspotSocket(peerText: String, port: Int): Int {
        check(!cancelled.get()) { "Foreground sender was cancelled" }
        require(port in 1..65535)
        // Only the explicit new nearby UI may use the special `auto`
        // candidate; it still requires same-link peer validation, strict
        // RPK TLS and mandatory human SAS. Legacy diagnostic exact-address
        // operation retains the more restrictive source check.
        val automaticPeer = peerText == "auto"
        val peer = if (automaticPeer) null else privateIPv4(peerText)
        // A downstream hotspot may not have its own Android Network. This
        // fallback rules out ordinary clients; a remaining address is only a
        // candidate on the hotspot the user says is already running.
        hotspotSelectionReached = true
        val selected = when (val result = inspectHotspotRoute(peer)) {
            is HotspotSelection.Candidate -> result
            is HotspotSelection.Unavailable -> {
                report(result.reason)
                error(result.reason.label)
            }
        }
        val (_, local, localPrefix) = selected.route
        report(NearbyDiagnostic.HotspotInterfaceSelected)
        // Do not listen on a wildcard or choose a different address on failure.
        val listener = ServerSocket()
        try {
            listener.reuseAddress = false
            try { listener.bind(InetSocketAddress(local, port), 1) }
            catch (error: Exception) {
                report(NearbyDiagnostic.HotspotTcpBindFailed)
                throw error
            }
            report(NearbyDiagnostic.HotspotTcpBound)
            listener.soTimeout = 250
            check(!cancelled.get()) { "Foreground session cancelled" }
            synchronized(this) {
                check(activeListener == null && activeSocket == null && !cancelled.get())
                activeListener = listener
            }
            // Direct the beacon only through this candidate local address.
            if (automaticPeer) {
                val beacon = NearbyHotspotBeacon(local, localPrefix, port) { code, count ->
                    report(code, count)
                    // A failed discovery sender must not silently leave an
                    // apparently healthy TCP wait running to its deadline.
                    if (code.terminalFailure) runCatching { listener.close() }
                }
                synchronized(this) {
                    check(!cancelled.get())
                    activeBeacon = beacon
                }
                beacon.start()
            }
            val end = SystemClock.elapsedRealtime() + 120_000L
            var accepted: Socket? = null
            while (!cancelled.get() && SystemClock.elapsedRealtime() < end) {
                accepted = try { listener.accept() }
                catch (_: SocketTimeoutException) { continue }
                break
            }
            if (accepted == null) {
                report(if (cancelled.get()) NearbyDiagnostic.HotspotCancelled
                    else NearbyDiagnostic.HotspotWaitExpired)
                error("Owner foreground hotspot listener timed out/cancelled")
            }
            val incomingSocket = accepted
            return handOffPendingHotspotSocket(
                incomingSocket,
                qualify = {
                    val actualPeer = incomingSocket.inetAddress as? java.net.Inet4Address
                    if (cancelled.get() || incomingSocket.localAddress != local ||
                        actualPeer == null ||
                        !(if (peer == null) NearbyLocalWire.sameLink(local, actualPeer, localPrefix)
                          else actualPeer == peer)) {
                        report(NearbyDiagnostic.HotspotPeerRejected)
                        error("Unexpected source or destination; guest rejected before TLS")
                    }
                    // A local address can move to another interface or become a
                    // client during the wait. Reconcile roles before passing the fd.
                    if (inspectHotspotRoute(peer) != selected) {
                        report(NearbyDiagnostic.HotspotPeerRejected)
                        error("Local fallback route changed")
                    }
                    report(NearbyDiagnostic.HotspotTcpAccepted)
                    incomingSocket.soTimeout = 250
                },
                wrap = { ParcelFileDescriptor.fromSocket(it) },
                duplicate = { it.dup() },
            ) { wrapped, pending ->
                synchronized(this) {
                    check(!cancelled.get() && activeListener === listener &&
                        activeSocket == null && activeParcel == null && connectingSocket == null)
                    // Like the ordinary path, keep the duplicate Java-owned
                    // until the exact socket can be handed to the native worker.
                    val descriptor = pending.detachFd()
                    activeSocket = incomingSocket
                    activeParcel = wrapped
                    descriptor
                }
            }
        } finally {
            runCatching { activeBeacon?.close() }
            activeBeacon = null
            synchronized(this) { if (activeListener === listener) activeListener = null }
            runCatching { listener.close() }
        }
    }

    @Synchronized
    private fun closeNetwork() {
        runCatching { connectingSocket?.close() }
        runCatching { activeSocket?.close() }
        runCatching { activeParcel?.close() }
        activeSocket = null
        activeParcel = null
    }

    private fun deviceAvailableForSas(): Boolean {
        val keyguard = activity.getSystemService(KeyguardManager::class.java) ?: return false
        val power = activity.getSystemService(PowerManager::class.java) ?: return false
        return power.isInteractive && !keyguard.isDeviceLocked && !keyguard.isKeyguardLocked
    }

    /** Synchronous JNI callback on the native worker. Only the exact main-thread
     * dialog of this bridge can record an affirmative sender gesture. */
    fun confirmSas(code: String, fingerprint: String): Boolean {
        if (Looper.myLooper() === Looper.getMainLooper() || cancelled.get() ||
            code.length != 11 || fingerprint.length != 64
        ) return false
        val owner = activity as? ShareIngressActivity ?: return false
        val action = sasDialog.begin() ?: return false
        // This reference is accessed exclusively inside main-thread runnables.
        var dialog: AlertDialog? = null
        try {
            owner.runOnUiThread {
                if (!sasDialog.pending(action) || !owner.ownsGuestSas(this) || !deviceAvailableForSas()) {
                    sasDialog.decline(action)
                    return@runOnUiThread
                }
                val details = TextView(owner).apply {
                    text = "Compare the code with the receiving device.\n\n" +
                        code + "\n\nPeer key:\n" + fingerprint +
                        "\n\nChoose Codes match ONLY when both humans confirm."
                    textSize = 17f
                    setPadding(24, 16, 24, 16)
                    setTextIsSelectable(true)
                }
                val candidate = AlertDialog.Builder(owner)
                    .setTitle("Verify guest device")
                    .setView(details)
                    .setPositiveButton("Codes match") { shown, _ ->
                        if (shown !is AlertDialog || !shown.isShowing) return@setPositiveButton
                        val decor = shown.window?.decorView ?: return@setPositiveButton
                        // The dialog, not the Activity window behind it, owns focus.
                        if (decor.isAttachedToWindow && decor.hasWindowFocus() &&
                            owner.ownsGuestSas(this) && deviceAvailableForSas()
                        ) {
                            sasDialog.match(action, shown)
                        }
                    }
                    .setNegativeButton("Codes differ") { _, _ -> sasDialog.decline(action) }
                    .create()
                if (!sasDialog.bind(action, candidate)) return@runOnUiThread
                dialog = candidate
                candidate.setOnDismissListener { sasDialog.decline(action) }
                try {
                    if (sasDialog.pending(action)) candidate.show()
                } catch (_: WindowManager.BadTokenException) {
                    sasDialog.decline(action)
                }
            }
            while (sasDialog.pending(action) && !cancelled.get()) {
                if (action.awaitSlice()) break
            }
            return deviceAvailableForSas() && sasDialog.take(action) && !cancelled.get()
        } finally {
            sasDialog.finish(action)
            owner.runOnUiThread { dialog?.dismiss() }
        }
    }

    internal fun retireSas() = sasDialog.retire()

    fun cancel() {
        val wasStopped = cancelled.getAndSet(true)
        retireSas()
        // Native I/O may own a duplicated descriptor. Revoke only this bridge's worker.
        try {
            GuestNative.cancelFor(this)
        } catch (_: LinkageError) {
            // Loading the engine may already have failed. Still close the Java resources.
        }
        if (!wasStopped && hotspotSelectionReached && activeListener != null) {
            report(NearbyDiagnostic.HotspotCancelled)
        }
        // Close the blocking acceptor BEFORE waiting on the monitor. A
        // stalled connect/source reader cannot delay cancellation of it.
        runCatching { activeListener?.close() }
        runCatching { activeBeacon?.close() }
        runCatching { connectingSocket?.close() }
        runCatching { activeSocket?.close() }
        synchronized(this) {
            closeNetwork()
            closeSource()
        }
    }
}
