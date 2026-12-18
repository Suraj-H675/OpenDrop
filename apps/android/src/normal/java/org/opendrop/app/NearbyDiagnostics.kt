package org.opendrop.app

import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException

/** Fixed, privacy-safe observations of actual nearby operations. No addresses,
 * identity material, filenames, peer-controlled strings or exception text.
 * A state is emitted only after the corresponding operation completes/fails.
 */
enum class NearbyDiagnostic(val label: String, val terminalFailure: Boolean = false) {
    LanPreparationFailed("This phone couldn’t start the share. No connection was attempted for this file.", true),
    LanRouteUnavailable("No single direct Wi-Fi or Ethernet connection to this device.", true),
    LanSelectionChanged("The selected device’s original local connection couldn’t be verified.", true),
    LanConnectTimedOut("Couldn’t connect to the nearby device in time. Check that it’s still receiving.", true),
    LanConnectFailed("Couldn’t connect to the nearby device. Check that it’s still receiving.", true),
    LanConnectRefused("The connection was refused. Check that the nearby device is still receiving.", true),
    LanConnectUnreachable("This phone couldn’t reach the nearby device on the selected local connection.", true),
    HotspotInterfaceSelected("One candidate local address found; checking listener"),
    HotspotInterfaceMissing("No eligible local address for the hotspot fallback", true),
    HotspotInterfaceAmbiguous("Hotspot fallback unavailable: local address or interface is ambiguous", true),
    HotspotClientInventoryUnresolved("Could not identify all Wi-Fi/Ethernet client interfaces; not listening", true),
    HotspotInterfaceInspectionFailed("Could not inspect the local interfaces for hotspot sharing", true),
    HotspotTcpBound("Hotspot TCP listener bound; starting discovery beacon"),
    HotspotTcpBindFailed("Hotspot TCP listener could not bind", true),
    HotspotBeaconBound("Hotspot discovery UDP socket bound"),
    HotspotBeaconBindFailed("Hotspot discovery UDP socket could not bind", true),
    HotspotBeaconSent("Hotspot discovery UDP advertisement sent"),
    HotspotBeaconSendFailed("Hotspot discovery UDP advertisement could not be sent", true),
    HotspotTcpAccepted("Local connection received; verifying the peer"),
    HotspotPeerRejected("Hotspot connection rejected: source or route changed", true),
    HotspotWaitExpired("Hotspot wait expired without a permitted TCP peer", true),
    HotspotCancelled("Hotspot wait cancelled; no transfer authorized", true),
    PreNetworkFailed("Transfer preparation failed before hotspot listener selection", true),
}

/** Give a preparation-stage reason only for the private send JNI's generic
 * failure when this exact file did not enter the ordinary LAN bridge. */
internal fun ordinaryLanPreparationFeedback(
    nativeReply: String?,
    lanOpenCountBefore: Int,
    lanOpenCountAfter: Int,
    ownerCancelled: Boolean,
): NearbyDiagnostic? = NearbyDiagnostic.LanPreparationFailed.takeIf {
    !ownerCancelled && lanOpenCountBefore == lanOpenCountAfter &&
        nativeReply?.substringBefore(':') == "ERROR"
}

internal enum class OrdinaryLanRouteKind { Unicast, Unusable, LegacyUntyped }

/** One app-visible IPv4 route already matched against the exact selected peer. */
internal data class OrdinaryLanRouteMatch(
    val prefix: Int,
    val interfaceName: String?,
    val hasGateway: Boolean,
    val kind: OrdinaryLanRouteKind,
)

/** Qualify the most specific visible match before opening the original
 * Network's socket. This is an app-visible preflight, not kernel reachability. */
internal inline fun <T> openOrdinaryLanSocketOnDirectRoute(
    selectedInterface: String?,
    selectedPrefix: Int,
    matches: List<OrdinaryLanRouteMatch>,
    unavailable: () -> Unit,
    open: () -> T,
): T {
    val bestPrefix = matches.maxOfOrNull { it.prefix }
    val best = bestPrefix?.let { prefix -> matches.singleOrNull { it.prefix == prefix } }
    val qualified = !selectedInterface.isNullOrBlank() && selectedPrefix in 16..30 &&
        best != null && best.prefix in 1..32 && best.interfaceName == selectedInterface &&
        !best.hasGateway && when (best.kind) {
            OrdinaryLanRouteKind.Unicast -> true
            OrdinaryLanRouteKind.Unusable -> false
            // Before API 33 there is no public route type. Require the
            // original on-link address prefix, never an untyped override.
            OrdinaryLanRouteKind.LegacyUntyped -> best.prefix == selectedPrefix
        }
    require(qualified) {
        unavailable()
        "No uniquely visible direct route on the originally selected local link"
    }
    return open()
}

internal enum class OrdinaryLanConnectCause { Refused, Unreachable }

/** Report only connection failures from this exact blocking connect call.
 * Keep the original exception, cleanup, and attempt ownership at the caller. */
internal inline fun observeOrdinaryLanConnect(
    reportFailure: (NearbyDiagnostic) -> Unit,
    classifyDirectCause: (Throwable) -> OrdinaryLanConnectCause? = { null },
    connect: () -> Unit,
) {
    try {
        connect()
    } catch (failure: IOException) {
        val reason = when (failure) {
            is SocketTimeoutException -> NearbyDiagnostic.LanConnectTimedOut
            is NoRouteToHostException -> NearbyDiagnostic.LanConnectUnreachable
            // Android can wrap different native errors in the same ConnectException.
            // Only its immediate typed cause can refine this otherwise generic result.
            is ConnectException -> {
                val directCause = runCatching { failure.cause?.let(classifyDirectCause) }.getOrNull()
                when (directCause) {
                    OrdinaryLanConnectCause.Refused -> NearbyDiagnostic.LanConnectRefused
                    OrdinaryLanConnectCause.Unreachable -> NearbyDiagnostic.LanConnectUnreachable
                    null -> NearbyDiagnostic.LanConnectFailed
                }
            }
            else -> NearbyDiagnostic.LanConnectFailed
        }
        runCatching { reportFailure(reason) }
        throw failure
    }
}

/** A terminal result survives delayed ordinary-LAN discovery callbacks and
 * asynchronous main-thread message dispatch until the next explicit attempt.
 * This owns UI text only; it never authorizes a connection or file transfer.
 */
internal fun classifyHotspotInterfaceCount(count: Int): NearbyDiagnostic {
    require(count >= 0)
    return when (count) {
        0 -> NearbyDiagnostic.HotspotInterfaceMissing
        1 -> NearbyDiagnostic.HotspotInterfaceSelected
        else -> NearbyDiagnostic.HotspotInterfaceAmbiguous
    }
}

internal fun classifyBeaconException(bound: Boolean): NearbyDiagnostic =
    if (bound) NearbyDiagnostic.HotspotBeaconSendFailed
    else NearbyDiagnostic.HotspotBeaconBindFailed

internal class NearbyStatusPolicy {
    private var last = ""
    private var terminal = false
    private var discovery = ""

    private var owner: Any? = null
    private var stopping = false
    private var stopMessageShown = false
    private var nativeFinal = false
    private var confirmedFiles = 0
    private var observedLanFailureRequiringFreshSearch = false
    private var singleFileNeedsFreshSearch = false
    private var observedHotspotBeaconSubmission = false
    private var observedHotspotWaitExpiry = false

    // A later failed lookup cannot undo an authenticated delivery. Retain the
    // prior warning only while explicitly checking that exact ID in this Activity.
    private data class CleanupWarning(val id: String, val summary: String)
    private var cleanupWarning: CleanupWarning? = null
    private var recoveringId: String? = null

    @JvmOverloads @Synchronized fun resetForOwnerAttempt(recoveryId: String? = null): Any {
        recoveringId = recoveryId
        if (cleanupWarning?.id != recoveryId) cleanupWarning = null
        last = ""
        terminal = false
        stopping = false
        stopMessageShown = false
        nativeFinal = false
        confirmedFiles = 0
        observedLanFailureRequiringFreshSearch = false
        singleFileNeedsFreshSearch = false
        observedHotspotBeaconSubmission = false
        observedHotspotWaitExpiry = false
        return Any().also { owner = it }
    }

    @Synchronized fun retire(token: Any) {
        if (token === owner) owner = null
    }

    @Synchronized fun acceptForOwner(token: Any, message: String, terminalEvent: Boolean): Boolean =
        token === owner && accept(message, terminalEvent)

    @Synchronized fun acceptDiagnosticForOwner(token: Any, code: NearbyDiagnostic, message: String): Boolean {
        if (!acceptForOwner(token, message, code.terminalFailure)) return false
        if (code == NearbyDiagnostic.HotspotBeaconSent) observedHotspotBeaconSubmission = true
        if (code == NearbyDiagnostic.HotspotWaitExpired) observedHotspotWaitExpiry = true
        observedLanFailureRequiringFreshSearch = when (code) {
            // The original observed Network can no longer authorize this selection.
            NearbyDiagnostic.LanSelectionChanged,
            NearbyDiagnostic.LanConnectTimedOut, NearbyDiagnostic.LanConnectFailed,
            NearbyDiagnostic.LanConnectRefused, NearbyDiagnostic.LanConnectUnreachable -> true
            else -> false
        }
        return true
    }

    /** A retry affordance only, not permission to re-send a file or recover a receipt. */
    @Synchronized fun needsFreshSearchAfter(token: Any): Boolean =
        token === owner && singleFileNeedsFreshSearch && !stopping

    /** Discovery can restart without a new transfer or permission to replace its result. */
    @Synchronized fun setDiscovery(message: String) {
        discovery = message
    }

    @Synchronized fun currentDiscovery(): String = discovery

    @Synchronized fun requestStop(): Boolean {
        if (owner == null || nativeFinal || stopping) return false
        stopping = true
        if (terminal) return false
        stopMessageShown = true
        last = "Stopping this share. If delivery is uncertain, use Recover rather than resending."
        terminal = true // keep discovery from reporting over the outstanding native result
        return true
    }

    /** Only the active call's authenticated outcome can settle a provisional stop.
     * Return true only to continue an explicitly selected multi-file share. */
    @Synchronized fun recordResult(
        token: Any, result: GuestReceiptResult, position: Int, total: Int,
    ): Boolean {
        if (token !== owner || nativeFinal) return false
        when (result) {
            is GuestReceiptResult.Confirmed -> {
                if (!result.recovered) confirmedFiles = position
                val more = position < total
                val proceed = more && result.cleanupConfirmed && !stopping
                last = if (result.recovered) "Delivery confirmed by the recovered receipt ${result.id}."
                    else if (total > 1) "The receiver confirmed file $position of $total."
                    else "The receiver confirmed delivery."
                if (!result.cleanupConfirmed) {
                    last += " This phone could not confirm cleanup of its local recovery record. " +
                        "Do not resend. If ${result.id} is still listed, use Recover for that entry."
                }
                if (more && !proceed) last += " Later files in this share were not sent."
                cleanupWarning = if (result.cleanupConfirmed) null else CleanupWarning(result.id, last)
                terminal = !proceed
                nativeFinal = !proceed
                return proceed
            }
            is GuestReceiptResult.Unconfirmed -> {
                singleFileNeedsFreshSearch = observedLanFailureRequiringFreshSearch && !result.pending &&
                    !stopping && recoveringId == null && position == 1 && total == 1
                // Keep an actual transport diagnostic unless the engine has more
                // specific receipt uncertainty or is settling a provisional stop.
                if (!terminal || stopMessageShown || result.pending) last = result.message
                // This attempt's successful UDP send only proves local submission, not peer receipt.
                if (observedHotspotBeaconSubmission && observedHotspotWaitExpiry && !result.pending &&
                    !stopping && recoveringId == null && position == 1 && total == 1) {
                    last += "\nThis phone submitted a nearby announcement. " +
                        "That doesn’t show whether the other device received it."
                }
                // A failed receipt-only check says nothing about the earlier upload.
                // Pending outcomes and an exact prior cleanup warning already say not to resend.
                if (recoveringId != null && !result.pending && cleanupWarning == null) {
                    last += " This check did not determine whether the original file arrived. Do not resend."
                }
                if (confirmedFiles > 0 && total > 1)
                    last += " Earlier files confirmed by the receiver: $confirmedFiles of $total."
                terminal = true
                nativeFinal = true
                return false
            }
        }
    }

    @Synchronized fun accept(message: String, terminalEvent: Boolean = false): Boolean {
        if (terminal) return false
        last = message
        if (terminalEvent) terminal = true
        return true
    }

    @Synchronized fun current(): String {
        val previous = cleanupWarning
        if (previous == null || previous.id != recoveringId || previous.summary == last) return last
        return if (last.isEmpty()) previous.summary
            else "Previous delivery: ${previous.summary}\nCurrent receipt check: $last"
    }
    @Synchronized fun isFinal(): Boolean = terminal
}

/** Fixed bounded counter; no packet, socket or peer content is recorded. */
internal class NearbyBoundedCount(private val maximum: Int = 64) {
    init { require(maximum in 1..1024) }
    private var count = 0
    @Synchronized fun observed(): Int {
        if (count < maximum) count++
        return count
    }
    @Synchronized fun value(): Int = count
}
