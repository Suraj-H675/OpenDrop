package org.opendrop.app

/** Device-free as well as part of the normal flavor instrumentation checks. */
internal fun checkGuestReceiptOutcomes() {
    val id = "00112233445566778899aabbccddeeff"
    val another = "ffeeddccbbaa99887766554433221100"
    for (recover in listOf(false, true)) {
        val code = if (recover) "RECOVERED" else "OK"
        val expected = if (recover) id else null
        val receiver = GuestReceiptResult.parse("${code}_CLEANUP_UNCONFIRMED:$id", expected)
        val status = NearbyStatusPolicy()
        val token = status.resetForOwnerAttempt()
        check(status.requestStop()) // owner asked to stop while receipt delivery to UI was queued
        check(!status.recordResult(token, receiver, 1, if (recover) 1 else 2))
        val label = status.current()
        check(status.isFinal() && "confirmed" in label && "Do not resend" in label && id in label)
        check(recover || "Later files" in label)
        check(!status.requestStop() && !status.accept("delayed nearby status"))
        check(!status.recordResult(token, GuestReceiptResult.Unconfirmed("late failure"), 1, 1))
        check(status.current() == label)
        status.retire(token)
        check(!status.recordResult(token, receiver, 1, 1) && status.current() == label)

        val next = status.resetForOwnerAttempt()
        check(!status.recordResult(token, receiver, 1, 1) && status.current().isEmpty())
        check(!status.acceptForOwner(token, "old transport failure", true))
        val clean = GuestReceiptResult.parse("$code:$id", expected)
        check(!status.recordResult(next, clean, 1, 1))
        check(status.isFinal() && "confirmed" in status.current() && "cleanup" !in status.current())
    }
    for ((value, expected) in listOf(
        "OK:" to null, "OK:$id:extra" to null, "OK:$id" to id,
        "RECOVERED:$id" to null, "RECOVERED_CLEANUP_UNCONFIRMED:$another" to id,
        "PENDING: unknown" to null, "REJECTED: declined" to null, "CANCELLED: stopped" to null,
        "ERROR: cleanup prose is not a receipt" to null, null to null,
    )) {
        val status = NearbyStatusPolicy()
        val token = status.resetForOwnerAttempt()
        val result = GuestReceiptResult.parse(value, expected)
        check(result is GuestReceiptResult.Unconfirmed)
        check(!status.recordResult(token, result, 1, 2) && status.isFinal())
    }
    val status = NearbyStatusPolicy()
    val token = status.resetForOwnerAttempt()
    val clean = GuestReceiptResult.parse("OK:$id", null)
    check(status.recordResult(token, clean, 1, 2))
    check(status.requestStop())
    check(!status.recordResult(token, GuestReceiptResult.parse("PENDING: unknown", null), 2, 2))
    check("Receipt not confirmed" in status.current() && "1 of 2" in status.current())
    val withTransportError = status.resetForOwnerAttempt()
    check(status.acceptForOwner(withTransportError, "Actual bind failure", true))
    check(!status.requestStop())
    check(!status.recordResult(withTransportError, GuestReceiptResult.parse("ERROR: failed", null), 1, 1))
    check(status.current() == "Actual bind failure")
    val next = status.resetForOwnerAttempt()
    check(status.requestStop())
    check(!status.recordResult(next, clean, 1, 2))
    check("file 1 of 2" in status.current() && "Later files" in status.current())
}

/** Exercise the exact owner-action presentation branches after a cleanup
 * warning. The transfer status is independent, sticky, and still exact. */
internal fun checkRecoveryLookupFeedback() {
    val id = "00112233445566778899aabbccddeeff"
    val status = NearbyStatusPolicy()
    val attempt = status.resetForOwnerAttempt()
    check(!status.recordResult(attempt, GuestReceiptResult.parse("OK_CLEANUP_UNCONFIRMED:$id", null), 1, 1))
    status.retire(attempt)
    val warning = status.current()
    check(status.isFinal() && id in warning && "Do not resend" in warning)

    var current = true
    val notices = mutableListOf<String>()
    val choices = mutableListOf<List<String>>()
    fun click(read: () -> List<String>) =
        presentRecoveryOptions({ current }, read, { notices.add(it) }, { choices.add(it) })
    click { emptyList() }
    click { throw IllegalStateException("unreadable") }
    check(notices.size == 2 && choices.isEmpty())
    check("No unexpired recovery records are listed" in notices[0] && "This lookup did not send a file" in notices[0])
    check("could not read" in notices[1] && "do not resend" in notices[1])
    check(!status.accept("late discovery") && status.current() == warning && status.isFinal())

    click { listOf(id) }
    check(choices == listOf(listOf(id)) && notices.size == 2 && status.current() == warning)
    current = false
    click { error("inactive activity must not even access the store") }
    for (read in listOf<() -> List<String>>(
        { current = false; emptyList() },
        { current = false; throw IllegalStateException("after retirement") },
        { current = false; listOf(id) },
    )) {
        current = true
        click(read)
    }
    check(notices.size == 2 && choices.size == 1 && status.current() == warning)
}

/** Delayed Android callbacks must not advance the next click, even for the same ID. */
internal fun checkRecipientChoiceOwnership() {
    val dismissed = mutableListOf<Any>()
    val owner = RecipientChoiceOwner<Any> { dismissed.add(it) }
    val lookup = RecipientChoice.Lookup()
    val idPicker = Any()
    owner.begin(lookup)
    check(owner.bind(lookup, idPicker) && owner.take(lookup, idPicker))

    val id = "00112233445566778899aabbccddeeff"
    val first = RecipientChoice.Route(id)
    val old = Any()
    owner.begin(first)
    check(owner.bind(first, old))
    owner.dismissed(lookup, idPicker) // prior lookup has just closed
    val fresh = RecipientChoice.Route(id)
    val current = Any()
    owner.begin(fresh)
    check(owner.bind(fresh, current) && !owner.bind(first, old))
    owner.dismissed(first, old)
    check(!owner.take(first, old) && !owner.take(first, current) && !owner.take(fresh, old))
    check(owner.take(fresh, current) && fresh.recoveryId == id && !owner.take(fresh, current))
    check(dismissed == listOf(idPicker, old, current))

    val replaced = RecipientChoice.Route(null)
    val share = Any()
    owner.begin(replaced)
    check(owner.bind(replaced, share))
    owner.invalidate()
    check(!owner.take(replaced, share) && dismissed.last() === share)
}

internal fun checkRecoveryDispatchOwnership() {
    val id = "00112233445566778899aabbccddeeff"
    val other = "ffeeddccbbaa99887766554433221100"
    val gate = RecoveryQueryPermit()
    val old = RecipientChoice.Route(id)
    val fresh = RecipientChoice.Route(id)
    val native = mutableListOf<String>()
    fun reply(selected: String): String {
        native.add(selected)
        return "RECOVERED:$selected"
    }
    gate.arm(old)
    val interrupted = gate.query(old, { gate.revoke(); listOf(id) }, ::reply)
    check(interrupted is GuestReceiptResult.Unconfirmed && native.isEmpty())
    gate.arm(fresh)
    check(gate.query(old, { error("retired lookup") }, ::reply) is GuestReceiptResult.Unconfirmed)
    check(gate.query(fresh, { listOf(other, id) }, ::reply) is GuestReceiptResult.Confirmed)
    check(gate.query(fresh, { error("duplicate lookup") }, ::reply) is GuestReceiptResult.Unconfirmed)
    for (records in listOf<() -> List<String>>({ listOf(other) }, { error("unreadable") })) {
        val route = RecipientChoice.Route(id)
        gate.arm(route)
        check(gate.query(route, records, ::reply) is GuestReceiptResult.Unconfirmed)
    }
    check(native == listOf(id))

    val policy = NearbyStatusPolicy()
    val send = policy.resetForOwnerAttempt()
    policy.recordResult(send, GuestReceiptResult.parse("OK_CLEANUP_UNCONFIRMED:$id", null), 1, 1)
    policy.retire(send)
    val yes = policy.current()
    val recheck = policy.resetForOwnerAttempt(id)
    check(policy.current() == yes)
    policy.recordResult(recheck, interrupted, 1, 1)
    check(yes in policy.current() && "receipt check stopped" in policy.current())
    policy.retire(recheck)
    policy.resetForOwnerAttempt(other)
    check(policy.current().isEmpty()) // one receipt cannot vouch for another
}
