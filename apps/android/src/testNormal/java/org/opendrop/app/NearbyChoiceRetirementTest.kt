package org.opendrop.app

import org.junit.Assert.*
import org.junit.Test

/** Only inert dialog identities and scan generations; no network/UI launch. */
class NearbyChoiceRetirementTest {
    private val dismissed = mutableListOf<Any>()
    private val owner = RecipientChoiceOwner<Any> { dismissed.add(it) }

    @Test fun activeScanDismissesOnlyItsOwnLanRouteAndRejectsItsQueuedClick() {
        val scan = NearbyRecipients().start()
        val unrelated = NearbyRecipients().start()
        val route = RecipientChoice.Route(null, scan)
        val dialog = Any()
        owner.begin(route)
        assertTrue(owner.bind(route, dialog))

        owner.dismissNearby(unrelated)
        assertTrue(owner.isCurrent(route))
        assertTrue(dismissed.isEmpty())

        owner.dismissNearby(scan)
        owner.dismissNearby(scan)
        assertEquals(listOf(dialog), dismissed)
        assertFalse(owner.isCurrent(route))
        assertFalse(owner.take(route, dialog))
    }

    @Test fun staleInvalidationAndDismissCallbacksDoNotDisturbReplacement() {
        val scans = NearbyRecipients()
        val first = scans.start()
        val oldRoute = RecipientChoice.Route(null, first)
        val oldDialog = Any()
        owner.begin(oldRoute)
        assertTrue(owner.bind(oldRoute, oldDialog))
        val current = scans.start()
        val replacement = RecipientChoice.Route("1".repeat(32), current)
        val dialog = Any()
        owner.begin(replacement)
        assertTrue(owner.bind(replacement, dialog))

        owner.dismissNearby(first)
        owner.dismissed(oldRoute, oldDialog)
        assertEquals(listOf(oldDialog), dismissed)
        assertTrue(owner.isCurrent(replacement))
        owner.dismissNearby(current)
        assertEquals(listOf(oldDialog, dialog), dismissed)
        assertFalse(owner.take(replacement, dialog))
    }

    @Test fun lookupAndExistingHotspotChoiceAreNotOwnedByAnyScan() {
        val scan = NearbyRecipients().start()
        for (choice in listOf(RecipientChoice.Lookup(), RecipientChoice.Route(null), RecipientChoice.Route("1".repeat(32)))) {
            val dialog = Any()
            owner.begin(choice)
            assertTrue(owner.bind(choice, dialog))
            val count = dismissed.size
            owner.dismissNearby(scan)
            assertEquals(count, dismissed.size)
            assertTrue(owner.isCurrent(choice))
            assertTrue(owner.take(choice, dialog))
        }
    }
}
