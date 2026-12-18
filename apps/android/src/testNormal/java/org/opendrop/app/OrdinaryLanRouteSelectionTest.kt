package org.opendrop.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test

class OrdinaryLanRouteSelectionTest {
    private val chosen = "lan-test"
    private val factoryResult = Any()
    private val direct = match(24)
    private var opened = 0
    private var rejected = 0

    private fun match(
        prefix: Int,
        kind: OrdinaryLanRouteKind = OrdinaryLanRouteKind.Unicast,
        gateway: Boolean = false,
        link: String? = chosen,
    ) = OrdinaryLanRouteMatch(prefix, link, gateway, kind)

    private fun open(
        matches: List<OrdinaryLanRouteMatch>,
        link: String? = chosen,
        selectedPrefix: Int = 24,
    ) = openOrdinaryLanSocketOnDirectRoute(link, selectedPrefix, matches, { rejected++ }) {
        opened++
        factoryResult
    }

    private fun rejected(routes: List<OrdinaryLanRouteMatch>, link: String? = chosen, prefix: Int = 24) {
        assertThrows(IllegalArgumentException::class.java) { open(routes, link, prefix) }
        assertEquals(0, opened)
        assertEquals(1, rejected)
        rejected = 0
    }

    @Test fun moreSpecificUnreachableOrThrowCannotFallBackToDirectSubnet() {
        // The public API adapter maps either visible non-unicast type to Unusable.
        val blockedHost = match(32, OrdinaryLanRouteKind.Unusable)
        rejected(listOf(direct, blockedHost))
        rejected(listOf(blockedHost, direct))
    }

    @Test fun moreSpecificGatewayCannotFallBackToDirectSubnet() {
        rejected(listOf(direct, match(32, gateway = true)))
    }

    @Test fun theOnlyRouteCannotBeUnreachableEvenWithAnUnspecifiedGateway() {
        rejected(listOf(match(24, OrdinaryLanRouteKind.Unusable)))
        rejected(listOf(match(0, OrdinaryLanRouteKind.Unusable)))
        rejected(listOf(match(0)))
    }

    @Test fun validDirectRouteBeatsGatewayOrUnusableDefault() {
        assertSame(factoryResult, open(listOf(match(0, gateway = true), direct, match(0, OrdinaryLanRouteKind.Unusable))))
        assertEquals(1, opened)
        assertEquals(0, rejected)
    }

    @Test fun moreSpecificDirectSameInterfaceWins() {
        assertSame(factoryResult, open(listOf(match(24, gateway = true), match(32))))
        assertEquals(1, opened)
    }

    @Test fun conflictingLongestMatchesOrDuplicateEntriesNeverGuess() {
        rejected(listOf(direct, match(24, gateway = true)))
        rejected(listOf(direct, direct))
        rejected(listOf(match(32), match(32, OrdinaryLanRouteKind.Unusable), direct))
    }

    @Test fun missingOrWrongInterfaceIsNotProofOfSelectedLink() {
        rejected(listOf(direct), null)
        rejected(listOf(match(24, link = null)))
        rejected(listOf(direct, match(32, link = "other-lan")))
    }

    @Test fun missingInventoryOrInvalidSelectedPrefixCannotCreateSocket() {
        rejected(emptyList())
        rejected(listOf(direct), prefix = 0)
    }

    @Test fun legacyPublicFactsPermitOnlyTheObservedOnLinkPrefix() {
        val legacyDirect = match(24, OrdinaryLanRouteKind.LegacyUntyped)
        rejected(listOf(legacyDirect, match(32, OrdinaryLanRouteKind.LegacyUntyped)))
        rejected(listOf(match(22, OrdinaryLanRouteKind.LegacyUntyped)))
        assertSame(factoryResult, open(listOf(legacyDirect, match(0, gateway = true))))
        assertEquals(1, opened)
        assertEquals(0, rejected)
    }
}
