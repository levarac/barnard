package org.levarac.barnard

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

internal class BarnardV2PolicyTest {
    @Test
    fun onlySupportedRpidCanBecomeKnownPeer() {
        val rpid = ByteArray(17)
        rpid[0] = 2
        assertFalse(BarnardV2Policy.isSupportedRpid(rpid))
        rpid[0] = 1
        assertTrue(BarnardV2Policy.isSupportedRpid(rpid))
        assertFalse(BarnardV2Policy.isSupportedRpid(rpid.copyOf(16)))
        assertFalse(BarnardV2Policy.isSupportedRpid(rpid.copyOf(18)))
        assertFalse(BarnardV2Policy.isSupportedRpid(byteArrayOf()))
    }

    @Test
    fun shouldServeGattDisplayId_onlyWhenJoinedToEvent() {
        assertFalse(BarnardV2Policy.shouldServeGattDisplayId(null))
        assertFalse(BarnardV2Policy.shouldServeGattDisplayId(""))
        assertTrue(BarnardV2Policy.shouldServeGattDisplayId("CONF-2026"))
    }

    @Test
    fun knownPeerRpidIsReusableOnlyWithinSameEnin() {
        val peer = BarnardV2Policy.KnownPeerWindow(enin = 1234)

        assertTrue(peer.matches(1234))
        assertFalse(peer.matches(1235))
    }

    @Test
    fun boundaryRetryBudget_capsRetriesPerPeer() {
        val budget = BarnardV2Policy.BoundaryRetryBudget(maxRetries = 3)

        assertTrue(budget.consume("AA:BB"))
        assertTrue(budget.consume("AA:BB"))
        assertTrue(budget.consume("AA:BB"))
        assertFalse(budget.consume("AA:BB"))
        assertTrue(budget.consume("CC:DD"))

        budget.clear("AA:BB")
        assertTrue(budget.consume("AA:BB"))
    }

    @Test
    fun shouldEmitRssiUpdate_rejectsCachedPeerAfterEninRotation() {
        assertTrue(BarnardV2Policy.shouldEmitRssiUpdate(cachedPeerEnin = 1234, currentEnin = 1234))
        assertFalse(BarnardV2Policy.shouldEmitRssiUpdate(cachedPeerEnin = 1234, currentEnin = 1235))
    }
}
