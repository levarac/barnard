package org.levarac.barnard

import android.bluetooth.BluetoothGatt
import org.levarac.barnard.BarnardCrypto.toHex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class BarnardEventInfoTest {
    @Test
    fun emitterMeasuresAndEncodesTheNormalizedDisplayName() {
        val code = "CORE-SPLIT-80"
        val hash = BarnardCrypto.computeEventCodeHash(code)
        val decomposed = "A\u030A".repeat(32)
        BarnardEventInfoCodec.validateEventDisplayName(decomposed)
        assertArrayEquals(
            BarnardEventInfoCodec.serialize(code, "Å".repeat(32), hash),
            BarnardEventInfoCodec.serialize(code, decomposed, hash),
        )
    }

    @Test
    fun rejectedLookupsDoNotExtendDiscoverySession() {
        val budget = BarnardEventInfoRetryBudget()
        assertEquals(true, budget.canStart("first", 0L))
        budget.recordSemanticUnavailable("peer", 240_000L)
        assertEquals(false, budget.canStart("peer", 299_999L))
        assertEquals(true, budget.canStart("peer", 300_000L))
    }

    @Test
    fun connectionFailureConsumesAnAttemptBeforeAnyRead() {
        val budget = BarnardEventInfoRetryBudget()
        assertEquals(true, budget.beginAttempt("peer", 0L))
        assertEquals(false, budget.canStart("peer", 1L))
        budget.endConnection("peer", 2_000L)
        assertEquals(false, budget.canStart("peer", 31_999L))
        assertEquals(true, budget.beginAttempt("peer", 32_000L))
        budget.endConnection("peer", 34_000L)
        assertEquals(true, budget.canConnect("peer", 65_000L))
        assertEquals(false, budget.retryDue("peer", 65_000L))
        assertEquals(false, budget.beginAttempt("peer", 65_000L))
        assertEquals(true, budget.canConnect("peer", 300_000L))
        assertEquals(true, budget.beginAttempt("peer", 300_000L))
    }

    @Test
    fun failedSuccessfulB005ResponseDiscardsItsSnapshot() {
        assertEquals(true, shouldDiscardEventInfoSnapshotAfterResponse(BluetoothGatt.GATT_SUCCESS, responseSent = false))
        assertEquals(false, shouldDiscardEventInfoSnapshotAfterResponse(BluetoothGatt.GATT_SUCCESS, responseSent = true))
        assertEquals(false, shouldDiscardEventInfoSnapshotAfterResponse(BluetoothGatt.GATT_READ_NOT_PERMITTED, responseSent = false))
    }

    @Test
    fun goldenVectorsSerializeAndParseByteForByte() {
        val vectors = listOf(
            arrayOf("CORE-SPLIT-80", "Barnard Core Split", "0b9f14789f13968f", "010100124261726e61726420436f72652053706c69740200080b9f14789f13968f"),
            arrayOf("東京-2026", "東京 2026", "34dc60f26d21cb94", "0101000be69db1e4baac203230323602000834dc60f26d21cb94"),
        )
        for ((eventCode, displayName, expectedHash, expectedPayload) in vectors) {
            val b004 = BarnardCrypto.computeEventCodeHash(eventCode)
            assertEquals(expectedHash, b004.toHex())
            val payload = BarnardEventInfoCodec.serialize(eventCode, displayName, b004)
            assertEquals(expectedPayload, payload.toHex())
            val parsed = BarnardEventInfoCodec.parse(payload)
            assertEquals(displayName, parsed.eventDisplayName)
            assertArrayEquals(b004, parsed.eventCodeHash)
        }
    }

    @Test
    fun parserSkipsWellFormedUnknownTlvButRejectsMalformedCorpus() {
        val validWithUnknown = "010100124261726e61726420436f72652053706c69740200080b9f14789f13968f100001ff".hexBytes()
        assertEquals("Barnard Core Split", BarnardEventInfoCodec.parse(validWithUnknown).eventDisplayName)

        val malformed = listOf(
            "",
            "020100124261726e61726420436f72652053706c69740200080b9f14789f13968f",
            "010100124261726e61726420436f72652053706c69740200080b9f14789f1396",
            "010200080b9f14789f13968f0100124261726e61726420436f72652053706c6974",
            "01010001410200080b9f14789f13968f020000",
            "01010001ff0200080b9f14789f13968f",
            "0101000241010200080b9f14789f13968f",
            "0101000341cc8a0200080b9f14789f13968f",
        )
        malformed.forEach { hex ->
            assertThrows("expected malformed B005 to fail: $hex", IllegalArgumentException::class.java) {
                BarnardEventInfoCodec.parse(hex.hexBytes())
            }
        }
    }

    @Test
    fun serializerRejectsB004MismatchAndDisabledPolicy() {
        val b004 = BarnardCrypto.computeEventCodeHash("CORE-SPLIT-80")
        assertThrows(IllegalArgumentException::class.java) {
            BarnardEventInfoCodec.serialize("CORE-SPLIT-80", "Barnard Core Split", ByteArray(8))
        }
        assertNull(BarnardEventInfoCodec.payloadIfServing(
            BarnardEventInfoServePolicy(),
            "CORE-SPLIT-80",
            "Barnard Core Split",
            b004,
        ))
        assertNotNull(BarnardEventInfoCodec.payloadIfServing(
            BarnardEventInfoServePolicy(organizerDesignated = true, eventActiveForDiscovery = true),
            "CORE-SPLIT-80",
            "Barnard Core Split",
            b004,
        ))
    }

    @Test
    fun discoveryRetentionCapsNamesHashesAndResetsAtFiveMinutes() {
        val session = BarnardEventInfoDiscoverySession(0L)
        repeat(32) { index ->
            session.observe(BarnardEventInfo("Event $index", ByteArray(8) { index.toByte() }), 1L)
        }
        assertEquals(32, session.retainedHashCount)
        val overflow = session.observe(BarnardEventInfo("Overflow", ByteArray(8) { 0xff.toByte() }), 2L)
        assertEquals(true, overflow.additionalEventsOmitted)
        assertEquals(true, overflow.shouldEmitGenericHint)
        assertEquals(32, session.retainedHashCount)
        val genericHint = eventInfoForDiscoveryHint(
            BarnardEventInfo("Overflow", ByteArray(8) { 0xff.toByte() }),
            overflow.shouldEmitGenericHint,
        )
        assertEquals("", genericHint.eventDisplayName)
        assertArrayEquals(ByteArray(0), genericHint.eventCodeHash)

        val names = BarnardEventInfoDiscoverySession(0L)
        val hash = ByteArray(8) { 0x42 }
        repeat(4) { index -> names.observe(BarnardEventInfo("Name $index", hash), 1L) }
        assertEquals(true, names.observe(BarnardEventInfo("Name 4", hash), 2L).additionalNamesOmitted)
        names.observe(BarnardEventInfo("Fresh", hash), 300_000L)
        assertEquals(1, names.retainedHashCount)
        assertEquals(false, names.additionalNamesOmitted)
        assertEquals(false, names.additionalEventsOmitted)
    }

    @Test
    fun retryBudgetAllowsOnlyTwoTransportAttemptsWithThirtySecondBackoff() {
        val retries = BarnardEventInfoRetryBudget()
        val peer = "AA:BB"
        assertEquals(true, retries.canStart(peer, 0L))
        assertEquals(30_000L, retries.recordRecoverableFailure(peer, 0L))
        assertEquals(false, retries.canStart(peer, 29_999L))
        assertEquals(true, retries.canStart(peer, 30_000L))
        assertEquals(null, retries.recordRecoverableFailure(peer, 30_000L))
        assertEquals(false, retries.canStart(peer, 60_000L))

        retries.clear(peer)
        assertEquals(true, retries.canStart(peer, 0L))
        retries.recordSuccessfulAttempt(peer, 0L)
        assertEquals(true, retries.canStart(peer, 1L))
        retries.recordSuccessfulAttempt(peer, 1L)
        assertEquals(false, retries.canStart(peer, 2L))

        retries.recordSemanticUnavailable(peer)
        assertEquals(false, retries.canStart(peer, 999_000L))

        retries.clear(peer)
        assertEquals(true, retries.canStart(peer, 0L))
        retries.recordRecoverableFailure(peer, 0L)
        retries.recordSemanticUnavailable("CC:DD")
        retries.clearAll()
        assertEquals(true, retries.canStart(peer, 0L))

        retries.recordSemanticUnavailable(peer, 0L)
        assertEquals(true, retries.canStart(peer, 300_000L))
    }

    @Test
    fun codecAcceptsExactBoundsAndRejectsAdjacentValues() {
        BarnardEventInfoCodec.validateEventDisplayName("a".repeat(64))
        assertThrows(IllegalArgumentException::class.java) {
            BarnardEventInfoCodec.validateEventDisplayName("a".repeat(65))
        }
        BarnardEventInfoCodec.validateEventDisplayName("a")
        assertThrows(IllegalArgumentException::class.java) {
            BarnardEventInfoCodec.validateEventDisplayName("\ud800")
        }

        BarnardEventInfoCodec.parse(b005Payload(16))
        assertThrows(IllegalArgumentException::class.java) {
            BarnardEventInfoCodec.parse(ByteArray(15))
        }
        BarnardEventInfoCodec.parse(b005Payload(512))
        assertThrows(IllegalArgumentException::class.java) {
            BarnardEventInfoCodec.parse(ByteArray(513))
        }
    }

    @Test
    fun b005HintMustMatchThePeripheralsB004Value() {
        val info = BarnardEventInfoCodec.parse(b005Payload(16))
        assertEquals(true, BarnardEventInfoCodec.matchesB004(info, ByteArray(8) { 0x42 }))
        assertEquals(false, BarnardEventInfoCodec.matchesB004(info, ByteArray(8) { 0x43 }))
    }

    @Test
    fun eventInfoUsesValueEqualityAndTypedParseReasons() {
        assertEquals(
            BarnardEventInfo("Event", ByteArray(8) { 0x42 }),
            BarnardEventInfo("Event", ByteArray(8) { 0x42 }),
        )
        assertNotEquals(
            BarnardEventInfo("Event", ByteArray(8) { 0x42 }),
            BarnardEventInfo("Event", ByteArray(8) { 0x42 }, census = byteArrayOf(0x01)),
        )
        assertEquals(
            BarnardEventInfo("Event", ByteArray(8) { 0x42 }, census = byteArrayOf(0x01, 0x02)),
            BarnardEventInfo("Event", ByteArray(8) { 0x42 }, census = byteArrayOf(0x01, 0x02)),
        )
        assertNotEquals(
            BarnardEventInfo("Event", ByteArray(8) { 0x42 }, census = byteArrayOf(0x01, 0x02)),
            BarnardEventInfo("Event", ByteArray(8) { 0x42 }, census = byteArrayOf(0x01, 0x03)),
        )
        // Mutating an accessor's returned array must not affect equality or hashing.
        val defensive = BarnardEventInfo("Event", ByteArray(8) { 0x42 }, census = byteArrayOf(0x01))
        val expectedHash = defensive.hashCode()
        defensive.eventCodeHash[0] = 0x00
        defensive.census!![0] = 0x7f
        assertEquals(expectedHash, defensive.hashCode())
        assertEquals(BarnardEventInfo("Event", ByteArray(8) { 0x42 }, census = byteArrayOf(0x01)), defensive)
        val failure = assertThrows(BarnardEventInfoException::class.java) {
            BarnardEventInfoCodec.parse(ByteArray(15))
        }
        assertEquals(BarnardEventInfoError.INVALID_PAYLOAD_LENGTH, failure.reason)
    }
}

private fun b005Payload(totalLength: Int): ByteArray {
    val payload = mutableListOf(1, 0x01, 0x00, 0x01, 0x61, 0x02, 0x00, 0x08)
    payload += List(8) { 0x42 }
    val extensionLength = totalLength - payload.size - 3
    if (extensionLength > 0) {
        payload += listOf(0x10, (extensionLength ushr 8) and 0xff, extensionLength and 0xff)
        payload += List(extensionLength) { 0 }
    }
    return payload.map(Int::toByte).toByteArray()
}

private fun String.hexBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
