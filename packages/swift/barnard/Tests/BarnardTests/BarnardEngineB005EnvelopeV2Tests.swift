// Use of this source code is governed by a BSD-style license.

import Foundation
import XCTest
import BarnardCore
@testable import Barnard

/// Engine-level receive path for the B005 v2 signed envelope (issue #186).
///
/// `CBPeripheral` cannot be constructed in a unit test, so these drive
/// `BarnardEngine.processEventInfoValue(...)` — the seam the
/// `didUpdateValueFor` delegate reduces to once the CoreBluetooth plumbing
/// (connection teardown) is removed. Inject the receipt time so the vectors
/// always fall at the same point in their signed windows.
final class BarnardEngineB005EnvelopeV2Tests: XCTestCase {
  /// Inside the vectors' `[validFromEnin, relayExpiresAtEnin)` window.
  private let vectorTime: Int64 = 6_000_000 * 300

  /// The handle handed to the seam. Named rather than written out at each
  /// call site so an assertion compares against the value the engine was
  /// actually given, not a second copy of the same literal.
  private let seamPeripheralId = UUID(uuidString: "00000000-0000-0000-0000-0000000000AA")!

  private func collectEvents(
    value: Data,
    b004EventCodeHash: Data = Data(),
    receivedAtUnixSeconds: Int64,
    receiverSeconds: Int = 300,
    receiverMode: BarnardEninMode = .fixedLength
  ) -> [BarnardEvent] {
    let engine = BarnardEngine()
    engine.configure(eninMode: receiverMode, eninSeconds: receiverSeconds)
    var events: [BarnardEvent] = []
    engine.onEvent = { events.append($0) }
    engine.processEventInfoValue(
      peripheralId: seamPeripheralId,
      value: value,
      b004EventCodeHash: b004EventCodeHash,
      receivedAtUnixSeconds: receivedAtUnixSeconds
    )
    return events
  }

  private func envelopeV2Event(_ events: [BarnardEvent]) -> BarnardEventInfoEnvelopeV2Event? {
    for event in events {
      if case .eventInfoEnvelopeV2(let payload) = event { return payload }
    }
    return nil
  }

  private func hasHint(_ events: [BarnardEvent]) -> Bool {
    events.contains { if case .eventInfoHint = $0 { return true } else { return false } }
  }

  func testValidVectorContainerEmitsRadioSelfVerifiedWithByteIdenticalRawContainer() throws {
    for key in ["v1_container", "v2_container"] {
      let container = try XCTUnwrap(hexData(try vector(key)))
      let events = collectEvents(value: container, receivedAtUnixSeconds: vectorTime)

      let emitted = try XCTUnwrap(envelopeV2Event(events), "\(key): no v2 envelope event")
      XCTAssertEqual(emitted.receiverState, .RADIO_SELF_VERIFIED, key)
      let verified = try XCTUnwrap(emitted.verifiedEnvelope, key)
      XCTAssertEqual(verified.receiverState, .RADIO_SELF_VERIFIED, key)
      XCTAssertNotEqual(verified.receiverState, .REGISTRY_VERIFIED, key)
      // Raw bytes must survive unchanged: spec 134 re-broadcast copies the
      // signature byte for byte.
      XCTAssertEqual(emitted.rawContainer, container, key)
      // The event must name the peer it was read from: a host correlating a
      // receipt with a peer has nothing else to key on.
      XCTAssertEqual(emitted.peripheralId, seamPeripheralId, key)
      XCTAssertFalse(hasHint(events), "\(key): v1 hint must not be emitted for a v2 container")
    }
  }

  private func receive(signed seconds: Int, receiver: Int, at time: Int64) throws -> BarnardEventInfoEnvelopeV2Event {
    let hex = try XCTUnwrap(Self.radioWindows["signed_\(seconds)"])
    let events = collectEvents(value: try XCTUnwrap(hexData(hex)), receivedAtUnixSeconds: time, receiverSeconds: receiver)
    return try XCTUnwrap(envelopeV2Event(events))
  }

  func testLongerReceiverIntervalCannotExtendExpiry() throws {
    let event = try receive(signed: 300, receiver: 600, at: 60_600)
    XCTAssertEqual(event.receiverState, .UNVERIFIED)
    XCTAssertNil(event.verifiedEnvelope)
  }

  func testShorterReceiverIntervalCannotExpireAValidEnvelope() throws {
    let event = try receive(signed: 600, receiver: 300, at: 60_600)
    XCTAssertEqual(event.receiverState, .RADIO_SELF_VERIFIED)
    XCTAssertEqual(event.verifiedEnvelope?.eninSeconds, 600)
  }

  func testAuthorityDirectRadioStartIsInclusive() throws {
    for (seconds, receiver) in [(300, 600), (600, 300), (10, 300)] {
      let start = Int64(100 * seconds)
      XCTAssertEqual(try receive(signed: seconds, receiver: receiver, at: start - 1).receiverState, .UNVERIFIED)
      XCTAssertEqual(try receive(signed: seconds, receiver: receiver, at: start).receiverState, .RADIO_SELF_VERIFIED)
    }
  }

  func testAuthorityDirectRadioRejectsNegativeReceiveTime() throws {
    let event = try receive(signed: 600, receiver: 300, at: -1)
    XCTAssertEqual(event.receiverState, .UNVERIFIED)
    XCTAssertNil(event.verifiedEnvelope)
  }

  func testDelegateRadioUsesReceiverIntervalForBothWindows() throws {
    // Vector 2 signs 300 seconds. Its certificate spans ENINs 5,999,990 through 6,000,010.
    let container = try XCTUnwrap(hexData(try vector("v2_container")))
    let outside = collectEvents(value: container, receivedAtUnixSeconds: vectorTime, receiverSeconds: 600)
    let rejected = try XCTUnwrap(envelopeV2Event(outside))
    XCTAssertEqual(rejected.receiverState, .UNVERIFIED)
    XCTAssertNil(rejected.verifiedEnvelope)

    // The same 600-second receiver reaches ENIN 6,000,000 at this instant.
    let inside = collectEvents(value: container, receivedAtUnixSeconds: 6_000_000 * 600, receiverSeconds: 600)
    let accepted = try XCTUnwrap(envelopeV2Event(inside))
    XCTAssertEqual(accepted.receiverState, .RADIO_SELF_VERIFIED)
    XCTAssertEqual(accepted.verifiedEnvelope?.signerRole, .delegate)
  }

  func testDelegateRadioUsesReceiverBeaconSlotAtReceipt() throws {
    let container = try XCTUnwrap(hexData(try vector("v2_container")))
    let slotTime: Int64 = 1_606_824_023 + 6_000_000 * 12
    let events = collectEvents(value: container, receivedAtUnixSeconds: slotTime, receiverMode: .beaconSlot)
    XCTAssertEqual(try XCTUnwrap(envelopeV2Event(events)).receiverState, .RADIO_SELF_VERIFIED)
  }

  func testSignedRadioExpiryIsExclusive() throws {
    // The 10-second case also guards against applying the local 12-second minimum.
    for (seconds, receiver) in [(300, 600), (600, 300), (10, 300)] {
      let expiry = Int64(102 * seconds)
      XCTAssertEqual(try receive(signed: seconds, receiver: receiver, at: expiry - 1).receiverState, .RADIO_SELF_VERIFIED)
      XCTAssertEqual(try receive(signed: seconds, receiver: receiver, at: expiry).receiverState, .UNVERIFIED)
    }
  }

  func testMutatedSignatureContainerEmitsUnverified() throws {
    var container = try XCTUnwrap(hexData(try vector("v1_container")))
    // Flip a bit in the trailing signature; every other field stays valid.
    let last = container.count - 2
    container[last] ^= 0x01

    let events = collectEvents(value: container, receivedAtUnixSeconds: vectorTime)

    let emitted = try XCTUnwrap(envelopeV2Event(events), "a failed envelope must still reach the host")
    XCTAssertEqual(emitted.receiverState, .UNVERIFIED)
    XCTAssertNil(emitted.verifiedEnvelope)
    XCTAssertEqual(emitted.rawContainer, container)
    // A failed envelope must still name its peer, or a host cannot tell which
    // peer to stop retrying.
    XCTAssertEqual(emitted.peripheralId, seamPeripheralId)
    XCTAssertFalse(hasHint(events))
  }

  func testMalformedContainerLengthEmitsUnverified() throws {
    let container = try XCTUnwrap(hexData(try vector("v1_container")))
    // Truncate a valid vector by a few bytes without updating the declared
    // `signedEnvelopeLength` header field, so it no longer ends exactly at
    // the container boundary (spec 122 "Delivery container" table).
    let truncated = container.dropLast(4)

    let events = collectEvents(value: truncated, receivedAtUnixSeconds: vectorTime)

    let emitted = try XCTUnwrap(envelopeV2Event(events), "a malformed container must still reach the host")
    XCTAssertEqual(emitted.receiverState, .UNVERIFIED)
    XCTAssertNil(emitted.verifiedEnvelope)
    XCTAssertEqual(emitted.rawContainer, truncated)
    // A malformed container must still name its peer, for the same reason a
    // failed signature does: a host has nothing else to correlate on.
    XCTAssertEqual(emitted.peripheralId, seamPeripheralId)
    XCTAssertFalse(hasHint(events))
  }

  func testV1PayloadStillEmitsHintAndNeverTheV2Case() throws {
    // Golden v1 B005 payload from BarnardEventInfoTests, with its B004 hash.
    let payload = try XCTUnwrap(
      hexData("010100124261726e61726420436f72652053706c69740200080b9f14789f13968f")
    )
    let b004 = try XCTUnwrap(hexData("0b9f14789f13968f"))

    let events = collectEvents(value: payload, b004EventCodeHash: b004, receivedAtUnixSeconds: vectorTime)

    XCTAssertTrue(hasHint(events), "v1 traffic must still emit eventInfoHint")
    XCTAssertNil(envelopeV2Event(events), "v1 traffic must never emit the v2 case")
  }

  // MARK: - Vectors

  private func hexData(_ hex: String) -> Data? {
    guard hex.count.isMultiple(of: 2) else { return nil }
    var bytes: [UInt8] = []
    var index = hex.startIndex
    while index < hex.endIndex {
      let next = hex.index(index, offsetBy: 2)
      guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
      bytes.append(byte)
      index = next
    }
    return Data(bytes)
  }

  private func vector(_ key: String) throws -> String {
    try XCTUnwrap(Self.vectors[key], "missing vector \(key)")
  }

  private static let vectors = loadVectors("b005-envelope-v2.txt")
  private static let radioWindows = loadVectors("b005-radio-window.txt")

  private static func loadVectors(_ file: String) -> [String: String] {
    var directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    for _ in 0..<20 {
      let candidate = directory.appendingPathComponent("test-vectors/" + file)
      if let text = try? String(contentsOf: candidate, encoding: .utf8) {
        return Dictionary(uniqueKeysWithValues: text.split(separator: "\n").compactMap { line in
          let s = line.trimmingCharacters(in: .whitespaces)
          guard !s.isEmpty, !s.hasPrefix("#"), let i = s.firstIndex(of: "=") else { return nil }
          return (String(s[..<i]), String(s[s.index(after: i)...]))
        })
      }
      directory.deleteLastPathComponent()
    }
    return [:]
  }
}
