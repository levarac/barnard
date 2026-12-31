// Use of this source code is governed by a BSD-style license.

import BarnardCore
import CoreBluetooth
import Foundation
import XCTest
@testable import Barnard

final class BarnardEngineB002ReadResponseTests: XCTestCase {
  func testReportsResponseFromGenerationIntervalWhenDispatchCrossesBoundary() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let generatedAt = Date(timeIntervalSince1970: 1799.999)
    let dispatchedAt = Date(timeIntervalSince1970: 1800)
    var clock = generatedAt
    var responseValue: Data?
    var events: [BarnardB002ReadResponse] = []
    engine.onB002ReadResponse = { events.append($0) }

    engine.processB002Read(offset: 0, now: { clock }) { value, result in
      XCTAssertEqual(result, .success)
      XCTAssertTrue(events.isEmpty)
      responseValue = value
      clock = dispatchedAt
    }

    let event = try XCTUnwrap(events.first)
    XCTAssertEqual(events.count, 1)
    XCTAssertEqual(event.payload, expectedPayload(engine: engine, enin: 5))
    XCTAssertEqual(event.payload, responseValue)
    XCTAssertEqual(event.responseValue, responseValue)
    XCTAssertEqual(event.formatVersion, 1)
    XCTAssertEqual(event.generatedAt, generatedAt)
    XCTAssertEqual(event.generationEnin, 5)
    XCTAssertEqual(event.offset, 0)
    XCTAssertEqual(event.dispatchedAt, dispatchedAt)
  }

  func testContinuationUsesCurrentIntervalAndReportsActualSuffix() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    var clock = Date(timeIntervalSince1970: 1799.999)
    var events: [BarnardB002ReadResponse] = []
    engine.onB002ReadResponse = { events.append($0) }

    engine.processB002Read(offset: 0, now: { clock }) { _, result in
      XCTAssertEqual(result, .success)
    }
    clock = Date(timeIntervalSince1970: 1800)
    let nextPayload = expectedPayload(engine: engine, enin: 6)
    let suffix = Data(nextPayload.dropFirst(8))
    engine.processB002Read(offset: 8, now: { clock }) { value, result in
      XCTAssertEqual(result, .success)
      XCTAssertEqual(value, suffix)
    }
    engine.processB002Read(offset: 17, now: { clock }) { value, result in
      XCTAssertEqual(result, .success)
      XCTAssertEqual(value, Data())
    }

    XCTAssertEqual(events.map(\.offset), [0, 8, 17])
    let continuation = try XCTUnwrap(events.dropFirst().first)
    XCTAssertEqual(continuation.generationEnin, 6)
    XCTAssertEqual(continuation.formatVersion, 1)
    XCTAssertEqual(continuation.payload, nextPayload)
    XCTAssertEqual(continuation.responseValue, suffix)
    XCTAssertEqual(events.last?.responseValue, Data())
  }

  func testInvalidOffsetsReturnFailureWithoutNotification() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.onB002ReadResponse = { _ in XCTFail("Invalid offset must not notify") }

    for offset in [-1, 18] {
      var didRespond = false
      engine.processB002Read(offset: offset, now: { Date(timeIntervalSince1970: 1800) }) { value, result in
        XCTAssertFalse(didRespond)
        XCTAssertEqual(result, .invalidOffset)
        XCTAssertNil(value)
        didRespond = true
      }
      XCTAssertTrue(didRespond)
    }
  }

  func testCallbackIsOffByDefaultAndStopsAfterDetach() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let generationTime = Date(timeIntervalSince1970: 1800)
    var events: [BarnardB002ReadResponse] = []

    func read() {
      engine.processB002Read(offset: 0, now: { generationTime }) { value, result in
        XCTAssertEqual(result, .success)
        XCTAssertEqual(value, expectedPayload(engine: engine, enin: 6))
      }
    }

    XCTAssertNil(engine.onB002ReadResponse)
    read()
    engine.onB002ReadResponse = { events.append($0) }
    XCTAssertTrue(events.isEmpty)
    read()
    XCTAssertEqual(events.count, 1)
    engine.processB002Read(offset: 0, now: { generationTime }) { _, result in
      XCTAssertEqual(result, .success)
      engine.onB002ReadResponse = nil
    }
    XCTAssertEqual(events.count, 1)
    read()
    XCTAssertEqual(events.count, 1)
  }

  private func expectedPayload(engine: BarnardEngine, enin: UInt32) -> Data {
    let secret = Data(FixtureKeyStorage.secret)
    let tek: Data
    if let eventCode = engine.getCurrentEventCode() {
      tek = BarnardCrypto.deriveTekForEvent(deviceSecret: secret, eventCode: eventCode)
    } else {
      tek = BarnardCrypto.deriveTekForAnonymous(deviceSecret: secret)
    }
    var payload = Data([1])
    payload.append(BarnardCrypto.generateRpi(rpik: BarnardCrypto.deriveRpik(from: tek), enin: enin))
    return payload
  }
}

final class BarnardEngineGattTests: XCTestCase {
  func testEventInfoNameOnlyAppliesToItsEvent() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    defer { engine.leaveEvent() }
    engine.joinEvent("fake-a")
    try engine.configureEventInfoServing(
      organizerDesignated: true, eventActiveForDiscovery: true, eventDisplayName: "Hall A"
    )
    engine.joinEvent("fake-a")
    XCTAssertNotNil(engine.eventInfoValueForRead())
    engine.joinEvent("fake-b")
    XCTAssertNil(engine.eventInfoValueForRead())
    try engine.configureEventInfoServing(
      organizerDesignated: true, eventActiveForDiscovery: true, eventDisplayName: "Hall B"
    )
    XCTAssertNotNil(engine.eventInfoValueForRead())
    engine.configure(eventCode: "fake-c")
    XCTAssertNil(engine.eventInfoValueForRead())
    try engine.configureEventInfoServing(
      organizerDesignated: true, eventActiveForDiscovery: true, eventDisplayName: "Hall C"
    )
    engine.leaveEvent()
    engine.joinEvent("fake-d")
    XCTAssertNil(engine.eventInfoValueForRead())
  }

  func testBoundaryRetryCanReadEventInfoAndRetainsPreviousFailure() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let budget = try XCTUnwrap(Mirror(reflecting: engine).children.first {
      $0.label == "eventInfoRetryBudget"
    }?.value as? BarnardEventInfoRetryBudget)
    let peer = UUID()
    let now = Date().timeIntervalSince1970
    budget.recordRecoverableFailure(peer, now: now - 31)
    XCTAssertTrue(budget.beginAttempt(peer, now: now))
    let values = BarnardEngine.PeripheralGattValues(
      rpid: Data(repeating: 1, count: 17),
      rpidReadStartedAt: Date(timeIntervalSince1970: 1799),
      rpidReadCompletedAt: Date(timeIntervalSince1970: 1800),
      eventInfoAttempt: true
    )
    XCTAssertFalse(engine.resolveGattRpid(peer, values: values))
    budget.endConnection(peer, now: now)
    XCTAssertTrue(budget.beginAttempt(peer, now: now + 1))
    budget.recordSuccessfulAttempt(peer, now: now + 1)
    XCTAssertFalse(budget.canStart(peer, now: now + 60))
  }

  func testRefusedRpidIsNotCachedAndUsesRejectedBackoff() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let id = UUID()
    var events: [BarnardEvent] = []
    engine.onEvent = { events.append($0) }
    let now = Date()
    let values = BarnardEngine.PeripheralGattValues(rpid: Data(repeating: 2, count: 17))
    XCTAssertTrue(engine.resolveGattRpid(id, values: values))
    engine.emitRssiUpdate(peripheralId: id, rssi: -60, timestamp: now)
    XCTAssertTrue(events.isEmpty)
    XCTAssertTrue(engine.isResolutionBackedOff(id, now: now.addingTimeInterval(299)))
    XCTAssertFalse(engine.isResolutionBackedOff(id, now: Date().addingTimeInterval(301)))
  }

  func testDisplayIdTimeoutEmitsOnceAtB002TimeAndEventInfoTimeoutDoesNotRepeatIt() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let id = UUID()
    let completed = Date(timeIntervalSince1970: 1799)
    var detections: [BarnardDetectionEvent] = []
    engine.onEvent = { if case .detection(let event) = $0 { detections.append(event) } }
    var values = BarnardEngine.PeripheralGattValues(
      rpid: Data(repeating: 1, count: 17), rpidReadStartedAt: completed,
      rpidReadCompletedAt: completed, waitingForDisplayId: true
    )
    XCTAssertTrue(engine.resolveGattTimeout(id, values: values))
    let detection = try XCTUnwrap(detections.first)
    XCTAssertEqual(detection.timestamp, completed)
    XCTAssertNil(detection.detectedDisplayId)
    values.waitingForDisplayId = false
    XCTAssertTrue(engine.resolveGattTimeout(id, values: values))
    XCTAssertEqual(detections.count, 1)
  }

  func testRegistrationRetriesAfterFailureAndResetButNotPowerOff() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    var added: [CBMutableService] = []
    func start() { engine.ensureGattService { added.append($0) } }
    start()
    let initial = try XCTUnwrap(added.first)
    start()
    XCTAssertEqual(added.count, 1)
    engine.didAddGattService(initial, error: NSError(domain: "test", code: 1))
    start()
    XCTAssertEqual(added.count, 2)
    let retry = try XCTUnwrap(added.last)
    engine.didAddGattService(retry, error: nil)
    engine.updateGattServiceState(.poweredOff)
    start()
    XCTAssertEqual(added.count, 2)
    engine.updateGattServiceState(.resetting)
    start()
    XCTAssertEqual(added.count, 3)
    let interrupted = try XCTUnwrap(added.last)
    engine.updateGattServiceState(.resetting)
    engine.didAddGattService(interrupted, error: nil)
    start()
    XCTAssertEqual(added.count, 4)
  }
}

private final class FixtureKeyStorage: BarnardCoreKeyStorage {
  static let secret = [UInt8](repeating: 0x42, count: 32)

  func bytes(forKey key: String) -> [UInt8]? {
    key == "barnard.rpidSeed" ? Self.secret : nil
  }

  func setBytes(_ bytes: [UInt8], forKey key: String) {
    XCTFail("Fixture key storage must not write")
  }
}
