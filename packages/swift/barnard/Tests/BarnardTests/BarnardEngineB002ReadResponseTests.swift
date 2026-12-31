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
  private func beginServices(_ engine: BarnardEngine, count: Int, peer: UUID = UUID()) -> UUID {
    let uuid = CBUUID(string: "0000B001-0000-1000-8000-00805F9B34FB")
    let services = (0..<count).map { _ in CBMutableService(type: uuid, primary: true) }
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: Date()))
    XCTAssertTrue(engine.nextGattService(peer, services: services) === services[0])
    return peer
  }

  private func resolveFirstService(_ engine: BarnardEngine) throws -> UUID {
    let peer = beginServices(engine, count: 2)
    engine.recordGattRpid(peer, value: Data(repeating: 1, count: 17), at: Date())
    XCTAssertTrue(engine.resolveGattRpid(peer, values: try XCTUnwrap(engine.peripheralReadValues[peer])))
    XCTAssertNotNil(engine.nextGattService(peer))
    return peer
  }

  func testMatchThenMismatchKeepsResolution() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = try resolveFirstService(engine)
    XCTAssertFalse(engine.shouldReadRpid(peer, afterB004: Data([1])))
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: Date()))
  }

  func testMatchThenDisconnectKeepsResolution() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = try resolveFirstService(engine)
    engine.endGattAttempt(peer)
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: Date()))
  }

  func testMatchThenTimeoutKeepsResolution() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = try resolveFirstService(engine)
    XCTAssertTrue(engine.resolveGattTimeout(peer, values: try XCTUnwrap(engine.peripheralReadValues[peer])))
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: Date()))
  }

  func testMismatchThenTimeoutKeepsRejectedBackoff() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = beginServices(engine, count: 2)
    let start = Date()
    XCTAssertFalse(engine.shouldReadRpid(peer, afterB004: Data([1])))
    XCTAssertNotNil(engine.nextGattService(peer))
    XCTAssertTrue(engine.resolveGattTimeout(peer, values: try XCTUnwrap(engine.peripheralReadValues[peer])))
    XCTAssertTrue(engine.isResolutionBackedOff(peer, now: start.addingTimeInterval(299)))
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: Date().addingTimeInterval(301)))
  }

  func testMismatchThenValidRpidClearsRejectedBackoff() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = beginServices(engine, count: 2)
    XCTAssertFalse(engine.shouldReadRpid(peer, afterB004: Data([1])))
    XCTAssertTrue(engine.isResolutionBackedOff(peer, now: Date()))
    XCTAssertNotNil(engine.nextGattService(peer))
    engine.recordGattRpid(peer, value: Data(repeating: 1, count: 17), at: Date())
    XCTAssertTrue(engine.resolveGattRpid(peer, values: try XCTUnwrap(engine.peripheralReadValues[peer])))
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: Date()))
  }

  private func crossBoundaryAfterMismatch(_ engine: BarnardEngine, version: UInt8, peer: UUID = UUID()) throws -> UUID {
    _ = beginServices(engine, count: 2, peer: peer)
    XCTAssertFalse(engine.shouldReadRpid(peer, afterB004: Data([1])))
    XCTAssertFalse(engine.canEnqueue(peer, eventInfoOnly: false, now: Date()))
    XCTAssertNotNil(engine.nextGattService(peer))
    try disconnectAcrossBoundary(engine, peer: peer, version: version)
    return peer
  }

  private func disconnectAcrossBoundary(_ engine: BarnardEngine, peer: UUID, version: UInt8) throws {
    var values = try XCTUnwrap(engine.peripheralReadValues[peer])
    values.rpid = Data(repeating: version, count: 17)
    values.rpidReadStartedAt = Date(timeIntervalSince1970: 1799)
    values.rpidReadCompletedAt = Date(timeIntervalSince1970: 1800)
    XCTAssertFalse(engine.resolveGattRpid(peer, values: values))
    engine.endGattAttempt(peer)
  }

  func testBoundaryRetryBypassesEachRefusalBackoffOnlyOnce() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = try crossBoundaryAfterMismatch(engine, version: 1)
    let now = Date()
    XCTAssertTrue(engine.canEnqueue(peer, eventInfoOnly: false, now: now))
    XCTAssertFalse(engine.canEnqueue(peer, eventInfoOnly: false, now: now))

    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    try disconnectAcrossBoundary(engine, peer: peer, version: 1)
    XCTAssertFalse(engine.canEnqueue(peer, eventInfoOnly: false, now: now))
    XCTAssertTrue(engine.isResolutionBackedOff(peer, now: now.addingTimeInterval(299)))

    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: now.addingTimeInterval(301)))
    _ = try crossBoundaryAfterMismatch(engine, version: 1, peer: peer)
    XCTAssertTrue(engine.canEnqueue(peer, eventInfoOnly: false, now: Date()))
    XCTAssertFalse(engine.canEnqueue(peer, eventInfoOnly: false, now: Date()))
  }

  func testMismatchThenBoundaryCrossingAllowsOneRetryAndKeepsBackoffOnTimeout() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    defer { engine.stopScan() }
    let now = Date()
    let peer = try crossBoundaryAfterMismatch(engine, version: 1)
    let later = now.addingTimeInterval(0.25)
    var accepted = false
    let retry = engine.boundaryRetry {
      accepted = engine.canEnqueue(peer, eventInfoOnly: false, now: later)
        && engine.beginGattAttempt(peer, eventInfoOnly: false, now: later)
    }
    XCTAssertEqual(retry.delay, 0.25)
    retry.work.perform()
    XCTAssertTrue(accepted)
    XCTAssertTrue(engine.resolveGattTimeout(peer, values: try XCTUnwrap(engine.peripheralReadValues[peer])))
    XCTAssertFalse(engine.canEnqueue(peer, eventInfoOnly: false, now: now.addingTimeInterval(299)))
  }

  func testMismatchThenUnsupportedRpidAcrossBoundaryKeepsBackoff() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let now = Date()
    let peer = try crossBoundaryAfterMismatch(engine, version: 2)
    XCTAssertFalse(engine.canEnqueue(peer, eventInfoOnly: false, now: now.addingTimeInterval(299)))
  }

  func testSingleServiceMismatchKeepsRejectedBackoff() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = beginServices(engine, count: 1)
    XCTAssertFalse(engine.shouldReadRpid(peer, afterB004: Data([1])))
    XCTAssertTrue(engine.isResolutionBackedOff(peer, now: Date().addingTimeInterval(299)))
    XCTAssertNil(engine.nextGattService(peer))
  }

  func testFailedReadThenMissingEventInfoRetriesOnce() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = beginServices(engine, count: 2)
    XCTAssertTrue(engine.beginEventInfoRead(peer, available: true))
    // The read ended without a value.
    XCTAssertNotNil(engine.nextGattService(peer))
    XCTAssertFalse(engine.beginEventInfoRead(peer, available: false))
    let now = Date()
    engine.endGattAttempt(peer, now: now)
    let budget = engine.eventInfoRetryBudget
    XCTAssertFalse(budget.retryDue(peer, now: now.timeIntervalSince1970 + 29))
    XCTAssertTrue(budget.retryDue(peer, now: now.timeIntervalSince1970 + 30))
  }

  func testTwoMissingEventInfoValuesAreFinal() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = beginServices(engine, count: 2)
    XCTAssertFalse(engine.beginEventInfoRead(peer, available: false))
    XCTAssertNotNil(engine.nextGattService(peer))
    XCTAssertFalse(engine.beginEventInfoRead(peer, available: false))
    engine.endGattAttempt(peer)
    XCTAssertFalse(engine.eventInfoRetryBudget.canStart(peer, now: Date().timeIntervalSince1970 + 31))
  }

  func testMissingB004AfterFailedReadSchedulesOneRetry() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = beginServices(engine, count: 2)
    XCTAssertTrue(engine.beginEventInfoRead(peer, available: true))
    XCTAssertNotNil(engine.nextGattService(peer))
    var retries = 0
    engine.onDebugEvent = { if $0.name == "gatt_event_info_unavailable" { retries += 1 } }
    engine.endGattAttempt(peer)
    XCTAssertEqual(retries, 1)
    XCTAssertTrue(engine.eventInfoRetryBudget.retryDue(peer, now: Date().timeIntervalSince1970 + 31))
  }

  func testEventInfoOutcomeAcrossServices() {
    typealias Outcome = BarnardEngine.EventInfoOutcome
    for result in [Outcome.success, .retryable, .unavailable] {
      XCTAssertEqual(result.combined(with: nil), result)
      XCTAssertEqual(result.combined(with: .success), .success)
      XCTAssertEqual(Outcome.success.combined(with: result), .success)
    }
    XCTAssertEqual(Outcome.unavailable.combined(with: .retryable), .retryable)
    XCTAssertEqual(Outcome.retryable.combined(with: .unavailable), .retryable)
    XCTAssertEqual(Outcome.unavailable.combined(with: .unavailable), .unavailable)
  }

  func testConnectionReadsAtMostFourServices() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = beginServices(engine, count: 6)
    for _ in 1..<4 { XCTAssertNotNil(engine.nextGattService(peer)) }
    XCTAssertNil(engine.nextGattService(peer))
  }

  func testBoundaryCrossingStopsBeforeNextServiceAndReleasesAttempt() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = beginServices(engine, count: 2)
    let values = BarnardEngine.PeripheralGattValues(
      rpid: Data(repeating: 1, count: 17),
      rpidReadStartedAt: Date(timeIntervalSince1970: 1799),
      rpidReadCompletedAt: Date(timeIntervalSince1970: 1800),
      eventInfoAttempt: true
    )
    XCTAssertFalse(engine.resolveGattRpid(peer, values: values))
    XCTAssertNil(engine.nextGattService(peer))
    engine.endGattAttempt(peer)
    XCTAssertTrue(engine.eventInfoRetryBudget.canStart(peer, now: Date().timeIntervalSince1970))
  }

  func testEmptyEventInfoDoesNotHideSecondService() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = UUID()
    let first = CBMutableService(type: CBUUID(string: "0000B001-0000-1000-8000-00805F9B34FB"), primary: true)
    let second = CBMutableService(type: first.uuid, primary: true)
    let other = CBMutableService(type: CBUUID(string: "180A"), primary: true)
    var hints = 0
    engine.onEvent = { if case .eventInfoHint = $0 { hints += 1 } }
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: Date()))
    XCTAssertTrue(engine.nextGattService(peer, services: [first, other, second]) === first)
    let hash = BarnardCrypto.computeEventCodeHash("hall")
    _ = engine.shouldReadRpid(peer, afterB004: Data())
    XCTAssertTrue(engine.beginEventInfoRead(peer, available: true))
    engine.processEventInfoValue(peripheralId: peer, value: Data(), b004EventCodeHash: Data(), receivedAtUnixSeconds: 100)
    XCTAssertEqual(hints, 0)
    XCTAssertTrue(engine.nextGattService(peer) === second)
    XCTAssertNil(engine.peripheralReadValues[peer]?.eventCodeHash)
    _ = engine.shouldReadRpid(peer, afterB004: hash)
    XCTAssertTrue(engine.beginEventInfoRead(peer, available: true))
    let payload = try BarnardEventInfoCodec.serialize(eventCode: "hall", eventDisplayName: "Hall", b004EventCodeHash: hash)
    engine.processEventInfoValue(peripheralId: peer, value: payload,
      b004EventCodeHash: try XCTUnwrap(engine.peripheralReadValues[peer]?.eventCodeHash), receivedAtUnixSeconds: 101)
    XCTAssertEqual(hints, 1)
    XCTAssertNil(engine.nextGattService(peer))
    XCTAssertTrue(engine.eventInfoRetryBudget.canStart(peer, now: Date().timeIntervalSince1970))
  }

  func testOnlyStartingScanResetsDiscoveryAndAttempts() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = UUID()
    let budget = engine.eventInfoRetryBudget
    let previous = engine.eventInfoDiscoverySession
    budget.recordSemanticUnavailable(peer)
    engine.startScanInternal(state: .resetting) { XCTFail("Scan is unavailable") }
    XCTAssertTrue(previous === engine.eventInfoDiscoverySession)
    XCTAssertFalse(budget.canStart(peer, now: Date().timeIntervalSince1970))
    var starts = 0
    engine.startScanInternal(state: .poweredOn) {
      starts += 1
      XCTAssertFalse(previous === engine.eventInfoDiscoverySession)
      XCTAssertTrue(budget.canStart(peer, now: Date().timeIntervalSince1970))
    }
    let active = engine.eventInfoDiscoverySession
    budget.recordSemanticUnavailable(peer)
    engine.startScanInternal(state: .poweredOn) { starts += 1 }
    XCTAssertEqual(starts, 1)
    XCTAssertTrue(active === engine.eventInfoDiscoverySession)
    XCTAssertFalse(budget.canStart(peer, now: Date().timeIntervalSince1970))
    engine.stopScan()
  }

  func testTimingChangeRetiresPendingReadAndBoundaryRetry() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    let peer = UUID()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: Date()))
    var retries = 0
    let retry = engine.boundaryRetry { retries += 1 }
    engine.configure(eninSeconds: 300)
    XCTAssertNotNil(engine.peripheralReadValues[peer])
    engine.configure(eninSeconds: 600)
    XCTAssertNil(engine.peripheralReadValues[peer])
    retry.work.perform()
    XCTAssertEqual(retries, 0)
    engine.stopScan()
  }

  func testBoundaryRetryDoesNotSurviveDiscoveryResetWhileScanning() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    var retries = 0
    let stale = engine.boundaryRetry { retries += 1 }
    engine.leaveEvent()
    stale.work.perform()
    XCTAssertEqual(retries, 0)
    engine.boundaryRetry { retries += 1 }.work.perform()
    XCTAssertEqual(retries, 1)
    engine.stopScan()
  }

  func testEventInfoRetryDoesNotSurviveStopAndRestart() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    let peer = UUID()
    let now = Date()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    var retries = 0
    let retry = try XCTUnwrap(engine.eventInfoRetry(peer, reason: "timeout", now: now) { _ in retries += 1 })
    XCTAssertEqual(retry.delay, 30)
    engine.stopScan()
    engine.startScanInternal(state: .poweredOn) {}
    retry.work.perform()
    XCTAssertEqual(retries, 0)
    engine.stopScan()
  }

  func testStopAndRestartDuringDetectionDoesNotCacheRetiredPeer() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    defer { engine.stopScan() }
    let peer = UUID()
    let now = Date()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    var detections = 0
    engine.onDebugEvent = { event in
      if event.name == "gatt_event_info_unavailable" { XCTFail("Retry after restart") }
    }
    engine.onEvent = { [unowned engine] event in
      if case .detection = event {
        detections += 1
        engine.stopScan()
        engine.startScanInternal(state: .poweredOn) {}
      }
      if case .rssiUpdate = event { XCTFail("The previous Scan populated the new peer cache") }
    }
    engine.recordGattRpid(peer, value: Data(repeating: 1, count: 17), at: now)
    engine.endGattAttempt(peer, now: now)
    XCTAssertEqual(detections, 1)
    engine.emitRssiUpdate(peripheralId: peer, rssi: -50, timestamp: now)
  }

  func testStopDuringDisplayIdTimeoutDiscardsPendingDetection() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    var stopped = false
    engine.onDebugEvent = { [unowned engine] event in
      if event.name == "gatt_b003_read_failed" {
        engine.stopScan()
        stopped = true
      }
    }
    engine.onEvent = { if case .detection = $0 { XCTFail("Detection after stop") } }
    let values = BarnardEngine.PeripheralGattValues(
      rpid: Data(repeating: 1, count: 17), waitingForDisplayId: true
    )
    XCTAssertTrue(engine.resolveGattTimeout(UUID(), values: values))
    XCTAssertTrue(stopped)
  }

  func testStopDuringB004ResultDoesNotRestoreBackoff() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    let peer = UUID()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: Date()))
    engine.onDebugEvent = { [unowned engine] event in
      if event.name == "gatt_read_event_code_hash" { engine.stopScan() }
    }
    XCTAssertFalse(engine.shouldReadRpid(peer, afterB004: Data([1])))
    XCTAssertNil(engine.peripheralReadValues[peer])
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: Date()))
  }

  func testStopDuringB005DebugEventDiscardsPendingHint() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    let hash = BarnardCrypto.computeEventCodeHash("hall")
    let payload = try BarnardEventInfoCodec.serialize(
      eventCode: "hall", eventDisplayName: "Hall", b004EventCodeHash: hash
    )
    var stopped = false
    engine.onDebugEvent = { [unowned engine] event in
      if event.name == "gatt_event_info_hint" {
        engine.stopScan()
        stopped = true
      }
    }
    engine.onEvent = { if case .eventInfoHint = $0 { XCTFail("Hint after stop") } }
    engine.processEventInfoValue(
      peripheralId: UUID(), value: payload, b004EventCodeHash: hash, receivedAtUnixSeconds: 100
    )
    XCTAssertTrue(stopped)
  }

  func testDisconnectDuringDisplayIdReadReportsRpidOnce() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    defer { engine.stopScan() }
    let peer = UUID()
    let now = Date()
    var detections: [BarnardDetectionEvent] = []
    engine.onEvent = { if case .detection(let event) = $0 { detections.append(event) } }
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    engine.recordGattRpid(peer, value: Data(repeating: 1, count: 17), at: now)
    engine.endGattAttempt(peer)
    XCTAssertFalse(engine.recordGattDisplayId(peer, value: Data(repeating: 1, count: 4)))
    engine.endGattAttempt(peer)
    XCTAssertEqual(detections.count, 1)
    let detection = try XCTUnwrap(detections.first)
    XCTAssertEqual(detection.timestamp, now)
    XCTAssertNil(detection.detectedDisplayId)
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: now))
    XCTAssertNil(engine.peripheralReadValues[peer])
  }

  func testInterruptedDisplayIdRetriesOnlyEventInfoAfterBackoff() {
    for timeout in [false, true] {
      let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
      let peer = UUID()
      let now = Date()
      XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
      engine.recordGattRpid(peer, value: Data(repeating: 1, count: 17), at: now)
      var retries = 0
      engine.onDebugEvent = { if $0.name == "gatt_event_info_unavailable" { retries += 1 } }
      if timeout {
        engine.handleGattTimeout(peer, retryEventInfo: {
          _ = engine.eventInfoRetry(peer, reason: "timeout", now: now) { _ in }
        }, retryBoundary: { XCTFail("Unexpected boundary") }, finish: { XCTFail("Missing B005 retry") })
      } else {
        engine.endGattAttempt(peer, now: now)
      }
      XCTAssertEqual(retries, 1)
      XCTAssertFalse(engine.beginGattAttempt(peer, eventInfoOnly: true, now: now.addingTimeInterval(29)))
      XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: true, now: now.addingTimeInterval(30)))
      XCTAssertTrue(engine.beginEventInfoRead(peer, available: true))
      XCTAssertNil(engine.eventInfoRetry(peer, reason: "timeout", now: now.addingTimeInterval(30)) { _ in })
    }
  }

  func testDisplayIdTimeoutAcrossEninReleasesUnreadAttempt() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = UUID()
    let now = Date()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    let values = BarnardEngine.PeripheralGattValues(
      rpid: Data(repeating: 1, count: 17),
      rpidReadStartedAt: Date(timeIntervalSince1970: 1799),
      rpidReadCompletedAt: Date(timeIntervalSince1970: 1800),
      waitingForDisplayId: true, eventInfoAttempt: true
    )
    XCTAssertFalse(engine.resolveGattTimeout(peer, values: values))
    XCTAssertTrue(engine.eventInfoRetryBudget.canStart(peer, now: now.timeIntervalSince1970))
  }

  func testLateDisplayIdCannotResolveTheSameRpidAgain() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = UUID()
    let now = Date()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    engine.recordGattRpid(peer, value: Data(repeating: 1, count: 17), at: now)
    XCTAssertTrue(engine.recordGattDisplayId(peer, value: nil))
    XCTAssertFalse(engine.recordGattDisplayId(peer, value: Data(repeating: 1, count: 4)))
    XCTAssertNil(engine.peripheralReadValues[peer]?.detectedDisplayId)
  }

  func testStopAndLeaveDiscardPendingDisplayIdReads() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.joinEvent("fake-event")
    engine.startScanInternal(state: .poweredOn) {}
    var detections = 0
    engine.onEvent = { if case .detection = $0 { detections += 1 } }
    for reset in [engine.leaveEvent, engine.stopScan] {
      let peer = UUID()
      XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: Date()))
      engine.recordGattRpid(peer, value: Data(repeating: 1, count: 17), at: Date())
      reset()
      engine.endGattAttempt(peer)
      XCTAssertEqual(detections, 0)
    }
  }

  func testDisconnectBacksOffOnlyWithPendingRead() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = UUID()
    let now = Date()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    engine.endGattAttempt(peer, now: now)
    XCTAssertNil(engine.peripheralReadValues[peer])
    XCTAssertTrue(engine.isResolutionBackedOff(peer, now: now.addingTimeInterval(29)))
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: Date().addingTimeInterval(31)))
    engine.endGattAttempt(peer)
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: Date()))
  }

  func testDisconnectDuringEventInfoReadBacksOffOnlyEventInfo() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = UUID()
    let now = Date()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    let resolved = BarnardEngine.PeripheralGattValues(rpid: Data(repeating: 1, count: 17))
    XCTAssertTrue(engine.resolveGattRpid(peer, values: resolved))
    XCTAssertTrue(engine.beginEventInfoRead(peer, available: true))
    engine.endGattAttempt(peer, now: now)
    XCTAssertNil(engine.peripheralReadValues[peer])
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: now))
    XCTAssertFalse(engine.eventInfoRetryBudget.retryDue(peer, now: now.timeIntervalSince1970 + 29))
    XCTAssertTrue(engine.eventInfoRetryBudget.retryDue(peer, now: now.timeIntervalSince1970 + 30))
  }

  func testPreReadFailuresExhaustOnlyEventInfoAtConnectionStart() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let peer = UUID()
    let now = Date()
    for delay in [0.0, 31.0] {
      let start = now.addingTimeInterval(delay)
      XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: start))
      XCTAssertEqual(engine.peripheralReadValues[peer]?.eventInfoAttempt, true)
      XCTAssertFalse(engine.eventInfoRetryBudget.canStart(peer, now: start.timeIntervalSince1970))
      engine.endGattAttempt(peer, now: start)
    }
    let later = now.addingTimeInterval(62)
    XCTAssertFalse(engine.beginGattAttempt(peer, eventInfoOnly: true, now: later))
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: later))
    XCTAssertEqual(engine.peripheralReadValues[peer]?.eventInfoAttempt, false)
  }

  func testMismatchRetryRefreshesHashAndSkipsRpidEvenWhenHashNowMatches() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.joinEvent("fake-event")
    engine.startScanInternal(state: .poweredOn) {}
    defer { engine.leaveEvent() }
    let peer = UUID()
    let now = Date()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    XCTAssertFalse(engine.shouldReadRpid(peer, afterB004: Data(repeating: 0, count: 8)))
    XCTAssertFalse(engine.canEnqueue(peer, eventInfoOnly: false, now: now))
    let later = now.addingTimeInterval(31)
    var accepted = false
    let retry = try XCTUnwrap(engine.eventInfoRetry(peer, reason: "transport", now: now) { only in
      XCTAssertTrue(only)
      accepted = engine.canEnqueue(peer, eventInfoOnly: only, now: later)
        && engine.beginGattAttempt(peer, eventInfoOnly: only, now: later)
    })
    engine.endGattAttempt(peer, now: now)
    retry.work.perform()
    XCTAssertTrue(accepted)
    let fresh = BarnardCrypto.computeEventCodeHash("fake-event")
    XCTAssertFalse(engine.shouldReadRpid(peer, afterB004: fresh))
    XCTAssertEqual(engine.peripheralReadValues[peer]?.eventCodeHash, fresh)
    XCTAssertTrue(engine.beginEventInfoRead(peer, available: true))
    XCTAssertTrue(engine.isResolutionBackedOff(peer, now: now.addingTimeInterval(299)))
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: now.addingTimeInterval(301)))
  }

  func testRefusedRpidEventInfoTimeoutRetriesWithoutChangingBackoff() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.startScanInternal(state: .poweredOn) {}
    let peer = UUID()
    let now = Date()
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    let refused = BarnardEngine.PeripheralGattValues(rpid: Data(repeating: 2, count: 17))
    XCTAssertTrue(engine.resolveGattRpid(peer, values: refused))
    XCTAssertTrue(engine.beginEventInfoRead(peer, available: true))
    var retried = false
    engine.handleGattTimeout(peer, retryEventInfo: {
      let retry = engine.eventInfoRetry(peer, reason: "timeout", now: now) { retried = $0 }
      XCTAssertEqual(retry?.delay, 30)
      retry?.work.perform()
    }, retryBoundary: { XCTFail("Unexpected boundary") }, finish: { XCTFail("Missing B005 retry") })
    XCTAssertTrue(retried)
    XCTAssertTrue(engine.eventInfoRetryBudget.retryDue(peer, now: now.timeIntervalSince1970 + 30))
    XCTAssertTrue(engine.isResolutionBackedOff(peer, now: now.addingTimeInterval(299)))
    XCTAssertFalse(engine.isResolutionBackedOff(peer, now: now.addingTimeInterval(301)))
    engine.stopScan()
  }

  func testIdleSnapshotExpiresFromLastContinuationWithoutAnotherRead() throws {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.joinEvent("fake-event")
    defer { engine.leaveEvent() }
    try engine.configureEventInfoServing(
      organizerDesignated: true, eventActiveForDiscovery: true, eventDisplayName: "Hall"
    )
    let peer = UUID()
    var expiries: [DispatchWorkItem] = []
    func read(_ offset: Int) {
      engine.processEventInfoRead(peer, offset: offset, schedule: { delay, work in
        XCTAssertEqual(delay, 30)
        expiries.append(work)
      }) { value, status in
        XCTAssertEqual(status, .success)
        XCTAssertNotNil(value)
      }
    }
    read(0)
    let first = try XCTUnwrap(expiries.first)
    read(1)
    XCTAssertEqual(expiries.count, 2)
    XCTAssertTrue(first.isCancelled)
    XCTAssertEqual(engine.eventInfoSnapshotCount, 1)
    try XCTUnwrap(expiries.last).perform()
    XCTAssertEqual(engine.eventInfoSnapshotCount, 0)
  }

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

  func testBoundaryRetryCanReadEventInfoAndRetainsPreviousFailure() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    let budget = engine.eventInfoRetryBudget
    let peer = UUID()
    let now = Date()
    budget.recordRecoverableFailure(peer, now: now.timeIntervalSince1970 - 31)
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now))
    let values = BarnardEngine.PeripheralGattValues(
      rpid: Data(repeating: 1, count: 17),
      rpidReadStartedAt: Date(timeIntervalSince1970: 1799),
      rpidReadCompletedAt: Date(timeIntervalSince1970: 1800),
      eventInfoAttempt: true
    )
    XCTAssertFalse(engine.resolveGattRpid(peer, values: values))
    engine.endGattAttempt(peer, now: now)
    XCTAssertTrue(engine.beginGattAttempt(peer, eventInfoOnly: false, now: now.addingTimeInterval(1)))
    XCTAssertTrue(engine.beginEventInfoRead(peer, available: true))
    budget.recordSuccessfulAttempt(peer, now: now.timeIntervalSince1970 + 1)
    XCTAssertFalse(budget.canStart(peer, now: now.timeIntervalSince1970 + 60))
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
    let supported = BarnardEngine.PeripheralGattValues(rpid: Data(repeating: 1, count: 17))
    XCTAssertTrue(engine.resolveGattRpid(id, values: supported))
    engine.emitRssiUpdate(peripheralId: id, rssi: -60, timestamp: now)
    XCTAssertEqual(events.count, 2)
    guard case .detection = events.first, case .rssiUpdate = events.last else {
      return XCTFail()
    }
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

  func testPendingAdvertiseReportsSettledConstraintsAndStartsWhenReady() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    var codes: [String] = []
    engine.onEvent = { if case .constraint(let event) = $0 { codes.append(event.code) } }
    var starts = 0
    func update(_ state: CBManagerState) {
      engine.updateAdvertiseState(state) { starts += 1 }
    }
    update(.poweredOff)
    engine.waitForAdvertisePower(.unknown)
    update(.unknown)
    update(.resetting)
    XCTAssertTrue(codes.isEmpty)
    for state in [CBManagerState.poweredOff, .unauthorized, .unsupported] {
      codes.removeAll()
      update(state)
      XCTAssertEqual(codes, ["bluetooth_not_ready"])
      XCTAssertEqual(starts, 0)
    }
    update(.poweredOn)
    XCTAssertEqual(starts, 1)
    engine.stopAdvertise()
    codes.removeAll()
    update(.poweredOff)
    update(.poweredOn)
    XCTAssertTrue(codes.isEmpty)
    XCTAssertEqual(starts, 1)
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
