// Use of this source code is governed by a BSD-style license.

import BarnardCore
import CoreBluetooth
import Foundation
import XCTest
@testable import Barnard

final class BarnardEngineStopAutoGattTests: XCTestCase {
  private var priorEventCodeValue: Any?

  override func setUp() {
    super.setUp()
    let defaults = UserDefaults.standard
    priorEventCodeValue = defaults.object(forKey: "barnard.eventCode")
    defaults.removeObject(forKey: "barnard.eventCode")
  }

  override func tearDown() {
    let defaults = UserDefaults.standard
    if let priorEventCodeValue {
      defaults.set(priorEventCodeValue, forKey: "barnard.eventCode")
    } else {
      defaults.removeObject(forKey: "barnard.eventCode")
    }
    priorEventCodeValue = nil
    super.tearDown()
  }

  func testReadGateRejectsStoppedReadsAndOnlyResumesFreshRequests() throws {
    var gate = BarnardGattReadGate()
    let inFlightGeneration = try XCTUnwrap(gate.beginRead())

    gate.suspend()
    XCTAssertNil(gate.beginRead())
    XCTAssertFalse(gate.canCompleteRead(generation: inFlightGeneration))

    gate.resume()
    let resumedGeneration = try XCTUnwrap(gate.beginRead())
    XCTAssertTrue(gate.canCompleteRead(generation: resumedGeneration))
    XCTAssertFalse(gate.canCompleteRead(generation: inFlightGeneration))
  }

  func testStopAutoRejectsB002ReadsAndSharedStartTransitionRestoresThem() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.joinEvent("STOP-GATT-TEST")
    defer { engine.leaveEvent() }

    engine.stopAuto()
    XCTAssertEqual(engine.getCurrentEventCode(), "STOP-GATT-TEST")
    assertB002Read(engine, expectedResult: .readNotPermitted, expectedValue: nil)

    // This is the same transition called by startAuto() and startAdvertise(),
    // without instantiating CoreBluetooth managers in the test process.
    engine.setGattReadServiceServing(true)
    assertB002Read(engine, expectedResult: .success, expectedValueLength: 17)
  }

  func testStopAutoDuringB002GenerationRejectsTheInFlightRead() {
    let engine = BarnardEngine(keyStorage: FixtureKeyStorage())
    engine.joinEvent("STOP-GATT-IN-FLIGHT")
    defer { engine.leaveEvent() }
    var value: Data?
    var result: CBATTError.Code?

    engine.processB002Read(
      offset: 0,
      now: {
        engine.stopAuto()
        return Date(timeIntervalSince1970: 1800)
      }
    ) { readValue, readResult in
      value = readValue
      result = readResult
    }

    XCTAssertEqual(result, .readNotPermitted)
    XCTAssertNil(value)
  }

  private func assertB002Read(
    _ engine: BarnardEngine,
    expectedResult: CBATTError.Code,
    expectedValue: Data? = nil,
    expectedValueLength: Int? = nil
  ) {
    var value: Data?
    var result: CBATTError.Code?
    engine.processB002Read(offset: 0, now: { Date(timeIntervalSince1970: 1800) }) {
      value = $0
      result = $1
    }

    XCTAssertEqual(result, expectedResult)
    if let expectedValueLength {
      XCTAssertEqual(value?.count, expectedValueLength)
    } else {
      XCTAssertEqual(value, expectedValue)
    }
  }

}

private final class FixtureKeyStorage: BarnardCoreKeyStorage {
  func bytes(forKey key: String) -> [UInt8]? {
    key == "barnard.rpidSeed" ? [UInt8](repeating: 0x42, count: 32) : nil
  }

  func setBytes(_ bytes: [UInt8], forKey key: String) {
    XCTFail("Fixture key storage must not write")
  }
}
