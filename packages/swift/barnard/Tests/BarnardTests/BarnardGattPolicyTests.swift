// Use of this source code is governed by a BSD-style license.

import XCTest
@testable import Barnard

final class BarnardGattPolicyTests: XCTestCase {
  func testServiceFailureAllowsRestartAndLateCallbackCannotReplaceRetry() {
    let first = NSObject()
    let retry = NSObject()
    var registration = BarnardV2Policy.ServiceRegistration.pending(first)
    XCTAssertFalse(registration.needsRegistration)
    XCTAssertTrue(registration.complete(first, success: false))
    XCTAssertTrue(registration.needsRegistration)

    registration = .pending(retry)
    XCTAssertFalse(registration.complete(first, success: false))
    XCTAssertTrue(registration.complete(retry, success: true))
    XCTAssertFalse(registration.needsRegistration)
    XCTAssertFalse(registration.complete(retry, success: false))
  }

  func testOnlySupportedRpidCanBecomeKnownPeer() {
    var rpid = Data(repeating: 0, count: 17)
    rpid[0] = 2
    XCTAssertFalse(BarnardV2Policy.isSupportedRpid(rpid))
    rpid[0] = 1
    XCTAssertTrue(BarnardV2Policy.isSupportedRpid(rpid))
    XCTAssertFalse(BarnardV2Policy.isSupportedRpid(rpid.dropLast()))
    XCTAssertFalse(BarnardV2Policy.isSupportedRpid(rpid + Data([0])))
    XCTAssertFalse(BarnardV2Policy.isSupportedRpid(Data()))
  }
}
