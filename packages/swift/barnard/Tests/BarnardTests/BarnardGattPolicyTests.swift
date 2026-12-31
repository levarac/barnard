// Use of this source code is governed by a BSD-style license.

import XCTest
@testable import Barnard

final class BarnardGattPolicyTests: XCTestCase {
  func testCoolingPeerDoesNotDelayReadyEventInfoRead() {
    let now = Date(timeIntervalSince1970: 100)
    var queue = [(id: 1, eventInfoOnly: false), (id: 2, eventInfoOnly: true)]
    let next = BarnardV2Policy.nextConnection(in: &queue, now: now, cooldown: 10) {
      $0.id == 1 ? now : nil
    }
    XCTAssertEqual(next.peer?.id, 2)
    XCTAssertEqual(next.peer?.eventInfoOnly, true)
    XCTAssertNil(next.wait)
    XCTAssertEqual(queue.map { $0.id }, [1])
  }

  func testAllCoolingPeersWaitOnlyUntilFirstExpiry() {
    let now = Date(timeIntervalSince1970: 100)
    let attempts = [1: now, 2: now.addingTimeInterval(-8)]
    var queue = [1, 2]
    let next = BarnardV2Policy.nextConnection(in: &queue, now: now, cooldown: 10) { attempts[$0] }
    XCTAssertNil(next.peer)
    XCTAssertEqual(next.wait, 2)
    XCTAssertEqual(queue, [1, 2])

    let ready = BarnardV2Policy.nextConnection(
      in: &queue, now: now.addingTimeInterval(2), cooldown: 10
    ) { attempts[$0] }
    XCTAssertEqual(ready.peer, 2)
    XCTAssertEqual(queue, [1])
  }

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
