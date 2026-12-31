// Use of this source code is governed by a BSD-style license.

import Foundation
#if canImport(BarnardCore)
import BarnardCore
#endif

enum BarnardV2Policy {
  static func nextConnection<Peer>(
    in queue: inout [Peer], now: Date, cooldown: TimeInterval, lastAttempt: (Peer) -> Date?
  ) -> (peer: Peer?, wait: TimeInterval?) {
    var shortestWait: TimeInterval?
    for _ in 0..<queue.count {
      let peer = queue.removeFirst()
      if let last = lastAttempt(peer) {
        let remaining = cooldown - now.timeIntervalSince(last)
        if remaining > 0 {
          queue.append(peer)
          shortestWait = min(shortestWait ?? remaining, remaining)
          continue
        }
      }
      return (peer, nil)
    }
    return (nil, shortestWait)
  }

  enum ServiceRegistration {
    case idle
    case pending(AnyObject, rebuilding: Bool = false)
    case registered

    var needsRegistration: Bool {
      if case .idle = self { return true }
      return false
    }

    mutating func complete(_ service: AnyObject, success: Bool) -> Bool {
      guard case .pending(let current, _) = self, current === service else { return false }
      self = success ? .registered : .idle
      return true
    }
  }

  static func isSupportedRpid(_ payload: Data) -> Bool {
    payload.count == 17 && payload.first == 1
  }

  static func shouldServeGattDisplayId(eventCode: String?) -> Bool {
    BarnardCoreV2Policy.shouldServeGattDisplayId(eventCode: eventCode)
  }

  struct KnownPeerWindow {
    let enin: UInt32

    func matches(_ currentEnin: UInt32) -> Bool {
      BarnardCoreV2Policy.shouldEmitRssiUpdate(
        cachedPeerEnin: enin,
        currentEnin: currentEnin
      )
    }
  }

  static func shouldEmitRssiUpdate(
    cachedPeerEnin: UInt32,
    currentEnin: UInt32
  ) -> Bool {
    BarnardCoreV2Policy.shouldEmitRssiUpdate(
      cachedPeerEnin: cachedPeerEnin,
      currentEnin: currentEnin
    )
  }
}
