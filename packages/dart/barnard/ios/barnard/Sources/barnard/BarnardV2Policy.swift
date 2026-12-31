// Use of this source code is governed by a BSD-style license.

import Foundation
#if canImport(BarnardCore)
import BarnardCore
#endif

enum BarnardV2Policy {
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
