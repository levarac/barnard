// Use of this source code is governed by a BSD-style license.

/// Tracks whether the Peripheral may answer GATT reads and invalidates reads
/// that were in progress when its host stopped Auto mode.
struct BarnardGattReadGate {
  private(set) var isServing = true
  private(set) var generation: UInt64 = 0

  mutating func suspend() {
    isServing = false
    generation &+= 1
  }

  mutating func resume() {
    isServing = true
  }

  func beginRead() -> UInt64? {
    isServing ? generation : nil
  }

  func canCompleteRead(generation requestGeneration: UInt64) -> Bool {
    isServing && generation == requestGeneration
  }
}
