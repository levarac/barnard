// From the package root on macOS:
// swiftc ios/BarnardCrypto.swift __tests__/BarnardCryptoEninTests.swift -o enin-tests && ./enin-tests
import Foundation

@main
enum BarnardCryptoEninTests {
  static func main() {
    func date(_ seconds: Double) -> Date { Date(timeIntervalSince1970: seconds) }
    let epoch = date(0)
    let limit = Double(UInt32.max) + 1

    for seconds in [-0.5, -1, -301, limit * 300, .infinity, -.infinity, .nan] {
      let invalid = date(seconds)
      precondition(BarnardCrypto.calculateEnin(for: invalid) == 0)
      precondition(BarnardCrypto.stableReadEnin(startedAt: invalid, completedAt: epoch) == nil)
      precondition(BarnardCrypto.stableReadEnin(startedAt: epoch, completedAt: invalid) == nil)
      precondition(BarnardCrypto.stableReadEnin(startedAt: invalid, completedAt: invalid) == nil)
    }

    precondition(BarnardCrypto.stableReadEnin(startedAt: epoch, completedAt: date(299.5)) == 0)
    precondition(BarnardCrypto.stableReadEnin(startedAt: date(899.5), completedAt: date(900)) == nil)
    precondition(BarnardCrypto.stableReadEnin(startedAt: date(900), completedAt: date(1199.5)) == 3)
    precondition(BarnardCrypto.calculateEnin(for: date(limit * 300 - 1)) == UInt32.max)
    precondition(BarnardCrypto.calculateEnin(for: date(3600), eninSeconds: 1) == 300)
    precondition(BarnardCrypto.calculateEnin(for: date(3600), eninSeconds: 3601) == 1)

    let genesis = 1_606_824_023.0
    func slot(_ seconds: Double) -> UInt32? {
      let time = date(seconds)
      return BarnardCrypto.stableReadEnin(startedAt: time, completedAt: time, mode: .beaconSlot)
    }
    precondition(slot(-1) == 0)
    precondition(slot(genesis - 1) == 0)
    precondition(slot(genesis + 35.5) == 2)
    precondition(slot(genesis + 36) == 3)
    precondition(slot(genesis + limit * 12 - 1) == UInt32.max)
    precondition(slot(genesis + limit * 12) == nil)
    precondition(slot(.infinity) == nil)
    print("BarnardCryptoEninTests passed")
  }
}
