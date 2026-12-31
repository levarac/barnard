import Foundation

/// Pure-logic policy decisions for Barnard v2.
///
/// Mirrors `BarnardV2Policy` on the Android side so the same review-fix
/// rules are expressed in the same shape on both platforms.
enum BarnardV2Policy {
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

  /// B003 displayId may only be served while the peripheral is joined to an event.
  /// Anonymous reads are rejected so the device-secret-derived TEK does not
  /// surface as a stable on-wire displayId.
  static func shouldServeGattDisplayId(eventCode: String?) -> Bool {
    guard let code = eventCode, !code.isEmpty else { return false }
    return true
  }

  /// Cached known-peer RPID is reusable only within the ENIN window in which
  /// it was resolved. After ENIN rotation the SDK must re-read B002/B003.
  struct KnownPeerWindow {
    let enin: UInt32
    func matches(_ currentEnin: UInt32) -> Bool { enin == currentEnin }
  }

  struct BoundaryRetryBudget {
    let maxRetries: Int
    private var counts: [UUID: Int] = [:]

    init(maxRetries: Int = 3) {
      self.maxRetries = maxRetries
    }

    mutating func consume(_ id: UUID) -> Bool {
      let next = (counts[id] ?? 0) + 1
      counts[id] = next
      return next <= maxRetries
    }

    mutating func clear(_ id: UUID) {
      counts.removeValue(forKey: id)
    }

    mutating func clearAll() {
      counts.removeAll()
    }
  }

  /// RSSI updates may reuse a cached peer RPID only while the cache belongs to
  /// the current ENIN. After rotation, Central must re-resolve B002/B003 first.
  static func shouldEmitRssiUpdate(
    cachedPeerEnin: UInt32,
    currentEnin: UInt32
  ) -> Bool {
    KnownPeerWindow(enin: cachedPeerEnin).matches(currentEnin)
  }
}
