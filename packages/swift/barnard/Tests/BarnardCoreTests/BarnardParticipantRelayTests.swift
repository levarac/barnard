import XCTest
@testable import BarnardCore

final class BarnardParticipantRelayTests: XCTestCase {
  func vectors(_ name: String) throws -> [String: String] {
    let here = URL(fileURLWithPath: #filePath)
    let root = here.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let text = try String(contentsOf: root.appendingPathComponent("test-vectors/\(name).txt"), encoding: .utf8)
    return Dictionary(uniqueKeysWithValues: text.split(separator: "\n").filter { !$0.hasPrefix("#") && $0.contains("=") }.map { line in
      let pair = line.split(separator: "=", maxSplits: 1); return (String(pair[0]), String(pair[1]))
    })
  }
  final class Clock: BarnardRelayMonotonicClock { var now: Int64 = 0; func relayNowMilliseconds() -> Int64 { now } }
  final class Enin: BarnardRelayEninSource { var value: UInt32? = 10; func relayCurrentEnin() -> UInt32? { value } }
  final class Verifier: BarnardRelayVerifier {
    var result = BarnardRelayVerification.registryVerified(eventId: [1], validFromEnin: 10, validThroughEnin: 22, relayExpiresAtEnin: 22)
    func verifyRelayEnvelope(_ bytes: [UInt8], currentEnin: UInt32) -> BarnardRelayVerification { result }
  }
  final class Sink: BarnardRelayOutputSink {
    var served: [[UInt8]] = []; var stops = 0
    func startServingRelayContainer(_ bytes: [UInt8]) { served.append(bytes) }
    func stopServingRelayContainer() { stops += 1 }
  }
  final class JoinedEvent: BarnardRelayJoinedEventProvider {
    var eventId: [UInt8]?
    func relayJoinedEventId() -> [UInt8]? { eventId }
  }
  func container(_ hop: UInt8, _ envelope: [UInt8]) -> [UInt8] { [3, hop, UInt8(envelope.count >> 8), UInt8(envelope.count)] + envelope }
  func fixture() -> (BarnardParticipantRelay, Clock, Enin, Verifier, Sink, JoinedEvent) {
    let c = Clock(), e = Enin(), v = Verifier(), s = Sink(), j = JoinedEvent()
    return (BarnardParticipantRelay(clock: c, eninSource: e, verifier: v, outputSink: s, joinedEventProvider: j, randomnessSeedMaterial: [7,8,9]), c,e,v,s,j)
  }
  func finishContention(_ relay: BarnardParticipantRelay, _ clock: Clock) {
    relay.advance(); clock.now += 15_001; relay.advance()
    if !relay.isServing { clock.now = (clock.now / 30_000 + 1) * 30_000; relay.advance(); clock.now += 15_001; relay.advance() }
  }

  func bytes(_ hex: String) -> [UInt8] {
    var out: [UInt8] = []; var it = hex.startIndex
    while it < hex.endIndex { let next = hex.index(it, offsetBy: 2); out.append(UInt8(hex[it..<next], radix: 16)!); it = next }
    return out
  }

  func testDelegatedLeaseEndsAfterLastCertificateEnin() throws {
    let (relay, clock, enin, verifier, sink, _) = fixture()
    var value = bytes(try XCTUnwrap(vectors("b005-envelope-v2")["v2_container"]))
    value[1] = 0
    verifier.result = .registryVerified(eventId: [1], validFromEnin: 6_000_000,
      validThroughEnin: 6_000_012, relayExpiresAtEnin: 6_000_012)
    enin.value = 6_000_010
    XCTAssertEqual(relay.observe(container: value, peerHandle: [1]), .accepted)
    finishContention(relay, clock)
    XCTAssertTrue(relay.isServing)
    enin.value = 6_000_011
    relay.advance()
    XCTAssertFalse(relay.isServing)
    XCTAssertEqual(sink.stops, 1)
    XCTAssertEqual(relay.observe(container: value, peerHandle: [1]), .rejected)
  }

  func testHopDedupCopiesEnvelopeAndRetainsLowestHop() {
    let (relay, clock, _, _, sink, _) = fixture(); let envelope: [UInt8] = [1,2,3,4]
    XCTAssertEqual(relay.observe(container: container(1, envelope), peerHandle: [1]), .accepted)
    XCTAssertEqual(relay.observe(container: container(0, envelope), peerHandle: [2]), .duplicate)
    finishContention(relay, clock)
    XCTAssertEqual(sink.served.last, container(1, envelope)); XCTAssertEqual(sink.served.last.map { Array($0[4...]) }, envelope)
  }
  func testHopTwoNeverServesAndRegistryConfirmationRequired() {
    let (relay, clock, _, verifier, sink, _) = fixture()
    XCTAssertEqual(relay.observe(container: container(2, [1]), peerHandle: [1]), .accepted); finishContention(relay, clock); XCTAssertTrue(sink.served.isEmpty)
    let other = container(0, [2]); verifier.result = .radioSelfVerified
    XCTAssertEqual(relay.observe(container: other, peerHandle: [2]), .rejected)
  }
  func testPinChoosesCompetingLowestHopAtFiveMinutes() {
    let (relay, clock, _, _, sink, _) = fixture()
    XCTAssertEqual(relay.observe(container: container(1, [1]), peerHandle: [1]), .accepted)
    XCTAssertEqual(relay.observe(container: container(0, [2]), peerHandle: [2]), .accepted)
    finishContention(relay, clock); XCTAssertEqual(sink.served.last?[1], 2)
    clock.now = 300_001; relay.advance(); clock.now += 15_001; relay.advance()
    XCTAssertEqual(sink.served.last?[1], 1)
  }
  func testEninHalfOpenBoundariesAndTwelveLifetime() {
    for (current, accepted) in [(UInt32(21), true), (22, false), (23, false)] {
      let (relay, _, enin, _, _, _) = fixture(); enin.value = current
      XCTAssertEqual(relay.observe(container: container(0, [UInt8(current)]), peerHandle: [1]) == .accepted, accepted)
    }
  }
  func testValidFromEninBoundaries() {
    let (relay9, _, enin9, _, _, _) = fixture(); enin9.value = 9
    XCTAssertEqual(relay9.observe(container: container(0, [UInt8(9)]), peerHandle: [1]), .rejected)
    let (relay10, _, enin10, _, _, _) = fixture(); enin10.value = 10
    XCTAssertEqual(relay10.observe(container: container(0, [UInt8(10)]), peerHandle: [1]), .accepted)
    let (relay11, _, enin11, _, _, _) = fixture(); enin11.value = 11
    XCTAssertEqual(relay11.observe(container: container(0, [UInt8(11)]), peerHandle: [1]), .accepted)
  }
  func testThirtyThreeHandlesSaturateAndCancelContention() {
    let (relay, clock, _, _, sink, _) = fixture(); let bytes = container(1, [4])
    XCTAssertEqual(relay.observe(container: bytes, peerHandle: [0]), .accepted)
    for i in 1...32 { XCTAssertEqual(relay.observe(container: bytes, peerHandle: [UInt8(i)]), .duplicate) }
    relay.advance(); clock.now += 15_001; relay.advance(); XCTAssertTrue(sink.served.isEmpty)
  }
  /// P1: a saturated handle set (33rd handle) must expire after T=30s so an
  /// inactive candidate can be re-elected once local density is stale.
  func testSaturationExpiresAfterDensityWindow() {
    let (relay, clock, _, _, sink, _) = fixture(); let bytes = container(1, [4])
    XCTAssertEqual(relay.observe(container: bytes, peerHandle: [0]), .accepted)
    for i in 1...32 { XCTAssertEqual(relay.observe(container: bytes, peerHandle: [UInt8(i)]), .duplicate) }
    relay.advance(); clock.now += 15_001; relay.advance(); XCTAssertTrue(sink.served.isEmpty)
    clock.now += 30_000; relay.advance()
    finishContention(relay, clock)
    XCTAssertFalse(sink.served.isEmpty)
  }
  /// P1 (round 3): spec line 231 -- "further handles saturate r >= k without
  /// being retained." Retain must never evict a live retained handle at the
  /// 32 cap: 32 honest handles at t=0, then 100 Sybil handles at t=1, must
  /// leave the original 32 as the retained set (still saturating r >= k at
  /// t=2), and only once every retained handle AND the overflow marker have
  /// aged out of the T=30s window does r fall to 0.
  func testSybilFloodDoesNotEvictRetainedHandles() {
    let (relay, clock, _, _, sink, _) = fixture(); let bytes = container(1, [4])
    XCTAssertEqual(relay.observe(container: bytes, peerHandle: [0]), .accepted)
    for i in 1...32 { XCTAssertEqual(relay.observe(container: bytes, peerHandle: [UInt8(i)]), .duplicate) }
    clock.now = 1
    for i in 100..<200 { XCTAssertEqual(relay.observe(container: bytes, peerHandle: [UInt8(i)]), .duplicate) }
    clock.now = 2
    relay.advance() // epoch 0 decision: the 32 honest handles are still retained -> r >= k, stays silent
    XCTAssertFalse(relay.isServing)
    clock.now = 31_000
    relay.advance() // epoch 1: honest handles (aged at t=0) and the overflow marker (aged at t=1) both expired -> r=0
    clock.now += 15_001
    relay.advance()
    XCTAssertTrue(relay.isServing)
  }
  /// P1 (round 3): saturation expires T after the last non-retained
  /// observation, not stickily. 32 handles at t=0, a 33rd (overflow, not
  /// retained per spec line 231) at t=29s: at t=30s still saturated (the
  /// overflow marker is within T of t=30), but once both the original 32
  /// (aged out at t=30) and the overflow marker (aged out at t=59) have
  /// expired, r=0 and relay must enter.
  func testSaturationWindowTracksOverflowNotStickyFlag() {
    let (relay, clock, _, _, sink, _) = fixture(); let bytes = container(1, [9])
    XCTAssertEqual(relay.observe(container: bytes, peerHandle: [0]), .accepted)
    for i in 1...32 { XCTAssertEqual(relay.observe(container: bytes, peerHandle: [UInt8(i)]), .duplicate) }
    clock.now = 29_000
    XCTAssertEqual(relay.observe(container: bytes, peerHandle: [33]), .duplicate)
    clock.now = 30_000
    relay.advance() // decision epoch 1: overflow (t=29s) is still within T of t=30s -> stays silent
    XCTAssertFalse(relay.isServing)
    clock.now = 60_000
    relay.advance() // decision epoch 2 (past t=59s): both the 32 handles and the overflow marker have expired -> r=0
    clock.now += 15_001
    relay.advance()
    XCTAssertTrue(relay.isServing)
  }
  /// P1: selection rule 1 — the joined event's verified envelope wins over a
  /// lower-hop, earlier-verified competitor once a reselection actually runs
  /// (the five-minute pin holds the original choice until then, per spec).
  func testSelectionPrefersJoinedEventOverLowerHop() {
    let (relay, clock, _, verifier, sink, joined) = fixture()
    verifier.result = .registryVerified(eventId: [9], validFromEnin: 10, validThroughEnin: 600, relayExpiresAtEnin: 22)
    XCTAssertEqual(relay.observe(container: container(0, [1]), peerHandle: [1]), .accepted)
    joined.eventId = [42]
    verifier.result = .registryVerified(eventId: [42], validFromEnin: 10, validThroughEnin: 600, relayExpiresAtEnin: 22)
    XCTAssertEqual(relay.observe(container: container(1, [2]), peerHandle: [2]), .accepted)
    clock.now = 300_001
    relay.advance() // pin expired: reselection now compares both candidates
    finishContention(relay, clock)
    XCTAssertEqual(sink.served.last.map { Array($0[4...]) }, [2])
  }
  /// P1: lastDecisionEpoch must not survive a selection switch — a newly
  /// selected candidate must still get a decision within the same wall-clock
  /// epoch that its predecessor was decided in.
  func testDecisionEpochResetsOnSelectionSwitch() {
    let (relay, clock, enin, verifier, sink, _) = fixture()
    verifier.result = .registryVerified(eventId: [1], validFromEnin: 10, validThroughEnin: 22, relayExpiresAtEnin: 11)
    XCTAssertEqual(relay.observe(container: container(0, [1]), peerHandle: [1]), .accepted)
    relay.advance() // epoch 0 decision for candidate A (r=0, guaranteed contention entry)
    enin.value = 11 // candidate A falls out of [validFrom, expires)
    verifier.result = .registryVerified(eventId: [2], validFromEnin: 10, validThroughEnin: 22, relayExpiresAtEnin: 22)
    XCTAssertEqual(relay.observe(container: container(0, [2]), peerHandle: [2]), .accepted)
    relay.advance() // still epoch 0: must expire A, reset the epoch, and decide for B
    clock.now += 15_001
    relay.advance() // B's contention window (<=15s) must have completed by now
    XCTAssertTrue(relay.isServing)
    XCTAssertEqual(sink.served.last.map { Array($0[4...]) }, [2])
  }
  /// P1: a cached candidate must be re-checked against the full half-open
  /// window, both on duplicate short-circuit and in advance(), not just its
  /// upper bound — a clock regression below validFrom must deselect it.
  func testCachedCandidateRechecksFullWindowOnDuplicateAndAdvance() {
    let (relay, clock, enin, _, _, _) = fixture()
    enin.value = 15
    XCTAssertEqual(relay.observe(container: container(0, [1]), peerHandle: [1]), .accepted)
    finishContention(relay, clock); XCTAssertTrue(relay.isServing)
    // Advance() must deselect once ENIN regresses below validFrom, not just at/after expiry.
    enin.value = 5
    relay.advance()
    XCTAssertFalse(relay.isServing)
    // The duplicate short-circuit must also re-check the window: this observation is
    // now out of [validFrom, expires) and must be rejected, not treated as a duplicate.
    enin.value = 15
    XCTAssertEqual(relay.observe(container: container(0, [1]), peerHandle: [1]), .accepted)
    enin.value = 5
    XCTAssertEqual(relay.observe(container: container(0, [1]), peerHandle: [2]), .rejected)
  }
  func testLeaseRenewalAndTeardownPaths() {
    let (relay, clock, enin, _, sink, _) = fixture(); XCTAssertEqual(relay.observe(container: container(0, [5]), peerHandle: [1]), .accepted)
    finishContention(relay, clock); XCTAssertTrue(relay.isServing)
    clock.now += 30_000; relay.advance(); clock.now += 15_001; relay.advance(); XCTAssertGreaterThanOrEqual(sink.served.count, 2)
    enin.value = 22; relay.advance(); XCTAssertFalse(relay.isServing); XCTAssertGreaterThan(sink.stops, 0)
  }
  func testContentionCancellationAndNoSensitivePublicOutput() throws {
    let (relay, clock, _, _, sink, _) = fixture(); let secret: [UInt8] = [7,8,9], handle: [UInt8] = [99]
    XCTAssertEqual(relay.observe(container: container(0, [6]), peerHandle: handle), .accepted); relay.advance()
    for i in 0..<3 { _ = relay.observe(container: container(1, [6]), peerHandle: [UInt8(i)]) }
    clock.now += 15_001; relay.advance(); XCTAssertTrue(sink.served.isEmpty)
    // Once the competing handles expire, a fresh decision at r=0 must actually serve.
    clock.now = 30_000
    relay.advance()
    _ = relay.observe(container: container(1, [6]), peerHandle: handle)
    clock.now += 15_001
    relay.advance()
    XCTAssertTrue(relay.isServing, "the output checks must run during an active lease")
    let publicBytes = try XCTUnwrap(sink.served.last, "the output checks require a served container")
    XCTAssertFalse(publicBytes.indices.contains { publicBytes[$0...].starts(with: secret) }, "served bytes must not contain the election seed material")
    XCTAssertFalse(publicBytes.indices.contains { publicBytes[$0...].starts(with: handle) }, "served bytes must not contain the peer handle")

    // Swift's Mirror exposes stored fields regardless of access control and cannot enumerate
    // methods. Inspect public declaration names for the Kotlin public-method check's analogue;
    // input parameter names (peerHandle/randomnessSeedMaterial) are intentionally not outputs.
    let package = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let source = try String(contentsOf: package.appendingPathComponent("Sources/BarnardCore/BarnardParticipantRelay.swift"), encoding: .utf8)
    // Setter visibility and member modifiers do not make a public getter or method private.
    let members = try NSRegularExpression(pattern: #"\bpublic\s+(?:(?:(?:private|fileprivate|internal|package)\s*\(\s*set\s*\)|final|static|class|nonisolated|override|lazy|weak|unowned)\s+)*(?:func|var|let)\s+(\w+)"#)
    let names = members.matches(in: source, range: NSRange(source.startIndex..., in: source)).map {
      (source as NSString).substring(with: $0.range(at: 1))
    }
    XCTAssertEqual(Set(names), ["observe", "advance", "invalidateDefinition", "signatureFailed", "hostStop", "isServing"], "the public relay surface must not expose handles, election secrets or neighborhood counts")
  }
  func testSharedRelayHopAndDensityVectors() throws {
    let hop = try vectors("relay-hop-dedup"), density = try vectors("density-decisions")
    XCTAssertEqual(hop["format_version"], "03"); XCTAssertEqual(hop["relay_lifetime_enins"], "12"); XCTAssertEqual(hop["handle_cap"], "32")
    XCTAssertEqual(density["k"], "3")
    let envelope = bytes(hop["envelope"]!)
    let zeroContainer = bytes(hop["hop_zero_container"]!), oneContainer = bytes(hop["hop_one_container"]!), twoContainer = bytes(hop["hop_two_container"]!)
    XCTAssertEqual(zeroContainer, container(0, envelope)); XCTAssertEqual(oneContainer, container(1, envelope)); XCTAssertEqual(twoContainer, container(2, envelope))

    // hop 0 -> 1
    do {
      let (relay, clock, _, _, sink, _) = fixture()
      XCTAssertEqual(relay.observe(container: zeroContainer, peerHandle: [1]), .accepted)
      finishContention(relay, clock)
      XCTAssertEqual(sink.served.last, bytes(hop["served_from_zero"]!))
    }
    // hop 1 -> 2
    do {
      let (relay, clock, _, _, sink, _) = fixture()
      XCTAssertEqual(relay.observe(container: oneContainer, peerHandle: [1]), .accepted)
      finishContention(relay, clock)
      XCTAssertEqual(sink.served.last, bytes(hop["served_from_one"]!))
    }
    // hop 2 -> no output
    do {
      let (relay, clock, _, _, sink, _) = fixture()
      XCTAssertEqual(relay.observe(container: twoContainer, peerHandle: [1]), .accepted)
      finishContention(relay, clock)
      XCTAssertTrue(sink.served.isEmpty)
    }
    // enter/keep decisions for r = 0...4
    let window = Int64(density["window_ms"]!)!, contentionMax = Int64(density["contention_max_ms"]!)!, k = Int(density["k"]!)!
    for r in 0...4 {
      let enterNumerator = Int(density["r\(r)_enter_numerator"]!)!, keepNumerator = Int(density["r\(r)_keep_numerator"]!)!
      XCTAssertEqual(enterNumerator, max(0, k - r))
      XCTAssertEqual(keepNumerator, k)
      let (relay, clock, _, _, _, _) = fixture()
      // Establish the candidate at hop 0 (direct source) so accepting it does not
      // itself retain a handle -- only hop-positive relay sources count toward r.
      XCTAssertEqual(relay.observe(container: container(0, [UInt8(r)]), peerHandle: [1]), .accepted)
      for i in 0..<r { XCTAssertEqual(relay.observe(container: container(1, [UInt8(r)]), peerHandle: [UInt8(100 + i)]), .duplicate) }
      relay.advance()
      clock.now += contentionMax + 1
      relay.advance()
      let entered = relay.isServing
      let expectEnter = enterNumerator > 0
      XCTAssertEqual(entered, expectEnter, "r=\(r) enter decision mismatch")
    }

    // Keep-phase: entry only ever happens at r < k (see the enter-phase loop
    // above), so r=3,4 can never be reached by driving entry with a live r.
    // Instead force a guaranteed entry at r=0 (r0_enter_numerator makes
    // pEnter=1) and then, independently, populate r handles just before the
    // lease boundary so they are still inside the 30s window at the exact
    // instant the keep decision runs -- this is what lets r=3,4 actually
    // reach the keep formula instead of being pruned to r=0 by a full-window
    // advance before the check (round-2 P2).
    for r in 0...(k + 1) {
      let (relay, clock, _, _, _, _) = fixture()
      XCTAssertEqual(relay.observe(container: container(0, [UInt8(210 + r)]), peerHandle: [1]), .accepted)
      relay.advance()
      clock.now += contentionMax + 1
      relay.advance()
      XCTAssertTrue(relay.isServing, "keep-phase entry at r=0 must be guaranteed")
      clock.now += window - 1
      for i in 0..<r { XCTAssertEqual(relay.observe(container: container(1, [UInt8(210 + r)]), peerHandle: [UInt8(150 + i)]), .duplicate) }
      clock.now += 1 // now == activeUntil: triggers the keep decision at this exact r
      relay.advance()
      clock.now += contentionMax + 1
      relay.advance()
      // pKeep = min(1, k/(r+1)) picks a keep candidate whenever r*_keep_numerator > 0,
      // but Advertise only actually restarts if r < k at the end of the contention
      // delay (advance()'s shared `relayCount(now) < 3` gate) -- both must hold.
      let keepNumerator = Int(density["r\(r)_keep_numerator"] ?? "\(k)") ?? k
      let expectKeep = keepNumerator > 0 && r < k
      XCTAssertEqual(relay.isServing, expectKeep, "r=\(r) keep decision mismatch")
    }
  }
}
