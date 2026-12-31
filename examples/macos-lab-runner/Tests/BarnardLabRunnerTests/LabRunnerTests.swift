import Foundation
import XCTest
@testable import BarnardLabRunner

final class LabRunnerTests: XCTestCase {
  func testRelayAcceptsBareEnvelopeUntilSignedExpiry() throws {
    let root = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let vectors = try String(contentsOf: root.appendingPathComponent("test-vectors/b005-envelope-v2.txt"))
    let line = try XCTUnwrap(vectors.split(separator: "\n").first { $0.hasPrefix("v1_envelope=") })
    let hex = line.dropFirst("v1_envelope=".count)
    let bytes = try stride(from: 0, to: hex.count, by: 2).map {
      try XCTUnwrap(UInt8(hex.dropFirst($0).prefix(2), radix: 16))
    }
    let verifier = LabPermissiveRelayVerifier()
    guard case let .registryVerified(_, _, through, expires) =
      verifier.verifyRelayEnvelope(bytes, currentEnin: 6_000_000)
    else { return XCTFail("valid signed envelope rejected") }
    XCTAssertEqual(through, 6_000_010)
    XCTAssertEqual(expires, 6_000_002)
    guard case .rejected = verifier.verifyRelayEnvelope(bytes, currentEnin: expires)
    else { return XCTFail("expired lease accepted") }
  }

  func testLogCreatesParentsAndReportsInvalidDestination() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: root) }
    let file = root.appendingPathComponent("nested/events.jsonl")
    let reporter = try LabReporter(logPath: file.path)
    reporter.emitJson(["type": "test"])
    XCTAssertEqual(try String(contentsOf: file), "{\"type\":\"test\"}\n")
    XCTAssertThrowsError(try LabReporter(logPath: file.appendingPathComponent("child").path))
  }
}
