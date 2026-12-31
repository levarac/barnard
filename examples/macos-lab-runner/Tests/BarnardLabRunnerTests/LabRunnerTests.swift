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
    XCTAssertNoThrow(try LabReporter(logPath: "/dev/null"))
  }

  func testHelpAndInvalidArgumentsLeaveLogIntact() throws {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: file) }
    try "keep".write(to: file, atomically: true, encoding: .utf8)
    let products = Bundle(for: LabRunnerTests.self).bundleURL.deletingLastPathComponent()
    for (flag, status) in [("--help", Int32(0)), ("--invalid", Int32(1))] {
      let process = Process()
      process.executableURL = products.appendingPathComponent("BarnardLabRunner")
      process.arguments = ["--log", file.path, flag]
      try process.run()
      process.waitUntilExit()
      XCTAssertEqual(process.terminationStatus, status)
      XCTAssertEqual(try String(contentsOf: file), "keep")
    }
  }

  func testBlockedRadioCannotPassZeroPeerHold() {
    func result(_ expected: Int, blocker: String? = nil) -> LabExit {
      LabRunner.timeoutResult(found: 0, expected: expected, seconds: 10, blocker: blocker).0
    }
    XCTAssertEqual(result(0, blocker: "pending"), .bluetoothUnavailable)
    XCTAssertEqual(result(0), .pass)
    XCTAssertEqual(result(1), .rendezvousNotMet)
  }
}
