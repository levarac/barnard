import Flutter
import XCTest
import barnard

class RunnerTests: XCTestCase {

  func testCapabilities() {
    let plugin = BarnardPlugin()
    let done = expectation(description: "capabilities returned")
    plugin.handle(FlutterMethodCall(methodName: "getCapabilities", arguments: nil)) { result in
      let capabilities = result as? [String: Any]
      XCTAssertEqual(capabilities?["supportedTransports"] as? [String], ["ble"])
      XCTAssertEqual(capabilities?["supportsGattFallback"] as? Bool, true)
      done.fulfill()
    }
    waitForExpectations(timeout: 1)
  }

  func testPlatformVersionIsUnsupported() {
    let plugin = BarnardPlugin()

    let call = FlutterMethodCall(methodName: "getPlatformVersion", arguments: [])

    let resultExpectation = expectation(description: "result block must be called.")
    plugin.handle(call) { result in
      XCTAssertTrue((result as AnyObject?) === FlutterMethodNotImplemented)
      resultExpectation.fulfill()
    }
    waitForExpectations(timeout: 1)
  }

}
