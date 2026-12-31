// Use of this source code is governed by a BSD-style license.

import Foundation

/// Everything the device-lab orchestrator reads comes through here.
///
/// The contract is line oriented on stdout: one JSON object per engine event,
/// plus plain `BARNARD_MACHOST_*` marker lines, and exactly one `RESULT=` line
/// as the last thing printed. stdout is set line buffered because the
/// orchestrator backgrounds this process with stdout redirected to a file,
/// where the C library would otherwise buffer 4 KiB at a time and the markers
/// would not appear until exit.
final class LabReporter {
  private let logHandle: FileHandle?

  init(logPath: String?) throws {
    setvbuf(stdout, nil, _IOLBF, 0)

    guard let logPath else {
      logHandle = nil
      return
    }
    let url = URL(fileURLWithPath: logPath)
    let manager = FileManager.default
    try manager.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    if !manager.fileExists(atPath: url.path) {
      try Data().write(to: url, options: .withoutOverwriting)
    }
    let handle = try FileHandle(forWritingTo: url)
    // Pipes and devices such as /dev/stdout cannot be truncated.
    if try manager.attributesOfItem(atPath: url.resolvingSymlinksInPath().path)[.type] as? FileAttributeType == .typeRegular {
      try handle.truncate(atOffset: 0)
    }
    logHandle = handle
  }

  /// Prints a JSON line for an engine event. The `--log` file receives the
  /// JSON lines only; markers and `RESULT=` stay on stdout, which is what the
  /// orchestrator greps.
  func emitJson(_ payload: [String: Any]) {
    let line = Self.encode(payload)
    print(line)
    if let logHandle, let data = (line + "\n").data(using: .utf8) {
      do {
        try logHandle.write(contentsOf: data)
      } catch {
        emitResult("ERROR", "log write failed")
        exit(LabExit.harness.rawValue)
      }
    }
  }

  func emitMarker(_ line: String) {
    print(line)
  }

  /// The last line of every run, on every exit path.
  func emitResult(_ verdict: String, _ detail: String) {
    do {
      try logHandle?.close()
    } catch {
      print("RESULT=ERROR log close failed")
      exit(LabExit.harness.rawValue)
    }
    print("RESULT=\(verdict) \(detail)")
  }

  private static func encode(_ payload: [String: Any]) -> String {
    // A non-encodable value would throw inside JSONSerialization, and losing
    // an event line is worse for the orchestrator than a degraded one.
    guard JSONSerialization.isValidJSONObject(payload),
      let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]),
      let text = String(data: data, encoding: .utf8)
    else {
      let type = (payload["type"] as? String) ?? "unknown"
      return "{\"type\":\"\(type)\",\"encodeFailed\":true}"
    }
    return text
  }
}
