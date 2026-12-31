// Use of this source code is governed by a BSD-style license.

import Foundation
import VenueEnvelopeProducerKit

/// Emits one real, signed B005 v2 envelope container from a JSON field descriptor.
///
/// This tool does not run a ceremony and does not generate keys -- see
/// `tools/venue-envelope-producer/README.md`. It runs exactly the four-call chain
/// `VenueEnvelopeProducer.produce` wraps, so its only job is turning already-decided fields and
/// an already-held private key into the bytes a venue device broadcasts.
func fail(_ message: String) -> Never {
  FileHandle.standardError.write(Data((message + "\n").utf8))
  exit(1)
}

let arguments = CommandLine.arguments
if arguments.count == 2 && arguments[1] == "--signed-envelope-stdin" {
  func runDriver() -> Int32 {
    var frame = [UInt8]()
    defer { VenueEnvelopeProducerDriver.zeroize(&frame) }
    // Read the length first, then at most one byte beyond the declared frame.
    var limit = 4
    do {
      while frame.count < limit {
        guard let chunk = try FileHandle.standardInput.read(upToCount: limit - frame.count),
          !chunk.isEmpty else { break }
        frame.append(contentsOf: chunk)
        if frame.count == 4 {
          let length = frame.reduce(0) { ($0 << 8) | Int($1) }
          if length > VenueEnvelopeProducerDriver.maxDescriptorBytes { break }
          limit = 4 + length + 32 + 1
        }
      }
    } catch {
      FileHandle.standardError.write(Data("refused: input read failed\n".utf8))
      return 1
    }
    switch VenueEnvelopeProducerDriver.produceSignedEnvelope(from: frame) {
    case .failure(let error):
      FileHandle.standardError.write(Data(("refused: \(error)\n").utf8))
      return 1
    case .success(let output):
      print(VenueEnvelopeProducerDriver.outputJSON(output))
      return 0
    }
  }
  exit(runDriver())
}
guard arguments.count == 2 else {
  fail("usage: venue-envelope-producer <input.json>\n\nSee tools/venue-envelope-producer/README.md for the JSON shape.")
}

let inputPath = arguments[1]
guard let inputData = FileManager.default.contents(atPath: inputPath) else {
  fail("could not read \(inputPath)")
}

let input: VenueEnvelopeProducerInput
do {
  input = try JSONDecoder().decode(VenueEnvelopeProducerInput.self, from: inputData)
} catch {
  fail("could not parse \(inputPath) as a VenueEnvelopeProducerInput: \(error)")
}

switch VenueEnvelopeProducer.produce(input) {
case .failure(let error):
  fail("refused: \(error)")
case .success(let output):
  print(output.container.map { String(format: "%02x", $0) }.joined())
  FileHandle.standardError.write(Data((
    "eventId=\(output.eventId.map { String(format: "%02x", $0) }.joined())\n"
    + "signerPublicKey=\(output.signerPublicKeyHex)\n"
    + "containerBytes=\(output.container.count)\n"
  ).utf8))
}
