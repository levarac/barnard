import Foundation
import XCTest
@testable import BarnardCore

private struct TestNameValidator: BarnardB005DisplayNameNormalizing {
  func isNormalizedNFC(_ value: String) -> Bool {
    // Mirrors the production `BarnardB005NativeDisplayNameNormalizer`: Swift's `String.==`
    // compares Unicode canonical equivalence, so it never rejects decomposed input. Compare
    // UTF-8 bytes instead to actually detect a non-NFC form.
    Array(value.precomposedStringWithCanonicalMapping.utf8) == Array(value.utf8)
  }
}

final class BarnardB005EnvelopeV2Tests: XCTestCase {
  private let nameValidator = TestNameValidator()
  func testStructureRejectsInvalidMaxRelayHopsAtAPlus15() throws {
    let v = try load()
    for key in ["v1_container", "v2_container"] {
      let container = hex(v[key]!)
      let n = Int(container[4 + 73])
      let a = 74 + 33 * n
      let maxRelayHopsOffset = 4 + a + 15 // Include the four-byte container header.
      XCTAssertEqual(container[maxRelayHopsOffset], 2, key)
      XCTAssertNil(BarnardB005EnvelopeV2.validateStructure(container: container), key)
      for value in UInt8.min...UInt8.max where value != 2 {
        var mutation = container
        mutation[maxRelayHopsOffset] = value
        XCTAssertEqual(BarnardB005EnvelopeV2.validateStructure(container: mutation), .maxRelayHops, "\(key): maxRelayHops=\(value)")
      }
    }
  }

  func testSharedVectorsAndBoundaries() throws {
    let v = try load()
    let key = hex(v["authority_public_key"]!)
    XCTAssertEqual(hexString(BarnardB005EnvelopeV2.eventKeySetBytes([key])!), v["event_key_set_bytes"])
    XCTAssertEqual(hexString(BarnardB005EnvelopeV2.keySetDigest([key])!), v["event_key_set_digest"])
    XCTAssertEqual(hexString(BarnardB005EnvelopeV2.computeEventId(registrar: hex(v["registrar"]!), anchorOperator: hex(v["anchor_operator"]!), nonce: hex(v["nonce"]!), keySetDigest: hex(v["event_key_set_digest"]!))!), v["event_id"])
    XCTAssertEqual(hexString(BarnardB005EnvelopeV2.openEventCodeHash(eventId: Array(0...31))!), "6c86c6aac5fb24bc")
    let first = hex(v["v1_container"]!), second = hex(v["v2_container"]!)
    XCTAssertEqual(BarnardB005EnvelopeV2.verify(container: first, currentEnin: 6_000_000, nameValidator: nameValidator)?.receiverState, .RADIO_SELF_VERIFIED)
    XCTAssertEqual(BarnardB005EnvelopeV2.verify(container: second, currentEnin: 6_000_000, nameValidator: nameValidator)?.receiverState, .RADIO_SELF_VERIFIED)
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: first, currentEnin: 5_999_989, nameValidator: nameValidator))
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: first, currentEnin: 6_000_001, nameValidator: nameValidator))
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: first, currentEnin: 6_000_002, nameValidator: nameValidator))
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: first, currentEnin: nil, nameValidator: nameValidator))
    for i in 4..<first.count {
      var mutation = first; mutation[i] ^= 1
      XCTAssertNil(BarnardB005EnvelopeV2.verify(container: mutation, currentEnin: 6_000_000, nameValidator: nameValidator), "mutation at \(i)")
    }
    for i in 4..<second.count {
      var mutation = second; mutation[i] ^= 1
      XCTAssertNil(BarnardB005EnvelopeV2.verify(container: mutation, currentEnin: 6_000_000, nameValidator: nameValidator), "v2 mutation at \(i)")
    }
  }

  func testNegativeCensusV2PayloadIsRejected() throws {
    let v = try load()
    let length = Int(v["neg_census_v2_payload_length"]!)!
    var payload = hex(v["neg_census_v2_prefix"]!)
    payload += [UInt8](repeating: 0, count: length - payload.count)
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: payload, currentEnin: 6_000_000, nameValidator: nameValidator))
  }

  func testDisplayNameRejectsInvalidUTF8WithoutThrowing() throws {
    let v = try load()
    var container = hex(v["v1_container"]!)
    // Name starts at container offset 4 (container header) + 1 (envelopeVersion) + 20 + 20 + 32 + 1 (n)
    // + 33*n (keys) + 25 (a offset into fixed window fields) = 136 for vector 1 (n = 1).
    let nameStart = 136
    let recoverer = AlwaysAcceptingRecoverer(key: hex(v["authority_public_key"]!))
    container[nameStart] = 0x58
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))
    container[nameStart] = 0xff // invalid UTF-8 lead byte, same length as the original name
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator))
  }

  func testDisplayNameRejectsNonNFCFormWithoutFalsePositive() throws {
    let v = try load()
    var container = hex(v["v1_container"]!)
    let nameStart = 136, nameLength = 58
    // Decomposed Hangul jamo U+1100 U+1161 (6 bytes) normalizes under NFC to the single
    // precomposed syllable U+AC00 (3 bytes) -- neither codepoint falls in the U+0300-U+036F
    // combining-diacritic range the old ad-hoc check used, so this is a case the old check
    // would have wrongly accepted. The correct NFC check MUST reject it.
    let decomposedJamo: [UInt8] = [0xe1, 0x84, 0x80, 0xe1, 0x85, 0xa1]
    var name = decomposedJamo
    name += [UInt8](repeating: UInt8(ascii: "x"), count: nameLength - decomposedJamo.count)
    // Hold recovery constant so the stale signature cannot mask a missing NFC check.
    let recoverer = AlwaysAcceptingRecoverer(key: hex(v["authority_public_key"]!))
    let range = nameStart..<(nameStart + nameLength)
    container.replaceSubrange(range, with: [UInt8](repeating: 0x78, count: nameLength))
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))
    container.replaceSubrange(range, with: name)
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator))
  }

  /// Replacing certificate bytes invalidates the outer signature. Keep checking the
  /// certificate with the native backend and supply the delegate only for that outer signature.
  private struct VectorDelegateRecoverer: BarnardB005PublicKeyRecovering {
    let outerR: [UInt8]
    let delegate: [UInt8]
    private let certificate: any BarnardB005PublicKeyRecovering

    init(_ vectors: [String: String], hex: (String) -> [UInt8],
         certificate: any BarnardB005PublicKeyRecovering = BarnardB005NativeRecoverer()) {
      self.certificate = certificate
      outerR = Array(hex(vectors["v2_container"]!).suffix(65).prefix(32))
      delegate = hex(vectors["v2_delegate_public_key"]!)
    }

    func isValidCompressedKey(_ key: [UInt8]) -> Bool { certificate.isValidCompressedKey(key) }
    func recover(recoveryId: Int, r: [UInt8], s: [UInt8], digest: [UInt8]) -> [UInt8]? {
      if r == outerR { return delegate }
      return certificate.recover(recoveryId: recoveryId, r: r, s: s, digest: digest)
    }
  }

  func testParallaxSubstitutedKeySetIsRejected() throws {
    let v = try load()
    // Spec 122's parallax negative list also names "substituted key set": swap the single
    // authority key embedded in vector 2's own envelope for Parallax's substitutedEventKeySetHex
    // key (same 33-byte compressed layout, same cert kept verbatim) so the cert's own eventId
    // no longer matches the eventId recomputed from the (now different) embedded key set.
    let neg = try loadFile("test-vectors/parallax-delegation-cert-v1.txt")
    let originalKeyHex = v["authority_public_key"]!
    let substitutedKeyHex = neg["neg_substituted_event_key"]!
    let container = v["v2_container"]!
    XCTAssertEqual(container.components(separatedBy: originalKeyHex).count - 1, 1, "expected exactly one occurrence of the authority key")
    let mutated = hex(container.replacingOccurrences(of: originalKeyHex, with: substitutedKeyHex))
    let recoverer = VectorDelegateRecoverer(v, hex: hex)
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: mutated, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))

    // Keep the original signer (and its kid) and use gated mode to isolate the
    // certificate eventId check from the open event-code hash check.
    var envelope = hex(v["v2_envelope"]!)
    envelope[107] = 1
    let control = try XCTUnwrap(BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 1, signedEnvelope: envelope))
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: control, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))
    envelope[73] = 2
    envelope.insert(contentsOf: hex(substitutedKeyHex), at: 74)
    let expanded = try XCTUnwrap(BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 1, signedEnvelope: envelope))
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: expanded, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: mutated, currentEnin: 6_000_000, nameValidator: nameValidator))
  }

  func testParallaxDelegationCertPositiveAndNegativeVectors() throws {
    let v = try load()
    let neg = try loadFile("test-vectors/parallax-delegation-cert-v1.txt")
    let second = v["v2_container"]!
    let envelopeHex = v["v2_envelope"]!
    let oldCert = v["v2_delegation_cert"]!

    func container(withCertHex certHex: String) -> [UInt8]? {
      guard let range = envelopeHex.range(of: oldCert) else { return nil }
      var replaced = envelopeHex
      replaced.replaceSubrange(range, with: certHex)
      var envelope = hex(replaced)
      let certByteOffset = envelopeHex.distance(from: envelopeHex.startIndex, to: range.lowerBound) / 2
      envelope[certByteOffset - 1] = UInt8(certHex.count / 2)
      return BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 1, signedEnvelope: envelope)
    }

    // Positive: the parallax bundle's positive fixture is byte-identical to vector 2's own cert.
    XCTAssertEqual(neg["pos_signed_delegation_cert"], oldCert)
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: hex(second), currentEnin: 6_000_000, nameValidator: nameValidator))

    let recoverer = VectorDelegateRecoverer(v, hex: hex)
    let control = try XCTUnwrap(container(withCertHex: oldCert))
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: control, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))
    for key in ["neg_inverted_window", "neg_zero_roles", "neg_unassigned_role", "neg_unknown_version",
                "neg_unknown_field", "neg_missing_window", "neg_wrong_event", "neg_foreign_signer",
                "neg_corrupt_signature"] {
      guard let container = container(withCertHex: neg[key]!) else {
        XCTFail("\(key): could not build substitute container")
        continue
      }
      XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer), key)
      XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator), key)
    }
  }

  // MARK: - Signed relay expiry and the structural scheduling accessor (barnard#197, #203)

  /// `verify` parses `relayExpiresAtEnin`, enforces `currentEnin < relayExpiresAtEnin <=
  /// validThroughEnin` and the 12-ENIN cap against it, and now carries it on the receipt instead
  /// of discarding it. Asserted against the committed conformance vector, so a value that
  /// disagrees with the vector fails.
  func testVerifiedEnvelopeExposesSignedWindowFromVector() throws {
    let v = try load()
    guard let verified = BarnardB005EnvelopeV2.verify(container: hex(v["v1_container"]!), currentEnin: 6_000_000, nameValidator: nameValidator) else {
      return XCTFail("expected the v1 vector container to verify")
    }
    XCTAssertEqual(verified.relayExpiresAtEnin, Int64(v["v1_relay_expires_at_enin"]!)!, "relayExpiresAtEnin must match the vector")
    XCTAssertEqual(verified.validFromEnin, Int64(v["v1_valid_from_enin"]!)!, "validFromEnin must match the vector")
    XCTAssertEqual(verified.validThroughEnin, Int64(v["v1_valid_through_enin"]!)!, "validThroughEnin must match the vector")
    XCTAssertEqual(verified.eninSeconds, UInt16(v["v1_enin_seconds"]!)!, "eninSeconds must match the vector")

    // The relay window is half-open, so the expiry ENIN itself is outside it while the one before
    // it is inside -- the property a host leases against.
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: hex(v["v1_container"]!), currentEnin: verified.relayExpiresAtEnin - 1, nameValidator: nameValidator), "the ENIN before expiry is still relayable")
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: hex(v["v1_container"]!), currentEnin: verified.relayExpiresAtEnin, nameValidator: nameValidator), "the expiry ENIN itself is not relayable")
  }

  /// The structural accessor reads the same four fields without a signature, a key recovery, a
  /// registry read or a clock. Both vector containers are checked, and each is cross-checked
  /// against `verify`'s own result: the untrusted read and the trusted read go through one offset
  /// table, so they must agree on every field.
  func testSchedulingFieldsMatchVectorAndAgreeWithVerify() throws {
    let v = try load()
    guard let v1 = BarnardB005EnvelopeV2.schedulingFields(container: hex(v["v1_container"]!)) else {
      return XCTFail("expected scheduling fields for the v1 vector container")
    }
    XCTAssertEqual(v1.validFromEnin, Int64(v["v1_valid_from_enin"]!)!)
    XCTAssertEqual(v1.validThroughEnin, Int64(v["v1_valid_through_enin"]!)!)
    XCTAssertEqual(v1.relayExpiresAtEnin, Int64(v["v1_relay_expires_at_enin"]!)!)
    XCTAssertEqual(v1.eninSeconds, UInt16(v["v1_enin_seconds"]!)!)

    for key in ["v1_container", "v2_container"] {
      let container = hex(v[key]!)
      guard let structural = BarnardB005EnvelopeV2.schedulingFields(container: container) else {
        return XCTFail("expected scheduling fields for \(key)")
      }
      guard let verified = BarnardB005EnvelopeV2.verify(container: container, currentEnin: structural.validFromEnin, nameValidator: nameValidator) else {
        return XCTFail("expected \(key) to verify at its own validFromEnin")
      }
      XCTAssertEqual(structural.validFromEnin, verified.validFromEnin, "\(key): validFromEnin")
      XCTAssertEqual(structural.validThroughEnin, verified.validThroughEnin, "\(key): validThroughEnin")
      XCTAssertEqual(structural.relayExpiresAtEnin, verified.relayExpiresAtEnin, "\(key): relayExpiresAtEnin")
      XCTAssertEqual(structural.eninSeconds, verified.eninSeconds, "\(key): eninSeconds")
    }
  }

  /// A malformed container yields no accessor result rather than partial fields. Both a first-guard
  /// rejection (truncation) and a LAST-guard rejection (the length arithmetic, which is the final
  /// check `validateStructure` runs) are exercised, so "no partial fields" is not tested only at
  /// the point where nothing has been read yet.
  func testSchedulingFieldsRejectsMalformedContainerWithoutPartialFields() throws {
    let v = try load()
    let container = hex(v["v1_container"]!)

    XCTAssertNil(BarnardB005EnvelopeV2.schedulingFields(container: []), "empty container")
    XCTAssertNil(BarnardB005EnvelopeV2.schedulingFields(container: Array(container.prefix(120))), "truncated container")

    // Last guard: 165 + 33n + nameLength + certLength must equal the envelope length. The vector
    // is n=1, nameLength=58, certLength=0 summing to 256; raising the certLength byte breaks only
    // that final equality, so every earlier structural check still passes.
    var badCertLength = container
    let certLengthContainerOffset = 4 + 74 + 33 * Int(container[4 + 73]) + 25 + Int(container[4 + 74 + 33 * Int(container[4 + 73]) + 24])
    XCTAssertEqual(BarnardB005EnvelopeV2.validateStructure(container: container), nil, "the unmodified vector container is structurally valid")
    badCertLength[certLengthContainerOffset] = 1
    XCTAssertEqual(BarnardB005EnvelopeV2.validateStructure(container: badCertLength), .fieldLayout, "expected the final length-arithmetic guard to reject")
    XCTAssertNil(BarnardB005EnvelopeV2.schedulingFields(container: badCertLength), "a container failing the last structural guard yields no fields")
  }

  // MARK: - Envelope encoder (barnard#207)

  /// **The load-bearing acceptance.** Re-encoding each committed vector's fields must reproduce
  /// its bytes exactly. This is the half that can actually fail: the vectors were produced by an
  /// independent reference implementation (see the vector file's provenance header), not by this
  /// encoder and not by this repository's decoder, so agreement here is agreement with the spec
  /// rather than with ourselves.
  ///
  /// Vector 1's field values are taken from the **decimal values the vector file states** —
  /// `v1_join_mode`, `v1_enin_seconds`, `v1_valid_from_enin`, `v1_valid_through_enin`,
  /// `v1_relay_expires_at_enin` — so a wrong offset writes a known number in the wrong place and
  /// the bytes diverge.
  ///
  /// Vector 2's window fields are **not stated in the vector file**, which is why they appear
  /// here as literals rather than as parsed values: reading them out of the bytes and writing
  /// them back would be a fixed-point test that a symmetric offset error would satisfy. The
  /// literals below are the values vector 1 states, which vector 2 shares.
  func testEncoderReproducesCommittedVectorsByteForByte() throws {
    let v = try load()
    let sharedKeys = [hex(v["authority_public_key"]!)]

    func fields(displayName: String, cert: [UInt8]) -> BarnardB005EnvelopeFields {
      BarnardB005EnvelopeFields(
        registrar: hex(v["registrar"]!), anchorOperator: hex(v["anchor_operator"]!), nonce: hex(v["nonce"]!),
        authorityKeys: sharedKeys,
        joinMode: UInt8(v["v1_join_mode"]!)!,
        eninSeconds: UInt16(v["v1_enin_seconds"]!)!,
        validFromEnin: UInt32(v["v1_valid_from_enin"]!)!,
        validThroughEnin: UInt32(v["v1_valid_through_enin"]!)!,
        relayExpiresAtEnin: UInt32(v["v1_relay_expires_at_enin"]!)!,
        eventCodeHash: hex(v["event_code_hash"]!),
        eventDisplayName: displayName, delegationCert: cert)
    }

    for (label, name, cert, envelopeKey, sigKey) in [
      ("vector 1 (authority-direct)", v["v1_display_name"]!, [UInt8](), "v1_envelope", "v1_signature_r_s_v"),
      ("vector 2 (delegate)", v["v2_display_name"]!, hex(v["v2_delegation_cert"]!), "v2_envelope", "v2_signature_r_s_v"),
    ] {
      let expected = hex(v[envelopeKey]!)
      guard case .success(let unsigned) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(fields(displayName: name, cert: cert), nameValidator: nameValidator) else {
        return XCTFail("\(label): encoder refused the committed vector's own fields")
      }
      // tbs is the envelope minus its trailing 65-byte signature.
      XCTAssertEqual(unsigned.toBeSigned, Array(expected.dropLast(65)), "\(label): unsigned bytes must match the committed envelope")
      // The digest an issuer signs must match what the vector recorded.
      XCTAssertEqual(unsigned.signatureDigest, hex(v[envelopeKey == "v1_envelope" ? "v1_signature_digest" : "v2_signature_digest"]!), "\(label): signature digest")

      guard case .success(let signed) = BarnardB005EnvelopeV2.assembleSignedEnvelope(toBeSigned: unsigned.toBeSigned, signature: hex(v[sigKey]!)) else {
        return XCTFail("\(label): assembly refused a 65-byte signature")
      }
      XCTAssertEqual(signed, expected, "\(label): assembled envelope must be byte-identical to the committed vector")
    }
  }

  /// The weaker half, kept because it exercises the container boundary the encoder does not own:
  /// a re-encoded vector still verifies. A round-trip proves the encoder and the decoder agree,
  /// which they would even if both were wrong — so it is reported as corroboration, not proof.
  func testEncodedVectorRoundTripsThroughVerify() throws {
    let v = try load()
    let expected = hex(v["v1_envelope"]!)
    guard case .success(let unsigned) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(BarnardB005EnvelopeFields(
      registrar: hex(v["registrar"]!), anchorOperator: hex(v["anchor_operator"]!), nonce: hex(v["nonce"]!),
      authorityKeys: [hex(v["authority_public_key"]!)], joinMode: 0, eninSeconds: 300,
      validFromEnin: 5_999_990, validThroughEnin: 6_000_010, relayExpiresAtEnin: 6_000_002,
      eventCodeHash: hex(v["event_code_hash"]!), eventDisplayName: v["v1_display_name"]!), nameValidator: nameValidator) else {
      return XCTFail("encoder refused vector 1's fields")
    }
    guard case .success(let signed) = BarnardB005EnvelopeV2.assembleSignedEnvelope(toBeSigned: unsigned.toBeSigned, signature: hex(v["v1_signature_r_s_v"]!)),
          let container = BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 0, signedEnvelope: signed) else {
      return XCTFail("assembly or container encoding refused a valid input")
    }
    XCTAssertEqual(container, hex(v["v1_container"]!), "container must match the committed vector")
    guard let verified = BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator) else {
      return XCTFail("a re-encoded committed vector must verify")
    }
    XCTAssertEqual(verified.relayExpiresAtEnin, 6_000_002)
    XCTAssertEqual(verified.eventDisplayName, v["v1_display_name"]!)
  }

  /// The byte at spec 122's `A+15` must be **literally 2** on the wire.
  ///
  /// Asserting it equals `BarnardB005EnvelopeV2.maxRelayHops` would pass whatever that constant
  /// happened to be: it would witness that the encoder uses the constant, not that the constant is
  /// right. The constant is the implementation; the literal is the spec.
  func testEncoderEmitsLiteralMaxRelayHopsByteOnTheWire() throws {
    let v = try load()
    guard case .success(let unsigned) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(vectorOneFields(v), nameValidator: nameValidator) else {
      return XCTFail("encoder refused vector 1's fields")
    }
    let n = Int(unsigned.toBeSigned[73])
    let a = 74 + 33 * n
    XCTAssertEqual(unsigned.toBeSigned[a + 15], 2, "spec 122 pins maxRelayHops at A+15 to 0x02")
    XCTAssertEqual(BarnardB005EnvelopeV2.maxRelayHops, 2, "and the constant must agree with the spec, not the other way round")
  }

  /// Negative cases, each paired with the input that must stay **accepted** — a guard with no such
  /// pair cannot be shown to fire only where it should.
  func testEncoderRefusalsEachHaveAnAcceptedCounterpart() throws {
    let v = try load()
    let base = vectorOneFields(v)

    func with(name: String? = nil, keys: [[UInt8]]? = nil, from: UInt32? = nil, through: UInt32? = nil, expires: UInt32? = nil) -> BarnardB005EnvelopeFields {
      BarnardB005EnvelopeFields(registrar: base.registrar, anchorOperator: base.anchorOperator, nonce: base.nonce,
        authorityKeys: keys ?? base.authorityKeys, joinMode: base.joinMode, eninSeconds: base.eninSeconds,
        validFromEnin: from ?? base.validFromEnin, validThroughEnin: through ?? base.validThroughEnin,
        relayExpiresAtEnin: expires ?? base.relayExpiresAtEnin, eventCodeHash: base.eventCodeHash,
        eventDisplayName: name ?? base.eventDisplayName, delegationCert: base.delegationCert)
    }
    func refusal(_ f: BarnardB005EnvelopeFields) -> BarnardB005EncodeError? {
      if case .failure(let e) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(f, nameValidator: nameValidator) { return e }
      return nil
    }

    // Display name: 65 bytes refused, 64 accepted. The accepted half is what shows the bound is
    // not simply "long names are rejected".
    XCTAssertEqual(refusal(with(name: String(repeating: "a", count: 65))), .displayNameLength, "65-byte name")
    XCTAssertNil(refusal(with(name: String(repeating: "a", count: 64))), "a 64-byte name is the maximum and must be accepted")
    XCTAssertEqual(refusal(with(name: "bad\u{7f}name")), .displayNameCharacters, "DEL is forbidden")
    XCTAssertNil(refusal(with(name: "ok name")), "an ordinary name must be accepted")

    // Keys: descending refused, ascending accepted. Uses gated mode, because two keys change the
    // eventId and so the open-mode code-hash binding would refuse for an unrelated reason.
    // Real compressed points, because the encoder now validates curve membership before ordering:
    // synthetic 33-byte fillers are refused as .keyNotOnCurve and would no longer isolate the
    // ordering rule. The delegate key sorts below the authority key (022f… < 02f9…).
    let lo = hex(v["v2_delegate_public_key"]!), hi = hex(v["authority_public_key"]!)
    func gated(_ keys: [[UInt8]]) -> BarnardB005EnvelopeFields {
      BarnardB005EnvelopeFields(registrar: base.registrar, anchorOperator: base.anchorOperator, nonce: base.nonce,
        authorityKeys: keys, joinMode: 1, eninSeconds: base.eninSeconds, validFromEnin: base.validFromEnin,
        validThroughEnin: base.validThroughEnin, relayExpiresAtEnin: base.relayExpiresAtEnin,
        eventCodeHash: base.eventCodeHash, eventDisplayName: base.eventDisplayName)
    }
    XCTAssertEqual(refusal(gated([hi, lo])), .keyOrder, "descending keys")
    XCTAssertEqual(refusal(gated([lo, lo])), .keyOrder, "duplicate keys are not strictly ascending")
    XCTAssertNil(refusal(gated([lo, hi])), "ascending keys must be accepted")

    // Windows. The brief's suggested accepted counterpart — a window whose bounds are equal — is
    // itself unsatisfiable: verify needs validFrom <= currentEnin < relayExpires <= validThrough,
    // so validFrom == validThrough leaves no currentEnin at all. The correct counterpart is the
    // MINIMAL satisfiable window, a one-ENIN relay lifetime.
    XCTAssertEqual(refusal(with(from: 100, through: 50, expires: 60)), .validityWindow, "inverted window")
    XCTAssertEqual(refusal(with(from: 100, through: 100, expires: 100)), .validityWindow, "equal bounds leave no servable ENIN")
    XCTAssertEqual(refusal(with(from: 100, through: 200, expires: 100)), .validityWindow, "relay expiry at the window start")
    XCTAssertNil(refusal(with(from: 100, through: 101, expires: 101)), "the minimal satisfiable window must be accepted")
    XCTAssertEqual(refusal(with(from: 100, through: 200, expires: 113)), .relayLifetime, "a 13-ENIN lifetime")
    XCTAssertNil(refusal(with(from: 100, through: 200, expires: 112)), "a 12-ENIN lifetime is the cap and must be accepted")
  }

  /// An **open-mode** envelope must carry the `eventCodeHash` derived from its own `eventId`.
  ///
  /// This test was written because mutation M4 survived without it: deleting the binding turned
  /// nothing red, so the guard existed with no witness. It was written from `verify`'s behaviour
  /// rather than from a failing test, which is exactly the case the rule about guards without
  /// tests is for.
  ///
  /// Gated mode is the paired accepted case: there the derivation does not apply and MUST NOT be
  /// attempted, per spec 122, so the same mismatched hash is legitimate.
  func testOpenModeRequiresTheDerivedEventCodeHash() throws {
    let v = try load()
    let good = vectorOneFields(v)
    var wrongHash = good.eventCodeHash
    wrongHash[0] ^= 1

    func fields(joinMode: UInt8, hash: [UInt8]) -> BarnardB005EnvelopeFields {
      BarnardB005EnvelopeFields(registrar: good.registrar, anchorOperator: good.anchorOperator, nonce: good.nonce,
        authorityKeys: good.authorityKeys, joinMode: joinMode, eninSeconds: good.eninSeconds,
        validFromEnin: good.validFromEnin, validThroughEnin: good.validThroughEnin,
        relayExpiresAtEnin: good.relayExpiresAtEnin, eventCodeHash: hash, eventDisplayName: good.eventDisplayName)
    }
    func refusal(_ f: BarnardB005EnvelopeFields) -> BarnardB005EncodeError? {
      if case .failure(let e) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(f, nameValidator: nameValidator) { return e }
      return nil
    }

    XCTAssertEqual(refusal(fields(joinMode: 0, hash: wrongHash)), .openEventCodeHashMismatch, "open mode must reject a hash that is not derived from its own eventId")
    XCTAssertNil(refusal(fields(joinMode: 0, hash: good.eventCodeHash)), "open mode with the derived hash must be accepted")
    XCTAssertNil(refusal(fields(joinMode: 1, hash: wrongHash)), "gated mode does not derive the hash, so the same value is legitimate there")
  }

  /// The encoder must refuse an authority key that is not a valid compressed point, because
  /// `verify` checks every key with `isValidCompressedKey` and would reject the envelope.
  ///
  /// Found by review: the encoder previously validated key *length* and *ordering* but never
  /// curve membership, so "refuses anything `verify` would reject" was false for keys. The fix
  /// was to take the same injected recoverer `verify` takes; this test is what makes the claim
  /// checkable rather than asserted.
  func testEncoderRefusesAuthorityKeysThatAreNotValidPoints() throws {
    let v = try load()
    let good = vectorOneFields(v)
    // 33 bytes, right shape, not on the curve. A length-and-ordering check accepts it.
    let notOnCurve: [UInt8] = [0x02] + [UInt8](repeating: 0xff, count: 32)
    func fields(_ keys: [[UInt8]]) -> BarnardB005EnvelopeFields {
      BarnardB005EnvelopeFields(registrar: good.registrar, anchorOperator: good.anchorOperator, nonce: good.nonce,
        authorityKeys: keys, joinMode: 1, eninSeconds: good.eninSeconds, validFromEnin: good.validFromEnin,
        validThroughEnin: good.validThroughEnin, relayExpiresAtEnin: good.relayExpiresAtEnin,
        eventCodeHash: good.eventCodeHash, eventDisplayName: good.eventDisplayName)
    }
    func refusal(_ f: BarnardB005EnvelopeFields) -> BarnardB005EncodeError? {
      if case .failure(let e) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(f, nameValidator: nameValidator) { return e }
      return nil
    }
    XCTAssertEqual(refusal(fields([notOnCurve])), .keyNotOnCurve, "a 33-byte non-point must be refused")
    XCTAssertNil(refusal(fields(good.authorityKeys)), "the vector's real authority key must still be accepted")
  }

  /// The encoder must refuse a display name that is not NFC, because `verify` normalises through
  /// its name validator and would reject it.
  ///
  /// Also found by review, and the same shape as the key check: `verify` takes an injected
  /// capability the encoder did not, so the encoder could emit a name the verifier refuses.
  func testEncoderRefusesADisplayNameThatIsNotNormalized() throws {
    let v = try load()
    let good = vectorOneFields(v)
    func refusal(_ name: String) -> BarnardB005EncodeError? {
      let f = BarnardB005EnvelopeFields(registrar: good.registrar, anchorOperator: good.anchorOperator, nonce: good.nonce,
        authorityKeys: good.authorityKeys, joinMode: good.joinMode, eninSeconds: good.eninSeconds,
        validFromEnin: good.validFromEnin, validThroughEnin: good.validThroughEnin,
        relayExpiresAtEnin: good.relayExpiresAtEnin, eventCodeHash: good.eventCodeHash, eventDisplayName: name)
      if case .failure(let e) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(f, nameValidator: nameValidator) { return e }
      return nil
    }
    // "e" + COMBINING ACUTE is NFD; its NFC form is the single scalar U+00E9.
    XCTAssertEqual(refusal("Caf\u{0065}\u{0301}"), .displayNameNotNormalized, "an NFD name must be refused")
    XCTAssertNil(refusal("Caf\u{00e9}"), "the NFC form of the same name must be accepted")
  }

  func testEncoderDelegationCertificateVectors() throws {
    let v = try load()
    let base = vectorOneFields(v)
    let cases = try loadFile("test-vectors/b005-encoder-certificates.txt")
    XCTAssertEqual(cases.count, 7)
    for (name, row) in cases {
      let parts = row.split(separator: ",")
      var cert = hex(v["v2_delegation_cert"]!)
      switch parts[0] {
      case "01": cert = [1]
      case "damaged": cert[cert.count - 1] ^= 1
      case "v2": break
      default: return XCTFail("Unknown certificate in \(name)")
      }
      let expires = try XCTUnwrap(UInt32(parts[3]))
      let fields = BarnardB005EnvelopeFields(
        registrar: base.registrar, anchorOperator: base.anchorOperator,
        nonce: parts[1] == "zero" ? [UInt8](repeating: 0, count: 32) : base.nonce,
        authorityKeys: base.authorityKeys, joinMode: 1, eninSeconds: base.eninSeconds,
        validFromEnin: try XCTUnwrap(UInt32(parts[2])), validThroughEnin: expires, relayExpiresAtEnin: expires,
        eventCodeHash: base.eventCodeHash, eventDisplayName: base.eventDisplayName, delegationCert: cert)
      switch BarnardB005EnvelopeV2.encodeUnsignedEnvelope(fields, nameValidator: nameValidator) {
      case .success: XCTAssertEqual(parts[4], "encoded", name)
      case .failure(let error): XCTAssertEqual(String(describing: error), String(parts[4]), name)
      }
    }
  }

  /// The profile maximum: a 508-byte signed envelope inside a 512-byte container, which is the
  /// largest value B005 permits.
  ///
  /// The assertions are on the **lengths of the produced bytes**, not only on acceptance. That is
  /// deliberate: the failure this guards against is not rejection but SILENT TRUNCATION — an
  /// encoder that returns success while having quietly dropped the tail produces a conforming
  /// maximum that nobody can verify, and an acceptance-only test cannot see it. One byte over the
  /// bound must be a named refusal, never a shortened success.
  ///
  /// Two keys, a 55-byte name and a 222-byte signed certificate fill the envelope exactly.
  func testEncoderProducesTheProfileMaximumWithoutTruncating() throws {
    let v = try load()
    let base = vectorOneFields(v)
    let issuer = BarnardCoreSigning.deriveSigningKeyPair(deviceSecret: [UInt8](repeating: 7, count: 32), eventCode: "maximum")
    let keys = (base.authorityKeys + [issuer.publicKeyCompressed]).sorted { $0.lexicographicallyPrecedes($1) }
    let digest = try XCTUnwrap(BarnardB005EnvelopeV2.keySetDigest(keys))
    let event = try XCTUnwrap(BarnardB005EnvelopeV2.computeEventId(
      registrar: base.registrar, anchorOperator: base.anchorOperator, nonce: base.nonce, keySetDigest: digest))
    let kid = Array(BarnardCoreCrypto.sha256(Array("levarac:cose-kid:v1\0".utf8) + issuer.publicKeyCompressed).prefix(8))
    var header: [UInt8] = [0xa3, 1]
    header += cborNegative47() + [3] + cborTextField("application/vnd.levarac.delegation-cert+cbor")
    header += [4] + cborBytesField(kid)
    var payload: [UInt8] = [0xa6, 1, 1, 2]
    payload += cborBytesField(event) + [3] + cborBytesField(hex(v["v2_delegate_public_key"]!))
    payload += [4, 1, 5] + cborUint(Int64(base.validFromEnin))
    payload += [6] + cborUint(Int64(base.validThroughEnin))
    let structure = try XCTUnwrap(BarnardB005EnvelopeV2.buildSigStructure(protected: header, payload: payload))
    let signature = BarnardCoreSigning.signRecoverable(privateKey: issuer.privateKey, messageHash32: BarnardCoreCrypto.sha256(structure))
    var cert: [UInt8] = [0xd2, 0x84]
    cert += cborBytesField(header) + [0xa0] + cborBytesField(payload)
    cert += cborBytesField(signature.r + signature.s)
    XCTAssertEqual(cert.count, 222)
    func atSize(nameLength: Int) -> BarnardB005EnvelopeFields {
      BarnardB005EnvelopeFields(
        registrar: base.registrar, anchorOperator: base.anchorOperator, nonce: base.nonce,
        authorityKeys: keys, joinMode: 1, eninSeconds: base.eninSeconds,
        validFromEnin: base.validFromEnin, validThroughEnin: base.validThroughEnin, relayExpiresAtEnin: base.relayExpiresAtEnin,
        eventCodeHash: base.eventCodeHash, eventDisplayName: String(repeating: "a", count: nameLength), delegationCert: cert)
    }

    guard case .success(let unsigned) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(atSize(nameLength: 55), nameValidator: nameValidator) else {
      return XCTFail("the profile maximum must encode")
    }
    XCTAssertEqual(unsigned.toBeSigned.count, 508 - 65, "tbs is the envelope minus its signature")
    guard case .success(let signed) = BarnardB005EnvelopeV2.assembleSignedEnvelope(toBeSigned: unsigned.toBeSigned, signature: [UInt8](repeating: 9, count: 65)) else {
      return XCTFail("assembly must accept the profile maximum")
    }
    XCTAssertEqual(signed.count, 508, "the signed envelope must be the full 508 bytes, not a truncated success")
    guard let container = BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 0, signedEnvelope: signed) else {
      return XCTFail("the container must accept a 508-byte envelope")
    }
    XCTAssertEqual(container.count, 512, "the container must be exactly the 512-byte profile maximum")
    XCTAssertEqual(BarnardB005EnvelopeV2.validateStructure(container: container), nil, "and the maximum must be structurally valid")

    // One byte over: a named refusal, not a shortened success.
    if case .success(let over) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(atSize(nameLength: 56), nameValidator: nameValidator) {
      XCTFail("509 bytes must be refused, not truncated to \(over.toBeSigned.count + 65)")
    } else if case .failure(let e) = BarnardB005EnvelopeV2.encodeUnsignedEnvelope(atSize(nameLength: 56), nameValidator: nameValidator) {
      XCTAssertEqual(e, .envelopeLength, "one byte over the bound must name the length rule")
    }
  }

  /// Every field of vector 1, from the decimal values the vector file states.
  private func vectorOneFields(_ v: [String: String]) -> BarnardB005EnvelopeFields {
    BarnardB005EnvelopeFields(
      registrar: hex(v["registrar"]!), anchorOperator: hex(v["anchor_operator"]!), nonce: hex(v["nonce"]!),
      authorityKeys: [hex(v["authority_public_key"]!)],
      joinMode: UInt8(v["v1_join_mode"]!)!, eninSeconds: UInt16(v["v1_enin_seconds"]!)!,
      validFromEnin: UInt32(v["v1_valid_from_enin"]!)!, validThroughEnin: UInt32(v["v1_valid_through_enin"]!)!,
      relayExpiresAtEnin: UInt32(v["v1_relay_expires_at_enin"]!)!,
      eventCodeHash: hex(v["event_code_hash"]!), eventDisplayName: v["v1_display_name"]!)
  }

  // MARK: - Registry agreement (pure comparison; this SDK never assigns REGISTRY_VERIFIED)

  func testRegistryAgreementRequiresFullAgreement() throws {
    let v = try load()
    let container = hex(v["v1_container"]!)
    guard let verified = BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator) else {
      return XCTFail("expected RADIO_SELF_VERIFIED baseline")
    }
    XCTAssertEqual(verified.receiverState, .RADIO_SELF_VERIFIED)
    // The exact ENIN window is the INCLUSIVE [validFromEnin, validThroughEnin] (see
    // registryAgreement's doc comment); an aligned registry seconds window covers exactly that
    // ENIN range, i.e. seconds [validFromEnin * eninSeconds, (validThroughEnin + 1) * eninSeconds - 1].
    func agreeing() -> BarnardEventDefinitionV1 {
      BarnardEventDefinitionV1(eventId: verified.eventId, keySetDigest: verified.keySetDigest, joinMode: verified.joinMode, eventCodeHash: verified.eventCodeHash, validFromUnixSeconds: verified.validFromEnin * Int64(verified.eninSeconds), validUntilUnixSeconds: (verified.validThroughEnin + 1) * Int64(verified.eninSeconds) - 1)
    }
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(verified, definition: agreeing()), .agrees)

    var wrongEventId = agreeing().eventId; wrongEventId[0] ^= 1
    let a1 = agreeing()
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(verified, definition: BarnardEventDefinitionV1(eventId: wrongEventId, keySetDigest: a1.keySetDigest, joinMode: a1.joinMode, eventCodeHash: a1.eventCodeHash, validFromUnixSeconds: a1.validFromUnixSeconds, validUntilUnixSeconds: a1.validUntilUnixSeconds)), .mismatched(mismatchedFields: [.EVENT_ID]), "eventId mismatch")

    let a2 = agreeing()
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(verified, definition: BarnardEventDefinitionV1(eventId: a2.eventId, keySetDigest: a2.keySetDigest, joinMode: verified.joinMode == 0 ? 1 : 0, eventCodeHash: a2.eventCodeHash, validFromUnixSeconds: a2.validFromUnixSeconds, validUntilUnixSeconds: a2.validUntilUnixSeconds)), .mismatched(mismatchedFields: [.JOIN_MODE]), "joinMode mismatch")

    let a3 = agreeing()
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(verified, definition: BarnardEventDefinitionV1(eventId: a3.eventId, keySetDigest: a3.keySetDigest, joinMode: a3.joinMode, eventCodeHash: a3.eventCodeHash, validFromUnixSeconds: verified.validThroughEnin * Int64(verified.eninSeconds), validUntilUnixSeconds: a3.validUntilUnixSeconds)), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "window mismatch")

    var wrongKeySetDigest = verified.keySetDigest; wrongKeySetDigest[0] ^= 1
    let a4 = agreeing()
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(verified, definition: BarnardEventDefinitionV1(eventId: a4.eventId, keySetDigest: wrongKeySetDigest, joinMode: a4.joinMode, eventCodeHash: a4.eventCodeHash, validFromUnixSeconds: a4.validFromUnixSeconds, validUntilUnixSeconds: a4.validUntilUnixSeconds)), .mismatched(mismatchedFields: [.KEY_SET_DIGEST]), "signer-authority (keySetDigest) mismatch")
  }

  func testRegistryAgreementRejectsMisalignedValidityWindowExample() throws {
    // eninSeconds=300, envelope declares the inclusive ENIN window [10, 11] (validFromEnin=10,
    // validThroughEnin=11 -- see registryAgreement's doc comment on the inclusive convention).
    // Registry inclusive-seconds window [3001, 3299]: ceil(3001/300)=11 for the start, mismatching
    // the envelope's declared validFromEnin=10 -- rejected.
    let misaligned = synthesizeWindow(eninSeconds: 300, validFromEnin: 10, validThroughEnin: 11)
    let registryDefinition = BarnardEventDefinitionV1(eventId: misaligned.eventId, keySetDigest: misaligned.keySetDigest, joinMode: misaligned.joinMode, eventCodeHash: misaligned.eventCodeHash, validFromUnixSeconds: 3001, validUntilUnixSeconds: 3299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(misaligned, definition: registryDefinition), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "misaligned window must not agree")

    // Aligned: registry inclusive seconds [3000, 3599] covers exactly ENIN 10 ([3000, 3299]) and
    // ENIN 11 ([3300, 3599]), i.e. the inclusive ENIN range [10, 11] -- accepted. expectedFrom =
    // ceilDiv(3000, 300) = 10. expectedThrough = floorDiv(3599 + 1, 300) - 1 = 12 - 1 = 11.
    let aligned = BarnardEventDefinitionV1(eventId: misaligned.eventId, keySetDigest: misaligned.keySetDigest, joinMode: misaligned.joinMode, eventCodeHash: misaligned.eventCodeHash, validFromUnixSeconds: 3000, validUntilUnixSeconds: 3599)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(misaligned, definition: aligned), .agrees, "aligned window must agree")

    // Reviewer's exact single-ENIN counter-example: registry inclusive seconds [3000, 3299] is
    // exactly ENIN 10 alone, so expectedThrough = floorDiv(3299 + 1, 300) - 1 = 11 - 1 = 10, not
    // 11. This same `misaligned` envelope (validThroughEnin=11) must be rejected against it.
    let singleEnin = BarnardEventDefinitionV1(eventId: aligned.eventId, keySetDigest: aligned.keySetDigest, joinMode: aligned.joinMode, eventCodeHash: aligned.eventCodeHash, validFromUnixSeconds: aligned.validFromUnixSeconds, validUntilUnixSeconds: 3299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(misaligned, definition: singleEnin), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "validThroughEnin=11 must not agree with [3000, 3299]")

    // Widening the registry window at the START is exactly the refresh case spec 134's
    // validity-window containment erratum (2026-09-10) admits: "definitionStart <= validFromEnin".
    // Registry seconds [2700, 3599] is ENIN [9, 11]; the envelope's [10, 11] sits inside it, so it
    // agrees. This assertion states the erratum, not a relaxation of the old one -- under exact
    // agreement a definition that merely started earlier was rejected, which is what made every
    // refresh envelope unservable past the 12-ENIN cap.
    let startWidened = BarnardEventDefinitionV1(eventId: aligned.eventId, keySetDigest: aligned.keySetDigest, joinMode: aligned.joinMode, eventCodeHash: aligned.eventCodeHash, validFromUnixSeconds: 2700, validUntilUnixSeconds: aligned.validUntilUnixSeconds)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(misaligned, definition: startWidened), .agrees, "a definition starting before validFromEnin contains the envelope window")

    // Narrowing at the END is still rejected: containment requires validThroughEnin <= definitionEnd.
    let endOffByOne = BarnardEventDefinitionV1(eventId: aligned.eventId, keySetDigest: aligned.keySetDigest, joinMode: aligned.joinMode, eventCodeHash: aligned.eventCodeHash, validFromUnixSeconds: aligned.validFromUnixSeconds, validUntilUnixSeconds: 3299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(misaligned, definition: endOffByOne), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "end off-by-one must not agree")
  }

  // MARK: - Validity-window containment (spec 134 erratum 2026-09-10; barnard#200)

  /// The refresh case the erratum exists for. One definition covers ENIN [10, 40] -- 31 ENINs,
  /// well past the 12-ENIN relay lifetime cap -- and an envelope re-issued for the slice [22, 33]
  /// sits inside it. Under the old exact-agreement rule this envelope was rejected as a
  /// `.VALIDITY_WINDOW` mismatch, which is precisely why nothing was servable after the first 12
  /// ENINs of any longer event.
  ///
  /// Registry seconds are the inclusive ENIN window scaled by `eninSeconds`: ENIN [10, 40] is
  /// seconds [10 * 300, (40 + 1) * 300 - 1] = [3000, 12299].
  func testRegistryAgreementAcceptsRefreshedEnvelopeInsideDefinitionWindow() throws {
    let refreshed = synthesizeWindow(eninSeconds: 300, validFromEnin: 22, validThroughEnin: 33)
    let definition = BarnardEventDefinitionV1(eventId: refreshed.eventId, keySetDigest: refreshed.keySetDigest, joinMode: refreshed.joinMode, eventCodeHash: refreshed.eventCodeHash, validFromUnixSeconds: 3000, validUntilUnixSeconds: 12_299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(refreshed, definition: definition), .agrees, "a later validFromEnin inside the definition window must agree")
  }

  /// The two containment failures, each isolating one side of
  /// `definitionStart <= validFromEnin` and `validThroughEnin <= definitionEnd`.
  func testRegistryAgreementRejectsEnvelopeOutsideDefinitionWindow() throws {
    let refreshed = synthesizeWindow(eninSeconds: 300, validFromEnin: 22, validThroughEnin: 33)

    // validFromEnin < definitionStart: definition ENIN [25, 40] is seconds [7500, 12299]; the
    // envelope starts at 22, three ENINs before the definition does.
    let startsTooEarly = BarnardEventDefinitionV1(eventId: refreshed.eventId, keySetDigest: refreshed.keySetDigest, joinMode: refreshed.joinMode, eventCodeHash: refreshed.eventCodeHash, validFromUnixSeconds: 7_500, validUntilUnixSeconds: 12_299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(refreshed, definition: startsTooEarly), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "validFromEnin before definitionStart must not agree")

    // validThroughEnin > definitionEnd: definition ENIN [10, 30] is seconds [3000, 9299]; the
    // envelope runs through 33, three ENINs past the definition's end.
    let endsTooLate = BarnardEventDefinitionV1(eventId: refreshed.eventId, keySetDigest: refreshed.keySetDigest, joinMode: refreshed.joinMode, eventCodeHash: refreshed.eventCodeHash, validFromUnixSeconds: 3_000, validUntilUnixSeconds: 9_299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(refreshed, definition: endsTooLate), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "validThroughEnin past definitionEnd must not agree")
  }

  /// The 12-ENIN relay lifetime cap is unchanged by the erratum, and it is enforced in `verify`,
  /// not in `registryAgreement` -- so containment does not let a long-lived envelope through some
  /// other door. `synthesizeWindowContainer` sets `relayExpiresAtEnin = validThroughEnin`, so a
  /// window of [0, 13] is a lifetime of 13 and must be refused at the wire.
  func testVerifyRejectsRelayLifetimeOverTwelveEnins() throws {
    let recoverer = AlwaysAcceptingRecoverer(key: [UInt8](repeating: 1, count: 33))
    let atCap = synthesizeWindowContainer(eninSeconds: 300, validFromEnin: 0, validThroughEnin: 12)
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: atCap, currentEnin: 0, nameValidator: nameValidator, recoverer: recoverer), "a lifetime of exactly 12 is still accepted")
    let overCap = synthesizeWindowContainer(eninSeconds: 300, validFromEnin: 0, validThroughEnin: 13)
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: overCap, currentEnin: 0, nameValidator: nameValidator, recoverer: recoverer), "a lifetime of 13 must still be rejected")
  }

  /// Inclusivity: rejected at validThroughEnin because `now < expires <= validThrough` requires `now < validThrough` (BarnardB005EnvelopeV2.swift:511).
  func testValidThroughEninBoundaries() {
    let container = synthesizeWindowContainer(eninSeconds: 300, validFromEnin: 10, validThroughEnin: 22)
    let recoverer = AlwaysAcceptingRecoverer(key: [UInt8](repeating: 1, count: 33))
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 21, nameValidator: nameValidator, recoverer: recoverer))
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 22, nameValidator: nameValidator, recoverer: recoverer))
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 23, nameValidator: nameValidator, recoverer: recoverer))
    // `expires <= validThrough` on its own: with expires one past validThrough the window is rejected even at an
    // ENIN (21) the relay-expiry clause would accept. validFrom is 12 so the lifetime (11) stays under the 12-ENIN
    // cap; only the validThrough clause can produce the rejection.
    let overrun = synthesizeWindowContainer(eninSeconds: 300, validFromEnin: 12, validThroughEnin: 22, relayExpiresAtEnin: 23)
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: overrun, currentEnin: 21, nameValidator: nameValidator, recoverer: recoverer))
  }

  /// Display-only verification never calls `registryAgreement`, so `verify` must itself
  /// refuse an inverted signed window. Every other time comparison and the lifetime cap
  /// passes here: only `expires <= validThrough` rejects this container.
  func testVerifyRejectsInvertedEnvelopeWindowWithoutRegistryRead() {
    let container = synthesizeWindowContainer(eninSeconds: 300, validFromEnin: 22, validThroughEnin: 10, relayExpiresAtEnin: 23)
    let recoverer = AlwaysAcceptingRecoverer(key: [UInt8](repeating: 1, count: 33))
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 22, nameValidator: nameValidator, recoverer: recoverer), "display-only verification must reject an inverted envelope window without registry agreement")
  }

  /// Containment makes an inverted ENVELOPE window reachable in a way exact agreement did not.
  /// Under equality, a registry window that does not fall on ENIN boundaries converts to an empty
  /// range and could never equal anything, whatever the envelope carried. Under containment,
  /// `registryStart <= validFromEnin && validThroughEnin <= registryEnd` is satisfiable by an
  /// empty range exactly when `validThroughEnin < validFromEnin` -- so the emptiness argument now
  /// depends on the envelope's own window being ordered. `verify` guarantees that ordering, but
  /// `registryAgreement` is a separate function, so it re-checks rather than inherits, on the same
  /// footing as its `eninSeconds <= 0` branch. Built through the internal initializer because
  /// `verify` will not produce an inverted window.
  func testRegistryAgreementRejectsInvertedEnvelopeWindow() throws {
    let envelope = synthesizeWindow(eninSeconds: 300, validFromEnin: 22, validThroughEnin: 33)
    // validFromEnin=22, validThroughEnin=10; `relayExpiresAtEnin` is not read by
    // `registryAgreement` and carries no meaning for this case. Both bounds below are chosen so that each side of
    // the containment test passes on its own and only the ordering check refuses them, which is
    // what makes this a witness for the guard rather than for the arithmetic.
    let inverted = BarnardB005VerifiedEnvelope(receiverState: .RADIO_SELF_VERIFIED, relayHopCount: 0, eventId: envelope.eventId, keySetDigest: envelope.keySetDigest, joinMode: envelope.joinMode, eventCodeHash: envelope.eventCodeHash, eventDisplayName: envelope.eventDisplayName, validFromEnin: 22, validThroughEnin: 10, relayExpiresAtEnin: 22, eninSeconds: 300, signedEnvelope: envelope.signedEnvelope, signerPublicKey: envelope.signerPublicKey, signerRole: envelope.signerRole)

    // A well-formed definition, ENIN [10, 40] as seconds [3000, 12299]: 10 <= 22 and 10 <= 40 both
    // hold, so without the ordering check this inverted envelope would agree.
    let wide = BarnardEventDefinitionV1(eventId: envelope.eventId, keySetDigest: envelope.keySetDigest, joinMode: envelope.joinMode, eventCodeHash: envelope.eventCodeHash, validFromUnixSeconds: 3_000, validUntilUnixSeconds: 12_299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(inverted, definition: wide), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "an inverted envelope window must not agree with a window that spans it")

    // And the empty range an off-boundary registry window converts to: seconds [3001, 3299] is
    // ENIN start ceil(3001/300) = 11, end floorDiv(3300, 300) - 1 = 10, i.e. the empty [11, 10].
    // 11 <= 22 and 10 <= 10 both hold, so this is the exact shape that would let an EMPTY registry
    // range agree with something -- the claim the rationale comment makes -- if the envelope's own
    // window were not required to be ordered.
    let emptyRange = BarnardEventDefinitionV1(eventId: envelope.eventId, keySetDigest: envelope.keySetDigest, joinMode: envelope.joinMode, eventCodeHash: envelope.eventCodeHash, validFromUnixSeconds: 3_001, validUntilUnixSeconds: 3_299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(inverted, definition: emptyRange), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "an empty registry range must still agree with nothing")
  }

  func testRegistryAgreementFailsClosedOnInvalidRegistryWindow() throws {
    let envelope = synthesizeWindow(eninSeconds: 300, validFromEnin: 0, validThroughEnin: 1)

    // A negative validFromUnixSeconds must not agree.
    let negativeFrom = BarnardEventDefinitionV1(eventId: envelope.eventId, keySetDigest: envelope.keySetDigest, joinMode: envelope.joinMode, eventCodeHash: envelope.eventCodeHash, validFromUnixSeconds: -1, validUntilUnixSeconds: 299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(envelope, definition: negativeFrom), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "negative validFromUnixSeconds must not agree")

    // Int64.min must not crash the negation in the ceil-division of the start bound (Swift traps
    // on negating Int64.min).
    let minFrom = BarnardEventDefinitionV1(eventId: envelope.eventId, keySetDigest: envelope.keySetDigest, joinMode: envelope.joinMode, eventCodeHash: envelope.eventCodeHash, validFromUnixSeconds: Int64.min, validUntilUnixSeconds: 299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(envelope, definition: minFrom), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "Int64.min validFrom must not crash and must not agree")

    // validFrom > validUntil is an invalid definition.
    let inverted = BarnardEventDefinitionV1(eventId: envelope.eventId, keySetDigest: envelope.keySetDigest, joinMode: envelope.joinMode, eventCodeHash: envelope.eventCodeHash, validFromUnixSeconds: 300, validUntilUnixSeconds: 0)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(envelope, definition: inverted), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "validFrom > validUntil must not agree")

    // eninSeconds=0 is an invalid definition (division by zero). verify() itself already rejects a
    // wire envelope with eninSeconds=0, so build the verified envelope directly via the internal
    // initializer to exercise registryAgreement's own defense in depth.
    let zeroEninEnvelope = BarnardB005VerifiedEnvelope(receiverState: .RADIO_SELF_VERIFIED, relayHopCount: 0, eventId: envelope.eventId, keySetDigest: envelope.keySetDigest, joinMode: envelope.joinMode, eventCodeHash: envelope.eventCodeHash, eventDisplayName: envelope.eventDisplayName, validFromEnin: 0, validThroughEnin: 0, relayExpiresAtEnin: 0, eninSeconds: 0, signedEnvelope: envelope.signedEnvelope, signerPublicKey: envelope.signerPublicKey, signerRole: envelope.signerRole)
    let zeroEninDefinition = BarnardEventDefinitionV1(eventId: envelope.eventId, keySetDigest: envelope.keySetDigest, joinMode: envelope.joinMode, eventCodeHash: envelope.eventCodeHash, validFromUnixSeconds: 0, validUntilUnixSeconds: 299)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(zeroEninEnvelope, definition: zeroEninDefinition), .mismatched(mismatchedFields: [.VALIDITY_WINDOW]), "eninSeconds=0 must not agree")
  }

  func testRegistryAgreementEndConversionIsOverflowSafeAtInt64Max() throws {
    // eninPerSecond=1 makes floorMod(Int64.max, 1)==0==eninPerSecond-1, which is exactly the
    // branch that would try to compute Int64.max + 1 (overflowing/trapping) without the
    // floorMod-identity guard in registryAgreement.
    //
    // Under spec 134's containment erratum (2026-09-10) the expected verdict here is `.agrees`,
    // and that is the STRONGER assertion, not a weakened one. Registry seconds [10, Int64.max] at
    // eninSeconds=1 is ENIN [10, Int64.max], which genuinely contains the envelope's [10, 11], so
    // containment holds -- but only if the end conversion did not wrap. Had it overflowed to a
    // negative registryEndEnin, `validThroughEnin <= registryEndEnin` would fail and this would
    // report a mismatch. So `.agrees` is precisely the statement that no wrap occurred; under the
    // old exact rule the same probe could only say "did not wrap INTO an equality".
    let envelope = synthesizeWindow(eninSeconds: 1, validFromEnin: 10, validThroughEnin: 11)
    let definition = BarnardEventDefinitionV1(eventId: envelope.eventId, keySetDigest: envelope.keySetDigest, joinMode: envelope.joinMode, eventCodeHash: envelope.eventCodeHash, validFromUnixSeconds: 10, validUntilUnixSeconds: Int64.max)
    XCTAssertEqual(BarnardB005EnvelopeV2.registryAgreement(envelope, definition: definition), .agrees, "an unwrapped Int64.max end contains ENIN [10, 11]")
  }

  /// Builds a structurally-valid `RADIO_SELF_VERIFIED` envelope with a caller-chosen
  /// `eninSeconds`/window, using an `AlwaysAcceptingRecoverer` to stand in for real ECDSA math
  /// (same technique as `buildSyntheticContainer` below), so `registryAgreement`'s window logic
  /// can be exercised against known, exact ENIN values. Requires `validThroughEnin >
  /// validFromEnin`: a verified envelope's `expires` field must satisfy `validFromEnin <=
  /// currentEnin < expires <= validThroughEnin`, which is unsatisfiable when the two are equal.
  private func synthesizeWindow(eninSeconds: UInt16, validFromEnin: Int64, validThroughEnin: Int64) -> BarnardB005VerifiedEnvelope {
    let container = synthesizeWindowContainer(eninSeconds: eninSeconds, validFromEnin: validFromEnin, validThroughEnin: validThroughEnin)
    guard let result = BarnardB005EnvelopeV2.verify(container: container, currentEnin: validFromEnin, nameValidator: nameValidator, recoverer: AlwaysAcceptingRecoverer(key: [UInt8](repeating: 1, count: 33))) else {
      fatalError("expected synthetic window container to verify")
    }
    return result
  }

  /// The container half of `synthesizeWindow`, without the verification step, so a test can assert
  /// that `verify` REJECTS a window (the 12-ENIN relay lifetime cap) rather than only exercising
  /// windows it accepts.
  private func synthesizeWindowContainer(eninSeconds: UInt16, validFromEnin: Int64, validThroughEnin: Int64, relayExpiresAtEnin: Int64? = nil) -> [UInt8] {
    let expires = relayExpiresAtEnin ?? validThroughEnin
    var envelope: [UInt8] = [1] + [UInt8](repeating: 0, count: 20) + [UInt8](repeating: 0, count: 20) + [UInt8](repeating: 0, count: 32) + [1]
    envelope += [UInt8](repeating: 1, count: 33)
    envelope += [1] // joinMode = gated
    envelope += [UInt8(eninSeconds >> 8), UInt8(eninSeconds & 0xff)]
    envelope += [UInt8((validFromEnin >> 24) & 0xff), UInt8((validFromEnin >> 16) & 0xff), UInt8((validFromEnin >> 8) & 0xff), UInt8(validFromEnin & 0xff)]
    envelope += [UInt8((validThroughEnin >> 24) & 0xff), UInt8((validThroughEnin >> 16) & 0xff), UInt8((validThroughEnin >> 8) & 0xff), UInt8(validThroughEnin & 0xff)]
    envelope += [UInt8((expires >> 24) & 0xff), UInt8((expires >> 16) & 0xff), UInt8((expires >> 8) & 0xff), UInt8(expires & 0xff)] // expires = relayExpiresAtEnin, default validThroughEnin
    envelope += [2] // fixed marker byte
    envelope += [UInt8](repeating: 0, count: 8) // eventCodeHash (unchecked under gated mode)
    envelope += [1] // nameLength
    envelope += Array("X".utf8)
    envelope += [0] // certLength = 0
    envelope += [UInt8](repeating: 0, count: 31) + [1] + [UInt8](repeating: 0, count: 31) + [1] + [0] // r=1, s=1, v=0
    return BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 0, signedEnvelope: envelope)!
  }

  // MARK: - Recover-once and low-S (P1)

  private struct CountingNonMemberRecoverer: BarnardB005PublicKeyRecovering {
    let counter: Counter
    func recover(recoveryId: Int, r: [UInt8], s: [UInt8], digest: [UInt8]) -> [UInt8]? {
      counter.count += 1
      return [UInt8](repeating: 0xff, count: 33) // never a member of the synthetic key set below.
    }
    func isValidCompressedKey(_ key: [UInt8]) -> Bool { true }
  }
  private final class Counter { var count = 0 }

  private struct AlwaysAcceptingRecoverer: BarnardB005PublicKeyRecovering {
    let key: [UInt8]
    func recover(recoveryId: Int, r: [UInt8], s: [UInt8], digest: [UInt8]) -> [UInt8]? { key }
    func isValidCompressedKey(_ key: [UInt8]) -> Bool { true }
  }

  /// Builds a structurally-valid authority-direct-mode container with `n` synthetic authority
  /// keys, no delegation certificate, and a caller-supplied raw signature so tests can drive
  /// `signatureMatches`/`recoverMember` with arbitrary r/s/v without real ECDSA math -- the
  /// injected fake recoverer stands in for signature validity.
  private func buildSyntheticContainer(keyCount: Int, signature: [UInt8]) -> [UInt8] {
    let keys = (0..<keyCount).map { [UInt8](repeating: UInt8($0 + 1), count: 33) }
    var envelope: [UInt8] = [1] + [UInt8](repeating: 0, count: 20) + [UInt8](repeating: 0, count: 20) + [UInt8](repeating: 0, count: 32)
    envelope += [UInt8(keyCount)]
    for key in keys { envelope += key }
    envelope += [1] // joinMode = gated (skip open-code binding)
    envelope += [0x01, 0x2c] // eninSeconds = 300
    envelope += [0, 0, 0x03, 0xe8] // validFrom = 1000
    envelope += [0, 0, 0x03, 0xe9] // validThrough = 1001
    envelope += [0, 0, 0x03, 0xe9] // relayExpiresAtEnin = 1001
    envelope += [2] // fixed marker byte
    envelope += [UInt8](repeating: 0, count: 8) // eventCodeHash (unchecked under gated mode)
    envelope += [1] // nameLength
    envelope += Array("X".utf8)
    envelope += [0] // certLength = 0
    envelope += signature
    return BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 0, signedEnvelope: envelope)!
  }

  func testAuthorityDirectVerificationRecoversExactlyOnce() throws {
    let counter = Counter()
    let signature = [UInt8](repeating: 0, count: 31) + [1] + [UInt8](repeating: 0, count: 31) + [1] + [0] // r=1, s=1, v=0
    let container = buildSyntheticContainer(keyCount: 8, signature: signature)
    let result = BarnardB005EnvelopeV2.verify(container: container, currentEnin: 1000, nameValidator: nameValidator, recoverer: CountingNonMemberRecoverer(counter: counter))
    XCTAssertNil(result, "recovered key is never a set member")
    XCTAssertEqual(counter.count, 1, "authority-direct mode must recover exactly once regardless of key-set size")
  }

  func testHighSSignatureRejectedEvenWithAnAcceptingRecoverer() throws {
    // s = N - 1 (maximal, definitely > N/2): a fake recoverer that never checks S itself would
    // happily "match" this, so the rejection MUST come from signatureMatches's own low-S gate.
    let highS: [UInt8] = [
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
      0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x40,
    ]
    let r = [UInt8](repeating: 0, count: 31) + [1]
    let acceptingKey = [UInt8](repeating: 1, count: 33) // first synthetic authority
    let low = buildSyntheticContainer(keyCount: 1, signature: r + r + [0])
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: low, currentEnin: 1000, nameValidator: nameValidator, recoverer: AlwaysAcceptingRecoverer(key: acceptingKey)))
    let signature = r + highS + [0]
    let container = buildSyntheticContainer(keyCount: 1, signature: signature)
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 1000, nameValidator: nameValidator, recoverer: AlwaysAcceptingRecoverer(key: acceptingKey)))
  }

  func testHighSCertificateSignatureRejectedEvenWithAnAcceptingRecoverer() throws {
    // Same claim as above but for the certificate's own COSE signature path (hasRecoveryByte:
    // false, the two-attempt branch), which is a separate code path from the envelope signature.
    let v = try load()
    let envelopeHex = v["v2_envelope"]!
    let oldCert = v["v2_delegation_cert"]!
    guard let range = envelopeHex.range(of: oldCert) else { return XCTFail("cert not found") }
    // We only need the certificate's shape (its 64-byte inner COSE signature) with a high-S
    // value substituted in, and an AlwaysAcceptingRecoverer standing in for a permissive backend.
    var envelope = hex(envelopeHex)
    let certByteOffset = envelopeHex.distance(from: envelopeHex.startIndex, to: range.lowerBound) / 2
    let certEnd = certByteOffset + oldCert.count / 2
    let highS: [UInt8] = [
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
      0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x40,
    ]
    // Certificate signature is the last 64 bytes of the cert byte range (COSE_Sign1 bstr .size 64).
    let sigStart = certEnd - 64
    let r = [UInt8](repeating: 0, count: 31) + [1]
    envelope.replaceSubrange(sigStart..<(sigStart + 32), with: r)
    let authority = AlwaysAcceptingRecoverer(key: hex(v["authority_public_key"]!))
    let recoverer = VectorDelegateRecoverer(v, hex: hex, certificate: authority)
    envelope.replaceSubrange((sigStart + 32)..<certEnd, with: r)
    let low = try XCTUnwrap(BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 1, signedEnvelope: envelope))
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: low, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))
    envelope.replaceSubrange((sigStart + 32)..<certEnd, with: highS)
    let container = BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 1, signedEnvelope: envelope)!
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: container, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer))
  }

  // MARK: - Delegation certificate ENIN upper bound (parallax parity: 2^53-1, not 2^53)

  private func cborUintMajor(_ major: UInt8, _ value: Int64) -> [UInt8] {
    let v = UInt64(value)
    switch v {
    case ..<24: return [(major << 5) | UInt8(v)]
    case ..<256: return [(major << 5) | 24, UInt8(v)]
    case ..<65_536: return [(major << 5) | 25, UInt8(v >> 8), UInt8(v & 0xff)]
    case ..<4_294_967_296:
      var out: [UInt8] = [(major << 5) | 26]
      for i in 0..<4 { out.append(UInt8((v >> UInt64(8 * (3 - i))) & 0xff)) }
      return out
    default:
      var out: [UInt8] = [(major << 5) | 27]
      for i in 0..<8 { out.append(UInt8((v >> UInt64(8 * (7 - i))) & 0xff)) }
      return out
    }
  }
  private func cborUint(_ value: Int64) -> [UInt8] { cborUintMajor(0, value) }
  private func cborBytesField(_ b: [UInt8]) -> [UInt8] { cborUintMajor(2, Int64(b.count)) + b }
  private func cborTextField(_ s: String) -> [UInt8] { let b = Array(s.utf8); return cborUintMajor(3, Int64(b.count)) + b }
  private func cborNegative47() -> [UInt8] { [0x38, 46] } // major 1, ai=24, value 46 -> -(46+1) = -47

  /// Hand-encodes a delegation certificate with a caller-chosen `eninEnd`, using an
  /// `AlwaysAcceptingRecoverer` for both the cert's COSE signature and the envelope signature so
  /// the boundary on `eninEnd` (parallax parity: at most `2^53-1`) can be exercised without real
  /// ECDSA math. `kid` is computed the same way production code derives it so the single
  /// authority key is found as the unique candidate signer; `eventId` is the real
  /// `computeEventId` output for the envelope's own registrar/anchor/nonce/key-set, so the cert's
  /// own `eventId` tie-in check passes independent of the field under test.
  private func buildCertContainer(eninEnd: Int64) -> [UInt8] {
    // Same key for both roles: the fixed AlwaysAcceptingRecoverer must satisfy the cert's own
    // COSE signature check (against the candidate authority key) and the envelope signature
    // check (against the cert's delegateKey) with one fixed return value.
    let authorityKey = [UInt8](repeating: 1, count: 33)
    let delegateKey = authorityKey
    let registrar = [UInt8](repeating: 4, count: 20)
    let anchor = [UInt8](repeating: 5, count: 20)
    let nonce = [UInt8](repeating: 6, count: 32)
    let ksDigest = BarnardB005EnvelopeV2.keySetDigest([authorityKey])!
    let eventId = BarnardB005EnvelopeV2.computeEventId(registrar: registrar, anchorOperator: anchor, nonce: nonce, keySetDigest: ksDigest)!
    let kid = Array(BarnardCoreCrypto.sha256(Array("levarac:cose-kid:v1\0".utf8) + authorityKey).prefix(8))

    var protectedHeader: [UInt8] = [0xa3, 0x01]
    protectedHeader += cborNegative47()
    protectedHeader.append(0x03)
    protectedHeader += cborTextField("application/vnd.levarac.delegation-cert+cbor")
    protectedHeader.append(0x04)
    protectedHeader += cborBytesField(kid)
    var payload: [UInt8] = [0xa6, 0x01]
    payload += cborUint(1)
    payload.append(0x02)
    payload += cborBytesField(eventId)
    payload.append(0x03)
    payload += cborBytesField(delegateKey)
    payload.append(0x04)
    payload += cborUint(1)
    payload.append(0x05)
    payload += cborUint(1000)
    payload.append(0x06)
    payload += cborUint(eninEnd)
    // r=1, s=1: isLowSInRange rejects an all-zero r/s regardless of the injected recoverer.
    let certSignature = [UInt8](repeating: 0, count: 31) + [1] + [UInt8](repeating: 0, count: 31) + [1]
    var cert: [UInt8] = [0xd2, 0x84]
    cert += cborBytesField(protectedHeader)
    cert.append(0xa0)
    cert += cborBytesField(payload)
    cert += cborBytesField(certSignature)
    precondition(cert.count <= 255, "synthetic cert too large: \(cert.count)")

    var envelope: [UInt8] = [1] + registrar + anchor + nonce + [1]
    envelope += authorityKey
    envelope += [1] // joinMode = gated
    envelope += [0x01, 0x2c] // eninSeconds = 300
    envelope += [0x00, 0x5b, 0x8d, 0x7b] // validFrom = 5_999_995
    envelope += [0x00, 0x5b, 0x8d, 0x85] // validThrough = 6_000_005
    envelope += [0x00, 0x5b, 0x8d, 0x81] // relayExpiresAtEnin = 6_000_001 (lifetime 6 <= 12)
    envelope += [2] // fixed marker byte
    envelope += [UInt8](repeating: 0, count: 8) // eventCodeHash (unchecked under gated mode)
    envelope += [1] // nameLength
    envelope += Array("X".utf8)
    envelope += [UInt8(cert.count)]
    envelope += cert
    envelope += [UInt8](repeating: 0, count: 31) + [1] + [UInt8](repeating: 0, count: 31) + [1] + [0] // envelope signature r=1, s=1, v=0
    return BarnardB005EnvelopeV2.encodeContainer(relayHopCount: 0, signedEnvelope: envelope)!
  }

  func testDelegationCertEninEndAcceptsMaxAndRejectsOneAboveMax() throws {
    // Parallax's verifier allows at most 2^53-1; both must match exactly.
    let recoverer = AlwaysAcceptingRecoverer(key: [UInt8](repeating: 1, count: 33))
    let atMax = buildCertContainer(eninEnd: 9_007_199_254_740_991)
    XCTAssertNotNil(BarnardB005EnvelopeV2.verify(container: atMax, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer), "2^53-1 must be accepted")
    let overMax = buildCertContainer(eninEnd: 9_007_199_254_740_992)
    XCTAssertNil(BarnardB005EnvelopeV2.verify(container: overMax, currentEnin: 6_000_000, nameValidator: nameValidator, recoverer: recoverer), "2^53 must be rejected")
  }

  // MARK: - CBOR builder overflow (P2)

  func testBuildSigStructureHandlesFieldsAtAndBeyond256Bytes() throws {
    let protected300 = [UInt8](repeating: 0x11, count: 300)
    let payload10 = [UInt8](repeating: 0x22, count: 10)
    guard let structure = BarnardB005EnvelopeV2.buildSigStructure(protected: protected300, payload: payload10) else {
      return XCTFail("300-byte field must not trap or fail")
    }
    // Sig_structure header (2) + "Signature1" (10) + protected field: 0x59 hi lo + 300 bytes.
    let headerEnd = 2 + 10
    XCTAssertEqual(Array(structure[headerEnd..<(headerEnd + 3)]), [0x59, 0x01, 0x2c], "canonical 2-byte length for 300")
    XCTAssertEqual(structure.count, 2 + 10 + 3 + 300 + 1 + 1 + 10)
    XCTAssertEqual(Array(structure[(headerEnd + 3)..<(headerEnd + 3 + 300)]), protected300)
  }

  func testBuildSigStructureRejectsOversizedField() throws {
    let tooLarge = [UInt8](repeating: 0, count: 65536)
    XCTAssertNil(BarnardB005EnvelopeV2.buildSigStructure(protected: tooLarge, payload: []))
  }

  private func loadFile(_ relativePath: String) throws -> [String: String] {
    var directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    for _ in 0..<20 {
      let candidate = directory.appendingPathComponent(relativePath)
      if FileManager.default.fileExists(atPath: candidate.path) {
        let text = try String(contentsOf: candidate, encoding: .utf8)
        return Dictionary(uniqueKeysWithValues: text.split(separator: "\n").compactMap { line in
          let s = line.trimmingCharacters(in: .whitespaces); guard !s.isEmpty, !s.hasPrefix("#"), let i = s.firstIndex(of: "=") else { return nil }
          return (String(s[..<i]), String(s[s.index(after: i)...]))
        })
      }
      directory.deleteLastPathComponent()
    }
    throw NSError(domain: "vectors", code: 1)
  }

  private func load() throws -> [String: String] {
    try loadFile("test-vectors/b005-envelope-v2.txt")
  }
  private func hex(_ s: String) -> [UInt8] { stride(from: 0, to: s.count, by: 2).map { UInt8(s.dropFirst($0).prefix(2), radix: 16)! } }
  private func hexString(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
}
