// Use of this source code is governed by a BSD-style license.

import Foundation
import XCTest
@testable import Barnard

/// Contract-first RED coverage for Barnard issues #123 and #128.
///
/// These tests intentionally name the public protocol seam before production
/// implementation exists. They load the same fixed inputs as Kotlin and
/// exercise byte canonicalization, registry gating, cross-event majority,
/// bounded relay conflict handling, and the implementable GATT self-check.
final class BarnardAdoptionCensusContractTests: XCTestCase {
  func testCanonicalUnsignedCredentialAndCensusUseStableCredentialID() throws {
    let vectors = try AdoptionCensusVectors.load()
    let unsignedCredential = try vectors.bytes("credential_unsigned_body")
    let credential = try BarnardAdoptionCredential.UnsignedBody.decode(unsignedCredential)

    XCTAssertEqual(credential.canonicalBytes(), unsignedCredential)
    XCTAssertEqual(hex(credential.credentialId), try vectors.string("credential_id"))

    let rotated = try BarnardAdoptionCredential.UnsignedBody.decode(
      try vectors.bytes("rotated_credential_unsigned_body")
    )
    XCTAssertEqual(hex(rotated.credentialId), try vectors.string("rotated_credential_id"))
    XCTAssertNotEqual(rotated.credentialId, credential.credentialId)

    let fullCredential = try vectors.bytes("credential_full")
    let verifiedCredential = try BarnardAdoptionCredential.decode(fullCredential)
    XCTAssertEqual(verifiedCredential.canonicalBytes, fullCredential)
    XCTAssertEqual(verifiedCredential.authorityPublicKey, try vectors.bytes("credential_authority_public_key"))
    XCTAssertEqual(
      try BarnardAdoptionCredential.encodeSigned(
        unsignedBody: credential,
        authorityPrivateKey: try vectors.bytes("credential_authority_test_private_key")
      ),
      fullCredential
    )

    let highSFullCredential = unsignedCredential + (try vectors.bytes("credential_signature_high_s"))
    XCTAssertThrowsError(try BarnardAdoptionCredential.decode(highSFullCredential)) { error in
      XCTAssertEqual(error as? BarnardAdoptionProtocolError, .nonCanonicalSignature)
    }

    // The same unsigned body must retain the same credentialId across two
    // independently-nonced but equally *valid* signatures over it - not just
    // two decodes of identical signature bytes, which can never disagree
    // regardless of whether re-signing actually preserves identity.
    let secondSignedCredential = unsignedCredential + (try vectors.bytes("credential_signature_second_valid"))
    let secondVerifiedCredential = try BarnardAdoptionCredential.decode(secondSignedCredential)
    XCTAssertNotEqual(secondVerifiedCredential.canonicalBytes, fullCredential)
    XCTAssertEqual(secondVerifiedCredential.credentialId, verifiedCredential.credentialId)

    let census = try BarnardSignedWindowCensus.UnsignedBody(
      credentialId: credential.credentialId,
      windowIndex: try vectors.uint64("census_window_index"),
      qualifiedVoterCount: try vectors.uint16("qualified_voter_count"),
      eligibleVoterCount: try vectors.uint16("eligible_voter_count"),
      countedSetMerkleRoot: try vectors.bytes("counted_set_merkle_root_v1")
    )
    XCTAssertEqual(census.canonicalBytes(), try vectors.bytes("census_unsigned_body"))

    let fullCensus = try vectors.bytes("census_full")
    let verifiedCensus = try BarnardSignedWindowCensus.decode(fullCensus)
    XCTAssertEqual(verifiedCensus.canonicalBytes, fullCensus)
    XCTAssertEqual(verifiedCensus.authorityPublicKey, try vectors.bytes("census_authority_public_key"))
    XCTAssertEqual(
      try BarnardSignedWindowCensus.encodeSigned(
        unsignedBody: census,
        authorityPrivateKey: try vectors.bytes("census_authority_test_private_key")
      ),
      fullCensus
    )

    XCTAssertThrowsError(try BarnardSignedWindowCensus.UnsignedBody(
      credentialId: credential.credentialId,
      windowIndex: try vectors.uint64("census_window_index"),
      qualifiedVoterCount: try vectors.uint16("qualified_voter_count"),
      eligibleVoterCount: try vectors.uint16("eligible_voter_count"),
      countedSetMerkleRoot: try vectors.bytes("counted_set_merkle_root_nonzero")
    )) { error in
      XCTAssertEqual(error as? BarnardAdoptionProtocolError, .nonCanonicalMerkleRoot)
    }

    let structurallyMaximalV2 = b005V2(
      displayName: String(repeating: "A", count: 64),
      scopeHash: try vectors.bytes("b004_adoption_scope_hash"),
      credential: unsignedCredential + Data(repeating: 0, count: 65),
      census: census.canonicalBytes() + Data(repeating: 0, count: 65)
    )
    XCTAssertEqual(structurallyMaximalV2.count, try vectors.int("maximum_b005_v2_bytes"))
    XCTAssertThrowsError(try BarnardB005V2Codec.decode(structurallyMaximalV2)) { error in
      XCTAssertEqual(error as? BarnardAdoptionProtocolError, .invalidCredentialSignature)
    }

    let b005 = try BarnardB005V2Codec.decode(try vectors.bytes("b005_v2_positive"))
    XCTAssertEqual(b005.eventDisplayName, try vectors.string("display_name"))
    XCTAssertEqual(try BarnardB005V2Codec.serialize(b005), try vectors.bytes("b005_v2_positive"))
    XCTAssertEqual(
      try BarnardAdoptionKeyDerivation.deriveTek(
        deviceSecret: try vectors.bytes("adoption_device_secret"),
        credentialId: verifiedCredential.credentialId
      ),
      try vectors.bytes("adoption_tek")
    )
    XCTAssertEqual(
      try BarnardAdoptionKeyDerivation.deriveSigningPublicKey(
        deviceSecret: try vectors.bytes("adoption_device_secret"),
        credentialId: verifiedCredential.credentialId
      ),
      try vectors.bytes("adoption_signing_public_key")
    )

    let registryDefinition = BarnardRegistryEventDefinition(
      eventId: verifiedCredential.unsignedBody.eventId,
      credentialId: verifiedCredential.credentialId,
      b004AdoptionScopeHash: verifiedCredential.unsignedBody.b004AdoptionScopeHash,
      displayNameHash: verifiedCredential.unsignedBody.displayNameHash,
      validFromUnixSeconds: verifiedCredential.unsignedBody.validFromUnixSeconds,
      validUntilUnixSeconds: verifiedCredential.unsignedBody.validUntilUnixSeconds,
      admissionMode: verifiedCredential.unsignedBody.admissionMode,
      censusDomainPolicy: try domainPolicy(vectors)
    )
    XCTAssertEqual(
      registryDefinition.verify(
        credential: verifiedCredential,
        census: verifiedCensus,
        nowUnixSeconds: verifiedCredential.unsignedBody.validFromUnixSeconds + 1
      ),
      .verified
    )

    let selfReferentialRotation = BarnardRegistryEventDefinition(
      eventId: verifiedCredential.unsignedBody.eventId,
      credentialId: verifiedCredential.credentialId,
      b004AdoptionScopeHash: verifiedCredential.unsignedBody.b004AdoptionScopeHash,
      displayNameHash: verifiedCredential.unsignedBody.displayNameHash,
      validFromUnixSeconds: verifiedCredential.unsignedBody.validFromUnixSeconds,
      validUntilUnixSeconds: verifiedCredential.unsignedBody.validUntilUnixSeconds,
      admissionMode: verifiedCredential.unsignedBody.admissionMode,
      censusDomainPolicy: try domainPolicy(vectors),
      replacesCredentialId: verifiedCredential.credentialId,
      effectiveWindowIndex: 6
    )
    XCTAssertEqual(
      selfReferentialRotation.verify(
        credential: verifiedCredential,
        census: verifiedCensus,
        nowUnixSeconds: verifiedCredential.unsignedBody.validFromUnixSeconds + 1
      ),
      .unverified
    )
  }

  func testDeriveSigningPublicKeyRejectsMalformedCredentialIdLength() throws {
    let deviceSecret = Data(repeating: 0xAB, count: 32)

    for malformedLength in [31, 33] {
      let malformedCredentialId = Data(repeating: 0xEF, count: malformedLength)
      XCTAssertThrowsError(
        try BarnardAdoptionKeyDerivation.deriveSigningPublicKey(
          deviceSecret: deviceSecret,
          credentialId: malformedCredentialId
        )
      ) { error in
        XCTAssertEqual(error as? BarnardAdoptionProtocolError, .invalidLength)
      }
    }

    let validCredentialId = Data(repeating: 0xCD, count: 32)
    XCTAssertEqual(
      try BarnardAdoptionKeyDerivation.deriveSigningPublicKey(
        deviceSecret: deviceSecret,
        credentialId: validCredentialId
      ).count,
      33
    )
  }

  func testLegacyV1B005AndEventCodeB004RemainLegacyOnly() throws {
    let legacyCode = "LEGACY-123"
    let legacyB004 = BarnardCrypto.computeEventCodeHash(legacyCode)
    let legacyPayload = try BarnardEventInfoCodec.serialize(
      eventCode: legacyCode,
      eventDisplayName: "Legacy Event",
      b004EventCodeHash: legacyB004
    )

    XCTAssertEqual(
      try BarnardEventInfoCodec.parse(legacyPayload),
      BarnardEventInfo(eventDisplayName: "Legacy Event", eventCodeHash: legacyB004)
    )
    XCTAssertEqual(legacyPayload.first, 0x01)
    XCTAssertNotEqual(legacyB004, try AdoptionCensusVectors.load().bytes("b004_adoption_scope_hash"))
  }

  func testCredentialWindowAtAdoption() throws {
    let vectors = try AdoptionCensusVectors.load()
    let policy = try domainPolicy(vectors)
    let input = try candidateInput(vectors, qualified: 4, eligible: 7, observedAt: 9_990,
      credentialAuthorityKey: 1, windowIndex: 33, validFrom: 9_990)
    let candidate = try BarnardVerifiedCensusCandidate.decodeAndBind(
      b005Bytes: input.b005Bytes, registryDefinition: input.registryDefinition, observedAtUnixSeconds: 9_990)
    for time: UInt64 in [9_990, 9_999] {
      XCTAssertEqual(BarnardAdoptionDecision.evaluate(candidates: [candidate], domainPolicy: policy, nowUnixSeconds: time),
        .autoAdopt(credentialId: candidate.credentialId))
    }
    for time: UInt64 in [9_989, 10_000, 10_005] {
      XCTAssertEqual(BarnardAdoptionDecision.evaluate(candidates: [candidate], domainPolicy: policy, nowUnixSeconds: time),
        .requiresChooser(.staleCandidate))
    }
  }

  func testRegistryGateAndCrossEventMajorityChooseOnlyAQualifiedOpenWinner() throws {
    let vectors = try AdoptionCensusVectors.load()
    let policy = try domainPolicy(vectors)
    let winner = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )
    let runnerUp = try candidate(
      vectors,
      qualified: 3,
      eligible: 7,
      observedAt: 1_545,
      credentialAuthorityKey: 2
    )

    // The vector's precomputed authority key hash must match what the SDK
    // actually derives (SHA-256 of the census authority's public key) for
    // both the configured domain policy and a real verified candidate.
    let expectedPrimaryAuthorityKeyHash = try vectors.bytes("authority_key_hash_primary")
    XCTAssertEqual(policy.authorizedAuthorityKeyHash, expectedPrimaryAuthorityKeyHash)
    XCTAssertEqual(winner.censusAuthorityKeyHash, expectedPrimaryAuthorityKeyHash)

    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [winner, runnerUp],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .autoAdopt(credentialId: winner.credentialId)
    )

    let unbound = try candidateInput(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )
    let definition = unbound.registryDefinition
    let mismatchedDefinition = BarnardRegistryEventDefinition(
      eventId: Data(repeating: 0, count: 32),
      credentialId: definition.credentialId,
      b004AdoptionScopeHash: definition.b004AdoptionScopeHash,
      displayNameHash: definition.displayNameHash,
      validFromUnixSeconds: definition.validFromUnixSeconds,
      validUntilUnixSeconds: definition.validUntilUnixSeconds,
      admissionMode: definition.admissionMode,
      censusDomainPolicy: definition.censusDomainPolicy
    )
    XCTAssertThrowsError(
      try BarnardVerifiedCensusCandidate.decodeAndBind(
        b005Bytes: unbound.b005Bytes,
        registryDefinition: mismatchedDefinition,
        observedAtUnixSeconds: 1_540
      )
    ) { error in
      XCTAssertEqual(error as? BarnardAdoptionProtocolError, .invalidField)
    }

    let gated = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      admissionMode: .gated,
      credentialAuthorityKey: 1
    )
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [gated],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .requiresChooser(.gated)
    )

    let noMajority = try candidate(
      vectors,
      qualified: 3,
      eligible: 6,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [noMajority],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .requiresChooser(.noClearMajority)
    )

    // Pin the staleness boundary to the policy's actual configured
    // maximumCandidateAgeSeconds rather than an arbitrary hardcoded offset,
    // so the threshold itself is constrained: exactly at the max age must
    // still be accepted, one second older must not.
    let atMaxAge = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_550 - policy.maximumCandidateAgeSeconds,
      credentialAuthorityKey: 1
    )
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [atMaxAge],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .autoAdopt(credentialId: atMaxAge.credentialId)
    )

    let oneSecondStale = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_550 - policy.maximumCandidateAgeSeconds - 1,
      credentialAuthorityKey: 1
    )
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [oneSecondStale],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .requiresChooser(.staleCandidate)
    )

    let wrongWindow = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1,
      windowIndex: winner.windowIndex + 1
    )
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [wrongWindow],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .requiresChooser(.wrongCensusWindow)
    )
  }

  /// An absent census (no verified candidates at all) is a non-answer, not
  /// an evaluated non-majority - a host UI must be able to tell these apart.
  func testAdoptionDecisionReturnsNoAuthoritativeCensusForEmptyCandidates() throws {
    let vectors = try AdoptionCensusVectors.load()
    let policy = try domainPolicy(vectors)

    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .requiresChooser(.noAuthoritativeCensus)
    )
  }

  /// A structurally invalid domain policy is a host misconfiguration, not an
  /// evaluated non-majority, even when candidates are present.
  func testAdoptionDecisionReturnsInvalidDomainPolicyForStructurallyInvalidPolicy() throws {
    let vectors = try AdoptionCensusVectors.load()
    let validPolicy = try domainPolicy(vectors)
    let invalidPolicy = BarnardCensusDomainPolicy(
      censusDomainId: validPolicy.censusDomainId,
      censusWindowSeconds: validPolicy.censusWindowSeconds,
      authorityPolicyEpoch: validPolicy.authorityPolicyEpoch,
      authorizedAuthorityKeyHash: validPolicy.authorizedAuthorityKeyHash,
      minimumEligibleVoterCount: 1,
      minimumQualifiedVoterCount: 10,
      maximumCandidateAgeSeconds: validPolicy.maximumCandidateAgeSeconds
    )
    let present = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )

    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [present],
        domainPolicy: invalidPolicy,
        nowUnixSeconds: 1_550
      ),
      .requiresChooser(.invalidDomainPolicy)
    )
  }

  /// A single off-domain candidate among otherwise-usable ones is normal
  /// steady state (e.g. a neighboring event sharing the same radio range)
  /// and MUST report the mixed-set reason `.domainMismatch`, not the
  /// wholesale-mismatch reason `.noCandidateInDomain` - the two are
  /// different product signals and MUST NOT collapse into one value.
  func testAdoptionDecisionDistinguishesNoCandidateInDomainFromMixedDomainMismatch() throws {
    let vectors = try AdoptionCensusVectors.load()
    let policy = try domainPolicy(vectors)
    let matching = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )

    let unbound = try candidateInput(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 2
    )
    let definition = unbound.registryDefinition
    let outOfDomainPolicy = BarnardCensusDomainPolicy(
      censusDomainId: Data(repeating: 0xEE, count: 32),
      censusWindowSeconds: definition.censusDomainPolicy.censusWindowSeconds,
      authorityPolicyEpoch: definition.censusDomainPolicy.authorityPolicyEpoch,
      authorizedAuthorityKeyHash: definition.censusDomainPolicy.authorizedAuthorityKeyHash,
      minimumEligibleVoterCount: definition.censusDomainPolicy.minimumEligibleVoterCount,
      minimumQualifiedVoterCount: definition.censusDomainPolicy.minimumQualifiedVoterCount,
      maximumCandidateAgeSeconds: definition.censusDomainPolicy.maximumCandidateAgeSeconds
    )
    let outOfDomainDefinition = BarnardRegistryEventDefinition(
      eventId: definition.eventId,
      credentialId: definition.credentialId,
      b004AdoptionScopeHash: definition.b004AdoptionScopeHash,
      displayNameHash: definition.displayNameHash,
      validFromUnixSeconds: definition.validFromUnixSeconds,
      validUntilUnixSeconds: definition.validUntilUnixSeconds,
      admissionMode: definition.admissionMode,
      censusDomainPolicy: outOfDomainPolicy
    )
    let outOfDomain = try BarnardVerifiedCensusCandidate.decodeAndBind(
      b005Bytes: unbound.b005Bytes,
      registryDefinition: outOfDomainDefinition,
      observedAtUnixSeconds: 1_540
    )

    // Wholesale: every candidate is off-domain.
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [outOfDomain],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .requiresChooser(.noCandidateInDomain)
    )

    // Mixed: at least one candidate matches, at least one does not - the
    // *old* reason must still be returned, not the new one.
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [matching, outOfDomain],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .requiresChooser(.domainMismatch)
    )
  }

  func testRotationAndDomainAuthorityConflictsFailClosed() throws {
    let vectors = try AdoptionCensusVectors.load()
    let policy = try domainPolicy(vectors)
    let active = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )
    let rotatedId = try vectors.bytes("rotated_credential_id")

    XCTAssertEqual(
      BarnardCredentialRotation.validate(
        activeCredentialId: active.credentialId,
        replacementCredentialId: rotatedId,
        replacesCredentialId: nil,
        activeWindowIndex: active.windowIndex,
        effectiveWindowIndex: active.windowIndex
      ),
      .credentialRotationInconsistency
    )

    XCTAssertEqual(
      BarnardCredentialRotation.validate(
        activeCredentialId: active.credentialId,
        replacementCredentialId: rotatedId,
        replacesCredentialId: active.credentialId,
        activeWindowIndex: active.windowIndex,
        effectiveWindowIndex: active.windowIndex + 1
      ),
      .validBoundaryReplacement
    )

    // A same-window replacement would let two credentials claim one census
    // window; it MUST fail closed.
    XCTAssertEqual(
      BarnardCredentialRotation.validate(
        activeCredentialId: active.credentialId,
        replacementCredentialId: rotatedId,
        replacesCredentialId: active.credentialId,
        activeWindowIndex: active.windowIndex,
        effectiveWindowIndex: active.windowIndex
      ),
      .credentialRotationInconsistency
    )

    // A backdated rotation could reactivate a superseded credential; it MUST
    // fail closed.
    XCTAssertEqual(
      BarnardCredentialRotation.validate(
        activeCredentialId: active.credentialId,
        replacementCredentialId: rotatedId,
        replacesCredentialId: active.credentialId,
        activeWindowIndex: active.windowIndex,
        effectiveWindowIndex: active.windowIndex - 1
      ),
      .credentialRotationInconsistency
    )

    let otherAuthority = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 2,
      censusAuthorityKey: 1
    )
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [active, otherAuthority],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .domainAuthorityInconsistency
    )
  }

  func testVerifiedCandidateFactoryPreservesSignedCountsAndRejectsUnboundBytes() throws {
    let vectors = try AdoptionCensusVectors.load()
    let policy = try domainPolicy(vectors)
    let signedZero = try candidate(
      vectors,
      qualified: 0,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )

    XCTAssertEqual(signedZero.qualifiedVoterCount, 0)
    XCTAssertEqual(signedZero.eligibleVoterCount, 7)
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(
        candidates: [signedZero],
        domainPolicy: policy,
        nowUnixSeconds: 1_550
      ),
      .requiresChooser(.noClearMajority)
    )

    let bound = try candidateInput(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )
    var tamperedBytes = bound.b005Bytes
    tamperedBytes[tamperedBytes.index(before: tamperedBytes.endIndex)] ^= 0x01
    XCTAssertThrowsError(
      try BarnardVerifiedCensusCandidate.decodeAndBind(
        b005Bytes: tamperedBytes,
        registryDefinition: bound.registryDefinition,
        observedAtUnixSeconds: 1_540
      )
    ) { error in
      // Flipping the payload's last byte flips the census signature's raw
      // recoveryId byte (0<->1), which is still canonical, so decode()
      // recovers a *different*, wrong authority public key rather than
      // failing outright; decodeAndBind's registry-binding check is what
      // actually rejects it, once that wrong key's hash doesn't match the
      // configured authority. Verified precisely (not assumed) against the
      // real vector bytes before writing this assertion.
      XCTAssertEqual(error as? BarnardAdoptionProtocolError, .invalidField)
    }
  }

  func testRelayCacheUsesBoundArtifactsExpiryWatermarkAndTwoPayloadHardCap() throws {
    let vectors = try AdoptionCensusVectors.load()
    let first = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )
    let conflict = try candidate(
      vectors,
      qualified: 5,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )
    let thirdPayload = try candidate(
      vectors,
      qualified: 6,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )
    let conflictCache = BarnardCensusRelayCache(
      maximumActiveTuples: 4,
      maximumPayloadsPerConflict: 99
    )
    XCTAssertEqual(conflictCache.record(first), .acceptedForRelay)
    XCTAssertEqual(conflictCache.record(first), .duplicate)
    XCTAssertEqual(conflictCache.record(conflict), .censusEquivocation)
    XCTAssertEqual(conflictCache.record(thirdPayload), .censusEquivocation)
    XCTAssertEqual(conflictCache.relayDisposition(for: first.censusTuple), .blockedByEquivocation)
    XCTAssertEqual(conflictCache.retainedPayloadCount(for: first.censusTuple), 2)

    let replayCache = BarnardCensusRelayCache(
      maximumActiveTuples: 1,
      maximumPayloadsPerConflict: 99
    )
    let laterWindow = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_840,
      credentialAuthorityKey: 1,
      windowIndex: first.windowIndex + 1
    )
    XCTAssertEqual(replayCache.record(first), .acceptedForRelay)
    replayCache.prune(expiredThroughWindow: first.windowIndex + 1)
    XCTAssertEqual(replayCache.record(laterWindow), .acceptedForRelay)
    replayCache.prune(expiredThroughWindow: laterWindow.windowIndex + 1)
    XCTAssertEqual(replayCache.record(first), .expired)
  }

  func testB005RejectsC1UnicodeControlInDisplayName() throws {
    let vectors = try AdoptionCensusVectors.load()
    let c1DisplayName = "Barnard\u{0085}Tap"
    let malformed = b005V2(
      displayName: c1DisplayName,
      scopeHash: try vectors.bytes("b004_adoption_scope_hash"),
      credential: try vectors.bytes("credential_full"),
      census: try vectors.bytes("census_full")
    )

    XCTAssertThrowsError(try BarnardB005V2Codec.decode(malformed)) { error in
      XCTAssertEqual(error as? BarnardAdoptionProtocolError, .invalidDisplayName)
    }
  }

  /// A payload invalid in two independent ways at once (bad display name AND
  /// wrong-length scope hash) must report the *same* rejection reason on both
  /// platforms, so frozen cross-platform negative test vectors can pin a
  /// single reason code. Swift checks the display name (0x01 TLV) before the
  /// scope hash (0x02 TLV); Android must match this order.
  func testB005ChecksDisplayNameBeforeScopeLength() throws {
    let vectors = try AdoptionCensusVectors.load()
    let malformed = b005V2(
      displayName: "Barnard\u{0085}Tap",
      scopeHash: Data(repeating: 0xAB, count: 7),
      credential: try vectors.bytes("credential_full"),
      census: try vectors.bytes("census_full")
    )

    XCTAssertThrowsError(try BarnardB005V2Codec.decode(malformed)) { error in
      XCTAssertEqual(error as? BarnardAdoptionProtocolError, .invalidDisplayName)
    }
  }

  /// `eventDisplayName`'s 1-64 length limit is a UTF-8 byte count, not a
  /// Unicode character count (spec.md B005 format version 2 table). A name
  /// at the exact 64-byte boundary using multi-byte UTF-8 characters must be
  /// accepted; one byte over must be rejected.
  func testB005AcceptsDisplayNameAtUtf8ByteBoundaryAndRejectsOneByteOver() throws {
    let vectors = try AdoptionCensusVectors.load()
    let boundaryName = try vectors.string("boundary_display_name")
    XCTAssertEqual(Data(boundaryName.utf8).count, 64)
    XCTAssertLessThan(boundaryName.count, 64)

    let unsignedCredential = try BarnardAdoptionCredential.UnsignedBody(
      admissionMode: .open,
      eventId: try vectors.bytes("event_id"),
      b004AdoptionScopeHash: try vectors.bytes("b004_adoption_scope_hash"),
      displayNameHash: BarnardCrypto.sha256(Data(boundaryName.utf8)),
      validFromUnixSeconds: try vectors.uint64("valid_from_unix_seconds"),
      validUntilUnixSeconds: try vectors.uint64("valid_until_unix_seconds"),
      censusWindowSeconds: UInt32(try vectors.int("census_window_seconds"))
    )
    let credential = try BarnardAdoptionCredential.decode(
      try BarnardAdoptionCredential.encodeSigned(
        unsignedBody: unsignedCredential,
        authorityPrivateKey: try vectors.bytes("credential_authority_test_private_key")
      )
    )
    let census = try BarnardSignedWindowCensus.decode(
      try BarnardSignedWindowCensus.encodeSigned(
        unsignedBody: try BarnardSignedWindowCensus.UnsignedBody(
          credentialId: credential.credentialId,
          windowIndex: try vectors.uint64("census_window_index"),
          qualifiedVoterCount: try vectors.uint16("qualified_voter_count"),
          eligibleVoterCount: try vectors.uint16("eligible_voter_count"),
          countedSetMerkleRoot: try vectors.bytes("counted_set_merkle_root_v1")
        ),
        authorityPrivateKey: try vectors.bytes("census_authority_test_private_key")
      )
    )

    let accepted = try BarnardB005V2Codec.serialize(
      BarnardB005V2Payload(
        eventDisplayName: boundaryName,
        b004AdoptionScopeHash: try vectors.bytes("b004_adoption_scope_hash"),
        credential: credential,
        census: census
      )
    )
    let decoded = try BarnardB005V2Codec.decode(accepted)
    XCTAssertEqual(decoded.eventDisplayName, boundaryName)

    let oneByteOverName = boundaryName + "!"
    XCTAssertEqual(Data(oneByteOverName.utf8).count, 65)
    XCTAssertThrowsError(
      try BarnardB005V2Codec.serialize(
        BarnardB005V2Payload(
          eventDisplayName: oneByteOverName,
          b004AdoptionScopeHash: try vectors.bytes("b004_adoption_scope_hash"),
          credential: credential,
          census: census
        )
      )
    ) { error in
      XCTAssertEqual(error as? BarnardAdoptionProtocolError, .invalidDisplayName)
    }
  }

  /// `Data` slices preserve the original buffer's indices instead of
  /// renumbering from zero (e.g. `someData.dropFirst(n)`), which is a
  /// completely normal shape for a TLV value a host extracted from a larger
  /// scan-record buffer upstream. `decode` must normalize offsets internally
  /// rather than assume a zero-based buffer.
  func testDecodeAcceptsNonZeroBasedDataSlice() throws {
    let vectors = try AdoptionCensusVectors.load()
    let validB005 = try vectors.bytes("b005_v2_positive")

    let prefixJunk = Data(repeating: 0xFF, count: 16)
    let slicedB005 = (prefixJunk + validB005).dropFirst(prefixJunk.count)
    XCTAssertEqual(slicedB005.startIndex, prefixJunk.count)
    XCTAssertEqual(Data(slicedB005), validB005)

    let payload = try BarnardB005V2Codec.decode(slicedB005)
    XCTAssertEqual(payload.eventDisplayName, try vectors.string("display_name"))
    XCTAssertEqual(try BarnardB005V2Codec.serialize(payload), validB005)
  }

  func testUnsignedBodyDecodersAcceptNonZeroBasedDataSlices() throws {
    let vectors = try AdoptionCensusVectors.load()
    let credential = try vectors.bytes("credential_unsigned_body")
    let census = try vectors.bytes("census_unsigned_body")
    let credentialSlice = (Data([0]) + credential).dropFirst()
    let censusSlice = (Data([0]) + census).dropFirst()
    XCTAssertEqual(credentialSlice.startIndex, 1)
    XCTAssertEqual(censusSlice.startIndex, 1)
    XCTAssertEqual(try BarnardAdoptionCredential.UnsignedBody.decode(credentialSlice).canonicalBytes(), credential)
    XCTAssertEqual(try BarnardSignedWindowCensus.UnsignedBody.decode(censusSlice).canonicalBytes(), census)
  }

  func testVectorParserDecodesEscapesAndRejectsDuplicateKeys() throws {
    let escaped = try AdoptionCensusVectors(contents: "value=first\\nsecond\\\\tail\n")
    XCTAssertEqual(try escaped.string("value"), "first\nsecond\\tail")
    XCTAssertThrowsError(try AdoptionCensusVectors(contents: "same=one\nsame=two\n"))
    XCTAssertThrowsError(try AdoptionCensusVectors(contents: "value=bad\\q\n"))
  }

  func testSelfCheckRequiresVerifiedSameCredentialPeerWithoutCrossDeviceTEKResolution() throws {
    let vectors = try AdoptionCensusVectors.load()
    let local = try candidate(
      vectors,
      qualified: 4,
      eligible: 7,
      observedAt: 1_540,
      credentialAuthorityKey: 1
    )
    let tracker = BarnardAutoAdoptionSelfCheck(
      credentialId: local.credentialId,
      b004AdoptionScopeHash: try vectors.bytes("b004_adoption_scope_hash"),
      requiredCompleteWindows: try vectors.int("self_check_complete_windows")
    )

    let validPeer = BarnardDirectGattPeerObservation(
      ephemeralPeerHandle: "session-peer-1",
      b004Value: try vectors.bytes("b004_adoption_scope_hash"),
      b002Value: try vectors.bytes("valid_peer_b002"),
      verifiedB005CredentialId: local.credentialId,
      registryVerification: .verified
    )
    XCTAssertEqual(tracker.observe(validPeer, inWindow: local.windowIndex + 1), .peerConfirmed)

    let invalidPeer = BarnardDirectGattPeerObservation(
      ephemeralPeerHandle: "session-peer-2",
      b004Value: try vectors.bytes("b004_adoption_scope_hash"),
      b002Value: try vectors.bytes("malformed_peer_b002"),
      verifiedB005CredentialId: local.credentialId,
      registryVerification: .verified
    )
    XCTAssertEqual(tracker.observe(invalidPeer, inWindow: local.windowIndex + 2), .ignored)

    let wrongCredentialPeer = BarnardDirectGattPeerObservation(
      ephemeralPeerHandle: "session-peer-3",
      b004Value: try vectors.bytes("b004_adoption_scope_hash"),
      b002Value: try vectors.bytes("valid_peer_b002"),
      verifiedB005CredentialId: try vectors.bytes("rotated_credential_id"),
      registryVerification: .verified
    )
    XCTAssertEqual(tracker.observe(wrongCredentialPeer, inWindow: local.windowIndex + 2), .ignored)

    let unverifiedPeer = BarnardDirectGattPeerObservation(
      ephemeralPeerHandle: "session-peer-4",
      b004Value: try vectors.bytes("b004_adoption_scope_hash"),
      b002Value: try vectors.bytes("valid_peer_b002"),
      verifiedB005CredentialId: local.credentialId,
      registryVerification: .unverified
    )
    XCTAssertEqual(tracker.observe(unverifiedPeer, inWindow: local.windowIndex + 2), .ignored)

    // Repeated confirmation from the same rotating peer handle must not
    // inflate any internal state: re-observing the identical valid peer
    // still reports `.peerConfirmed`, but must have no additional effect -
    // asserted below via completeWindow's suppression staying identical to
    // a single confirmation.
    XCTAssertEqual(tracker.observe(validPeer, inWindow: local.windowIndex + 2), .peerConfirmed)

    // The confirmed peer must actually suppress the switch prompt: complete
    // the required number of windows on the tracker that already reached
    // .peerConfirmed (not a fresh tracker) and assert it never presents the
    // prompt. An implementation that always shows the prompt after enough
    // windows regardless of confirmation would fail this.
    XCTAssertEqual(tracker.completeWindow(local.windowIndex + 1), .continueChecking)
    XCTAssertEqual(tracker.completeWindow(local.windowIndex + 2), .continueChecking)
    XCTAssertEqual(tracker.completeWindow(local.windowIndex + 3), .continueChecking)

    let noPeerTracker = BarnardAutoAdoptionSelfCheck(
      credentialId: local.credentialId,
      b004AdoptionScopeHash: try vectors.bytes("b004_adoption_scope_hash"),
      requiredCompleteWindows: try vectors.int("self_check_complete_windows")
    )
    XCTAssertEqual(noPeerTracker.completeWindow(local.windowIndex + 1), .continueChecking)
    XCTAssertEqual(noPeerTracker.completeWindow(local.windowIndex + 2), .continueChecking)
    XCTAssertEqual(noPeerTracker.completeWindow(local.windowIndex + 3), .presentSwitchPrompt)
  }

  func testDecisionChecksCredentialExpiryWithinWindow() throws {
    let vectors = try AdoptionCensusVectors.load()
    let policy = try domainPolicy(vectors)
    let observed = try vectors.uint64("expiry_observed_at")
    let expiry = try vectors.uint64("expiry_valid_until")
    let input = try candidateInput(
      vectors, qualified: 4, eligible: 7, observedAt: observed,
      credentialAuthorityKey: 1, validUntil: expiry
    )
    let winner = try BarnardVerifiedCensusCandidate.decodeAndBind(
      b005Bytes: input.b005Bytes, registryDefinition: input.registryDefinition,
      observedAtUnixSeconds: observed
    )
    XCTAssertEqual(
      BarnardAdoptionDecision.evaluate(candidates: [winner], domainPolicy: policy, nowUnixSeconds: expiry - 1),
      .autoAdopt(credentialId: winner.credentialId)
    )
    for now in [expiry, try vectors.uint64("expiry_evaluated_at")] {
      XCTAssertEqual(
        BarnardAdoptionDecision.evaluate(candidates: [winner], domainPolicy: policy, nowUnixSeconds: now),
        .requiresChooser(.staleCandidate)
      )
    }
  }

  func testDecisionCountsIdenticalBytesOnceAndRejectsEquivocation() throws {
    let vectors = try AdoptionCensusVectors.load()
    let policy = try domainPolicy(vectors)
    let now = try vectors.uint64("decision_now")
    func bound(_ key: String) throws -> BarnardVerifiedCensusCandidate {
      try candidate(
        vectors, qualified: vectors.uint16(key), eligible: vectors.uint16("eligible_voter_count"),
        observedAt: vectors.uint64("decision_observed_at"), credentialAuthorityKey: 1
      )
    }
    let other = try bound("equivocation_qualified")
    for key in ["qualified_voter_count", "equivocation_second_winner"] {
      let winner = try bound(key)
      XCTAssertEqual(
        BarnardAdoptionDecision.evaluate(candidates: [winner, winner], domainPolicy: policy, nowUnixSeconds: now),
        .autoAdopt(credentialId: winner.credentialId)
      )
      for pair in [[winner, other], [other, winner]] {
        let decision = BarnardAdoptionDecision.evaluate(candidates: pair, domainPolicy: policy, nowUnixSeconds: now)
        guard case .requiresChooser(let reason) = decision else {
          return XCTFail("Conflicting bytes must require a chooser")
        }
        XCTAssertEqual(String(describing: reason), "censusEquivocation")
      }
    }
  }

  func testReplacementRequiresEffectiveObservationAndSignedWindow() throws {
    let vectors = try AdoptionCensusVectors.load()
    let window = try vectors.uint64("replacement_effective_window")
    let boundary = try vectors.uint64("replacement_boundary")
    func bind(_ observed: UInt64, _ signedWindow: UInt64) throws -> BarnardVerifiedCensusCandidate {
      let input = try candidateInput(
        vectors, qualified: 4, eligible: 7, observedAt: observed, credentialAuthorityKey: 1,
        windowIndex: signedWindow, effectiveWindow: window
      )
      return try BarnardVerifiedCensusCandidate.decodeAndBind(
        b005Bytes: input.b005Bytes, registryDefinition: input.registryDefinition,
        observedAtUnixSeconds: observed
      )
    }
    XCTAssertThrowsError(try bind(boundary - 1, window - 1))
    XCTAssertThrowsError(try bind(boundary - 1, window))
    XCTAssertThrowsError(try bind(boundary, window - 1))
    XCTAssertNoThrow(try bind(boundary, window))
    XCTAssertNoThrow(try bind(boundary + 300, window + 1))
  }

  private func domainPolicy(
    _ vectors: AdoptionCensusVectors,
    authorityPublicKey: Data? = nil
  ) throws -> BarnardCensusDomainPolicy {
    BarnardCensusDomainPolicy(
      censusDomainId: try vectors.bytes("census_domain_id"),
      censusWindowSeconds: UInt32(try vectors.int("census_window_seconds")),
      authorityPolicyEpoch: UInt32(try vectors.int("census_authority_policy_epoch")),
      authorizedAuthorityKeyHash: BarnardCrypto.sha256(
        try (authorityPublicKey ?? vectors.bytes("census_authority_public_key"))
      ),
      minimumEligibleVoterCount: UInt16(try vectors.int("minimum_eligible_voters")),
      minimumQualifiedVoterCount: UInt16(try vectors.int("minimum_qualified_voters"))
    )
  }

  private struct BoundCandidateInput {
    let b005Bytes: Data
    let registryDefinition: BarnardRegistryEventDefinition
  }

  private func candidate(
    _ vectors: AdoptionCensusVectors,
    qualified: UInt16,
    eligible: UInt16,
    observedAt: UInt64,
    admissionMode: BarnardAdoptionAdmissionMode = .open,
    credentialAuthorityKey: Int,
    censusAuthorityKey: Int = 2,
    windowIndex: UInt64? = nil
  ) throws -> BarnardVerifiedCensusCandidate {
    let input = try candidateInput(
      vectors,
      qualified: qualified,
      eligible: eligible,
      observedAt: observedAt,
      admissionMode: admissionMode,
      credentialAuthorityKey: credentialAuthorityKey,
      censusAuthorityKey: censusAuthorityKey,
      windowIndex: windowIndex
    )
    return try BarnardVerifiedCensusCandidate.decodeAndBind(
      b005Bytes: input.b005Bytes,
      registryDefinition: input.registryDefinition,
      observedAtUnixSeconds: observedAt
    )
  }

  private func candidateInput(
    _ vectors: AdoptionCensusVectors,
    qualified: UInt16,
    eligible: UInt16,
    observedAt: UInt64,
    admissionMode: BarnardAdoptionAdmissionMode = .open,
    credentialAuthorityKey: Int,
    censusAuthorityKey: Int = 2,
    windowIndex: UInt64? = nil,
    validFrom: UInt64 = 0,
    validUntil: UInt64 = 10_000,
    effectiveWindow: UInt64? = nil
  ) throws -> BoundCandidateInput {
    let credentialAuthority = try authorityKey(vectors, index: credentialAuthorityKey)
    let censusAuthority = try authorityKey(vectors, index: censusAuthorityKey)
    let displayName = try vectors.string("display_name")
    let unsignedCredential = try BarnardAdoptionCredential.UnsignedBody(
      admissionMode: admissionMode,
      eventId: BarnardCrypto.sha256(credentialAuthority.publicKey),
      b004AdoptionScopeHash: try vectors.bytes("b004_adoption_scope_hash"),
      displayNameHash: BarnardCrypto.sha256(Data(displayName.utf8)),
      validFromUnixSeconds: validFrom,
      validUntilUnixSeconds: validUntil,
      censusWindowSeconds: UInt32(try vectors.int("census_window_seconds"))
    )
    let credential = try BarnardAdoptionCredential.decode(
      BarnardAdoptionCredential.encodeSigned(
        unsignedBody: unsignedCredential,
        authorityPrivateKey: credentialAuthority.privateKey
      )
    )
    let census = try BarnardSignedWindowCensus.decode(
      BarnardSignedWindowCensus.encodeSigned(
        unsignedBody: try BarnardSignedWindowCensus.UnsignedBody(
          credentialId: credential.credentialId,
          windowIndex: try (windowIndex ?? vectors.uint64("census_window_index")),
          qualifiedVoterCount: qualified,
          eligibleVoterCount: eligible,
          countedSetMerkleRoot: try vectors.bytes("counted_set_merkle_root_v1")
        ),
        authorityPrivateKey: censusAuthority.privateKey
      )
    )
    let b005Bytes = try BarnardB005V2Codec.serialize(
      BarnardB005V2Payload(
        eventDisplayName: displayName,
        b004AdoptionScopeHash: try vectors.bytes("b004_adoption_scope_hash"),
        credential: credential,
        census: census
      )
    )
    let registryDefinition = BarnardRegistryEventDefinition(
      eventId: credential.unsignedBody.eventId,
      credentialId: credential.credentialId,
      b004AdoptionScopeHash: credential.unsignedBody.b004AdoptionScopeHash,
      displayNameHash: credential.unsignedBody.displayNameHash,
      validFromUnixSeconds: credential.unsignedBody.validFromUnixSeconds,
      validUntilUnixSeconds: credential.unsignedBody.validUntilUnixSeconds,
      admissionMode: credential.unsignedBody.admissionMode,
      censusDomainPolicy: try domainPolicy(vectors, authorityPublicKey: censusAuthority.publicKey),
      replacesCredentialId: effectiveWindow == nil ? nil : Data(repeating: 1, count: 32),
      effectiveWindowIndex: effectiveWindow
    )
    return BoundCandidateInput(b005Bytes: b005Bytes, registryDefinition: registryDefinition)
  }

  private func authorityKey(
    _ vectors: AdoptionCensusVectors,
    index: Int
  ) throws -> (privateKey: Data, publicKey: Data) {
    switch index {
    case 1:
      return (
        try vectors.bytes("credential_authority_test_private_key"),
        try vectors.bytes("credential_authority_public_key")
      )
    case 2:
      return (
        try vectors.bytes("census_authority_test_private_key"),
        try vectors.bytes("census_authority_public_key")
      )
    default:
      fatalError("unsupported deterministic authority test key")
    }
  }

  private func b005V2(displayName: String, scopeHash: Data, credential: Data, census: Data) -> Data {
    var payload = Data([0x02])
    appendTlv(type: 0x01, value: Data(displayName.utf8), to: &payload)
    appendTlv(type: 0x02, value: scopeHash, to: &payload)
    appendTlv(type: 0x20, value: credential, to: &payload)
    appendTlv(type: 0x21, value: census, to: &payload)
    return payload
  }

  private func appendTlv(type: UInt8, value: Data, to payload: inout Data) {
    payload.append(type)
    payload.append(UInt8((value.count >> 8) & 0xff))
    payload.append(UInt8(value.count & 0xff))
    payload.append(value)
  }
}

private struct AdoptionCensusVectors {
  private let values: [String: String]

  static func load() throws -> AdoptionCensusVectors {
    var directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    for _ in 0..<20 {
      let candidate = directory.appendingPathComponent("test-vectors/adoption-census-v1.txt")
      if FileManager.default.fileExists(atPath: candidate.path) {
        return try AdoptionCensusVectors(contents: String(contentsOf: candidate, encoding: .utf8))
      }
      let parent = directory.deletingLastPathComponent()
      if parent.path == directory.path { break }
      directory = parent
    }
    throw VectorError.missingFile
  }

  func string(_ key: String) throws -> String {
    guard let value = values[key] else { throw VectorError.missingKey(key) }
    return value
  }

  func bytes(_ key: String) throws -> Data {
    let value = try string(key)
    guard value.count.isMultiple(of: 2) else { throw VectorError.malformedHex(key) }
    var bytes = Data()
    var index = value.startIndex
    while index < value.endIndex {
      let next = value.index(index, offsetBy: 2)
      guard let byte = UInt8(value[index..<next], radix: 16) else {
        throw VectorError.malformedHex(key)
      }
      bytes.append(byte)
      index = next
    }
    return bytes
  }

  func int(_ key: String) throws -> Int {
    guard let value = Int(try string(key)) else { throw VectorError.malformedInteger(key) }
    return value
  }

  func uint16(_ key: String) throws -> UInt16 {
    guard let value = UInt16(try string(key)) else { throw VectorError.malformedInteger(key) }
    return value
  }

  func uint64(_ key: String) throws -> UInt64 {
    guard let value = UInt64(try string(key)) else { throw VectorError.malformedInteger(key) }
    return value
  }

  fileprivate init(contents: String) throws {
    var parsed: [String: String] = [:]
    for line in contents.split(separator: "\n", omittingEmptySubsequences: false) {
      guard !line.isEmpty, !line.hasPrefix("#") else { continue }
      guard let separator = line.firstIndex(of: "=") else { throw VectorError.malformedLine(String(line)) }
      let key = String(line[..<separator])
      guard !key.isEmpty, key.utf8.allSatisfy({
        (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0)
          || (0x30...0x39).contains($0) || $0 == 0x5f
      }) else {
        throw VectorError.malformedLine(String(line))
      }
      guard parsed[key] == nil else { throw VectorError.malformedLine(String(line)) }
      parsed[key] = try Self.decodeValue(
        String(line[line.index(after: separator)...]),
        line: String(line)
      )
    }
    values = parsed
  }

  private static func decodeValue(_ rawValue: String, line: String) throws -> String {
    var decoded = ""
    var escaping = false
    for scalar in rawValue.unicodeScalars {
      if escaping {
        switch scalar.value {
        case 0x6e:
          decoded.append(contentsOf: "\n")
        case 0x5c:
          decoded.append(contentsOf: "\\")
        default:
          throw VectorError.malformedLine(line)
        }
        escaping = false
      } else if scalar.value == 0x5c {
        escaping = true
      } else {
        decoded.unicodeScalars.append(scalar)
      }
    }
    guard !escaping else { throw VectorError.malformedLine(line) }
    return decoded
  }

  private enum VectorError: Error {
    case missingFile
    case missingKey(String)
    case malformedHex(String)
    case malformedInteger(String)
    case malformedLine(String)
  }
}

private func hex(_ data: Data) -> String {
  data.map { String(format: "%02x", $0) }.joined()
}
