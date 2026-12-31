# Changelog

Barnard uses whole-monorepo semantic versions: one `vX.Y.Z` tag identifies the
same protocol semantics across the Swift, Kotlin, Dart, and React Native
packages.

This file records the changes a consumer has to act on — breaking changes above
all. It is not the release notes. The GitHub release for a tag is generated from
PRs, resolved issues, and `specs/` changes by
`.github/workflows/release-notes.yml`; the entries here are the input the release
driver draws the drafted summary from (see `RELEASING.md`).

## Unreleased

### Breaking

- **New adoption and B005 error cases.** Exhaustive Swift `switch` and Kotlin
  `when` expressions must handle `censusEquivocation` / `CENSUS_EQUIVOCATION`
  in `BarnardAdoptionFallbackReason` and `invalidCertificate` /
  `INVALID_CERTIFICATE` in `BarnardB005EncodeError`. The v3 adoption decision
  schema now accepts `census_equivocation` as a reason for `requires_chooser`.

- **Flutter reports incomplete events and bad input as errors.** An event with
  an unknown type, or without a timestamp, signal strength or ENIN, is an error
  on the event stream; it was filled in with a made-up value before.
  `bufferMaxSamples` must be above 0, and `submitEventIdHash` throws
  `ArgumentError` for a hash or challenge of the wrong length. `allGranted` is
  false when the permission answer is incomplete.
- **React Native identity calls refuse bad input.** Text that is not whole
  hexadecimal bytes, an ENIN that is not a whole number and values of the wrong
  length are errors.

### Changed

- **The event display name belongs to the joined event.** Joining another
  event or leaving now clears the name set with `configureEventInfoServing`,
  so B005 cannot carry one event's name with another event's hash. Join the
  event first, then set its name.
- **Swift: `stopAuto()` also stops answering reads.** Every Bluetooth read is
  refused until the next `startAuto` or `startAdvertise`. A start that a host
  makes from a callback inside `stopAuto()` does not undo the stop. The iOS code
  in the Flutter and React Native packages does not do this yet.

### Fixed

- **Automatic adoption counts each signed census artifact once.** Different
  signed bytes for the same census tuple now require the chooser. Both SDKs
  recheck credential expiry at adoption and treat an expired candidate as stale.
- **The B005 v2 encoder checks delegation certificates.** Swift and Kotlin
  refuse a certificate unless it passes the verifier's checks for this event
  at one or more ENINs in the relay window. Relay expiry remains exclusive.
- **A replacement credential counts only from its boundary.** Verification
  returns unverified until both the current time and the census reach its
  effective window. It returned verified before.
- **Swift: dates without a time window no longer crash.** For a date before
  1970 or outside the range, `calculateEnin` returns 0 and `stableReadEnin`
  returns nil. The React Native copy does the same.
- **Swift adoption accepts a `Data` slice**, and the Kotlin adoption codec
  refuses a display name with an unpaired surrogate.

## 0.10.0 — 2026-12-12

*Correction added on 2026-12-12 after the v0.10.0 tag was cut. The tagged
changelog still listed the B005 error rename under Unreleased and omitted the
other changes below. These changes shipped in v0.10.0.*

### Breaking

- **B005 structural errors now name `maxRelayHops` at envelope offset `A+15`**
  (`A = 74 + 33n`), matching specs 122 and 134. Swift: before `BarnardB005StructureError.eventCodeHashTlvType`, after `BarnardB005StructureError.maxRelayHops`; Kotlin: before `BarnardB005StructureError.EVENT_CODE_HASH_TLV_TYPE`, after `BarnardB005StructureError.MAX_RELAY_HOPS`.
  Consumers with exhaustive Swift `switch` or Kotlin `when` branches must rename
  the old case to the corresponding new case; no deprecated alias is provided.
  Rejection behavior is unchanged: this byte must still be exactly `0x02`.

### Added

- **Swift B002 read responses.** Set `BarnardEngine.onB002ReadResponse` on
  the main queue to inspect the rotating identifier selected for a Bluetooth
  read, its generation time and interval, the offset, the response bytes and
  the local dispatch time. The callback runs synchronously after dispatch to
  CoreBluetooth. It cannot confirm reception by another device. The handler
  defaults to nil. Keep raw identifiers out of logs and analytics.
- **Offline B005 verification on macOS.** The Swift package in
  [tools/b005-envelope-verifier](tools/b005-envelope-verifier/README.md)
  builds `B005EnvelopeVerifier`. The default operation checks a signed
  envelope and its relay window. Use `authority-v1` to check the signer,
  role and signed window against an authenticated definition and signer set
  you supply. The tool performs no registry lookup. Check the received
  container before extracting the envelope and keep receipts local.

### Fixed

- **Android device secret initialization.** Sensing and signing now share
  a lock in each Android SDK package, including the Flutter and React Native
  integrations. On concurrent first use in one process they use the same
  stored secret. A failed synchronous write raises an error. This lock does
  not coordinate multiple processes.
- **Protocol clarifications.** Specification 122 counts only complete
  intervals (ENINs) inside the definition. `validThroughEnin` is inclusive
  and `relayExpiresAtEnin` is exclusive. Specification 134 counts relay
  density as saturated for 30 seconds from the most recent overflow
  observation and clears that state when the selected payload changes.

### Development

- The Flutter example now requires Dart `^3.13.7`. The repository pins
  Flutter 3.47.8. The plugin keeps its existing SDK lower bounds.

## 0.9.2 — 2026-09-14

### Added

- **Wallet binding verification on the Android SDK.** `BarnardIdentity` now
  exposes strict EOA signature classification and verifies the canonical
  `personal_sign` wallet claim together with the owner-key acknowledgement.
  ERC-6492 smart-wallet signatures are identified as unsupported so consumers
  can fail closed without treating them as malformed EOA signatures.

### Fixed

- Android Gradle version discovery is anchored at the Barnard repository root,
  so an included build derives its version from the release tag even when
  Gradle is invoked from a consumer checkout.

## 0.9.1 — 2026-09-10

### Added

- **A public B005 v2 envelope encoder on both cores.** `BarnardB005EnvelopeV2.encodeUnsignedEnvelope`
  takes the typed fields spec 122 defines and returns the canonical `tbs` range together with the
  digest an issuer signs, `SHA256("barnard-b005-event-info:v1" || tbs)`;
  `assembleSignedEnvelope` appends the 65-byte signature, and the existing `encodeContainer`
  wraps the result. New supporting types: `BarnardB005EnvelopeFields`,
  `BarnardB005UnsignedEnvelope` and `BarnardB005EncodeError`.

  Until now barnard shipped every part of B005 v2 handling **except** the one that produces the
  bytes — `buildSigStructure`, `signRecoverable`, `encodeContainer` and the whole verify side all
  existed, but the envelope body had no encoder on either platform, so every issuer would have
  re-implemented the layout.

  **The encoder refuses anything `verify` would reject**, and names the rule rather than returning
  nothing: key count, length and strict ordering; join mode; `eninSeconds`; the open-mode binding
  of `eventCodeHash` to the derived `eventId`; display-name length, forbidden control characters
  and **NFC normalisation**; **authority keys being valid compressed secp256k1 points**;
  certificate length; the window relations `verify` enforces; the 12-ENIN relay lifetime cap; and
  the 508-byte bound. The Kotlin encoder additionally rejects field values outside their wire
  ranges, which its `Int`/`Long` parameters can express and the wire cannot; Swift's `UInt16` and
  `UInt32` fields make that unrepresentable.

  `encodeUnsignedEnvelope` therefore takes the same injected capabilities `verify` takes — a
  display-name normaliser on Swift, and a key recoverer on both — because `BarnardCore` is
  stdlib-only and NFC and curve arithmetic have to arrive from the platform. An issuer that can emit unverifiable bytes has only moved
  the failure later, to a venue with no connectivity. (barnard#207)

### Fixed

*Both entries below were added on 2026-09-11, after the v0.9.1 tag was cut. They record
specification changes that shipped in that tag and were missing from this file. They are written
as dated corrections rather than filled in silently, so the gap is visible in the record.*

- **A registrar allowlist cannot be applied offline.** `specification 122` previously said that a
  host wanting an "organizer" claim needs a registrar allowlist **which it MAY apply offline**,
  because `registrar` is carried in the envelope. That does not hold. `registrar` is folded into
  the `eventId` preimage but is unauthenticated on its own, so an attacker who chooses both that
  field and their own key set can produce an `eventId` that is self-consistent over it — and an
  allowlist checked against the value as received over radio is then satisfied by an event the
  allowlisted registrar never registered.

  **A host MUST apply the allowlist to the registrar confirmed by the on-chain definition**
  (`specification 134` receiver step 3), not to the field as read from the envelope. A host that
  implemented the earlier offline reading should treat this as a correction to act on. Recorded as
  a dated erratum in the specification itself. (barnard#201)

- **Relay eligibility names the verification tier it requires.** `specification 134` described
  relay election, walk-up relay and unjoined relay as available to a "verified" receiver.
  "Verified" spans two tiers in this protocol and the intended one was never stated. All three now
  require a receiver that has passed **all** verification checks, **including the registry check**.
  This narrows who may relay rather than restating what was already there: a host relaying on the
  weaker tier is doing something the specification no longer permits. (barnard#198)

## 0.9.0 — 2026-09-10

### Added

- **`BarnardB005VerifiedEnvelope.relayExpiresAtEnin`** (Swift and Kotlin). `verify` already
  parsed the signed relay expiry and enforced `currentEnin < relayExpiresAtEnin <=
  validThroughEnin` and the 12-ENIN lifetime cap against it, then dropped it before returning
  the receipt. It is now carried. A host implementing a relay verifier can return the true
  signed expiry instead of falling back to a pessimistic `currentEnin + 1`, which re-verified
  and re-leased every ENIN even when the envelope said it stayed valid for an hour.
  `validFromEnin`, `validThroughEnin` and `eninSeconds` were already public and are unchanged.

  **The window conventions are settled, so a host applies the same rule the SDK does.**
  `relayExpiresAtEnin` is the **exclusive** end of the relay window `[validFromEnin,
  relayExpiresAtEnin)`, per spec 134. `validThroughEnin` is the **inclusive** last ENIN lying
  wholly inside the definition's validity window, and an issuer derives it as
  `floorDiv(validUntil + 1, eninSeconds) - 1`, with `validFromEnin = ceilDiv(validFrom,
  eninSeconds)` — the maintainer decision of 2026-09-10 on barnard#180, matching what
  `registryAgreement` already computes. Any other issuer derivation fails spec 134 step 4.
  (barnard#197)

- **`BarnardB005EnvelopeV2.schedulingFields(container:)`** and the
  **`BarnardB005SchedulingFields`** value type (Swift and Kotlin, identical field names). Given
  a container, it returns the claimed `validFromEnin`, `validThroughEnin`,
  `relayExpiresAtEnin` and `eninSeconds` after **structure validation only** — no signature, no
  key recovery, no registry read, no clock — or nothing at all if the container is malformed.

  **The values are untrusted, and the trust boundary is not optional.** A host that holds
  several pre-signed envelopes for one event needs an envelope's window in order to choose the
  ENIN to verify it at, and that window lives in bytes it has not decoded. This accessor exists
  to break that circularity and for nothing else: use it to decide *what to ask*, and take
  every value acted on from the verified result. (barnard#203)

Both are additive. No existing member changes meaning, no wire format, schema or stored data
changes, and `BarnardB005VerifiedEnvelope` still has no public constructor on either platform.

### Fixed

- **A B005 v2 envelope no longer has to span its event definition exactly.**
  Spec 134 receiver step 4 required *exact* validity-window agreement with the
  on-chain definition, which no event longer than 12 ENINs could satisfy: exact
  agreement forced `validFromEnin = definitionStart`, and the 12-ENIN relay
  lifetime cap then forced `relayExpiresAtEnin <= definitionStart + 12`, so past
  the first 12 ENINs (one hour at the 300-second default) every envelope was
  rejected as a `VALIDITY_WINDOW` mismatch — no candidate display, no join, no
  relay for the rest of the event. The rule is now **containment**:
  `definitionStart <= validFromEnin` and `validThroughEnin <= definitionEnd`.
  `BarnardB005EnvelopeV2.registryAgreement` (Swift and Kotlin) implements it.

  **Issuers act on this**: a long event is served by re-issuing envelopes inside
  one definition, each with a later `validFromEnin`, rather than by registering
  one definition per hour. A 24-hour event needs 24 envelopes at the 300-second
  default, covering every ENIN of the definition except its final one — step 5
  requires `relayExpiresAtEnin <= validThroughEnin` and `currentEnin <
  relayExpiresAtEnin`, so the last inclusive ENIN of a definition is not
  servable by any envelope. That one-ENIN tail is unchanged by this fix: it
  applies identically under the previous exact-agreement rule, and no number of
  refreshes removes it. It is tracked separately (barnard#180), not here.
  **Consumers need no change**: an envelope that was accepted before is
  still accepted, and the 12-ENIN cap, receiver step 5, and exact agreement on
  `eventId`, `eventCodeHash` and signer-authority are all unchanged. No wire
  format, schema, or stored data changed. (barnard#200)

## 0.8.0 — 2026-09-07

### Breaking

- **`BarnardEvent` gains a case.** `eventInfoEnvelopeV2` (Swift) /
  `EventInfoEnvelopeV2` (Kotlin) is emitted when the engine reads a B005 v2
  signed envelope. This is a **source-breaking change for consumers that switch
  exhaustively over `BarnardEvent`**: a Swift `switch` with no `default`, a
  Kotlin `when` used as an expression, and (with Kotlin 2.2.20, the version the
  published Android library uses) a `when` used as a statement with no `else`
  all stop compiling until the new case is handled. Add a branch for the new
  case, or add `default:` / `else ->`, on both platforms. No wire format,
  stored data, or existing event changed, so it is a recompile, not a
  migration. (barnard#186)
- **`BarnardEvent` gains a second case.** `relayDecision` (Swift) /
  `RelayDecision` (Kotlin) is emitted when the spec 134 density controller
  starts, renews, or stops re-broadcasting a relayed envelope. Same
  source-breaking shape as the case above, including the Kotlin 2.2.20
  statement-`when` behaviour, and the same non-migration: no wire format or
  stored data changed. (barnard#187)

### Added

- **macOS is a supported platform.** Both Swift package manifests declare
  `.macOS("12.0")` alongside `.iOS("14.0")` — macOS 12 and later, the lowest
  deployment target the current toolchain can build — and the whole package builds and
  tests natively on macOS. `BarnardEngine` runs as a real-radio Central and
  Peripheral there; the iOS-only foreground-return advertising restart is
  absent (macOS does not background-demote the advertised service UUID) and
  `openAppSettings()` is a documented no-op. Non-breaking: no iOS behaviour,
  wire format, or stored data changed. (barnard#192)
- **A headless macOS lab runner**, `examples/macos-lab-runner`. It hosts
  `BarnardEngine` in a run loop with no window, prints every event as a JSON
  line plus plain `BARNARD_MACHOST_*` markers on stdout, and exits with a code
  the device-lab orchestrator can judge: 0 when the expected number of distinct
  peers is found, 2 when the radio worked but the rendezvous did not happen, 3
  when Bluetooth is unavailable or ungranted. It builds with SwiftPM alone and
  bundles itself into a `.app`, because the lab host has a Swift toolchain but
  no XcodeGen and no Homebrew. The example is not part of the published SDK;
  CI builds it but cannot run it, because GitHub's macOS runners have no
  Bluetooth radio.
- The engine verifies B005 v2 signed envelopes on the receive path (spec 122).
  A container whose `formatVersion` is `0x03` is passed to
  `BarnardB005EnvelopeV2.verify` with the engine's current ENIN, and the result
  is emitted with the raw container bytes unchanged and the peer handle.
  Verification failures are surfaced to the host rather than dropped. The
  emitted receipt can only be `UNVERIFIED` or `RADIO_SELF_VERIFIED`; the SDK
  never assigns `REGISTRY_VERIFIED`. (barnard#186)
- The v1 `eventInfoHint` path is unchanged and still handles `formatVersion` 1
  traffic.
- The engine drives `BarnardParticipantRelay` (spec 134). Every
  `RADIO_SELF_VERIFIED` receipt from the receive path is fed to a relay
  instance the engine owns, and when the relay elects an envelope the engine
  serves the raw container on B005 with only `relayHopCount` changed — no
  re-encode and no re-signing. Stopping Scan or Advertise clears the lease, the
  density handles, and the cached envelope. (barnard#187)
- `configureParticipantRelay(...)` enables the relay and is off by default.
  It takes a host-supplied `BarnardRelayVerifier`, because spec 134 requires
  agreement with the authoritative on-chain definition before re-broadcast and
  the SDK has no registry access: a `RADIO_SELF_VERIFIED` receipt alone never
  relays. `advanceParticipantRelay()` runs the relay's decisions at a host's
  scheduled wake-up, and `isRelayServing` reports whether this device is
  currently re-broadcasting. (barnard#187)
- Precedence when a device could serve both: this device's own event-info value
  wins over a relayed container. Spec 134 does not settle the collision and
  this is the conservative reading — an organizer-designated direct source must
  keep serving hop zero rather than demote itself to a forwarder. Documented in
  `specs/122-b005-v2-signed-envelope/DESIGN-NOTES.md` §0.2c. (barnard#187)
- An envelope observed at the hop limit is never re-broadcast, and v1
  `eventInfoHint` traffic never reaches the relay. (barnard#187)
- A device with its own event-info value to serve does not relay at all: it
  neither feeds the relay nor holds a lease, so `isRelayServing` and the
  decision events always describe what a peer reading B005 would actually get.
  (barnard#187)
- Relay lease decisions run in `advanceParticipantRelay()`, not on arrival of
  an observation. Spec 134 decides at 30-second boundaries, and deciding on
  arrival would fix each epoch's decision to the density seen at that epoch's
  first arrival, defeating suppression. (barnard#187)
- The engine drives the relay forward on its own timer while one is
  configured, so a lease ends on time even if the host never calls
  `advanceParticipantRelay()` and no peer ever reads B005. The host-callable
  method remains; hosts that call it themselves should do so at least at the
  30-second decision-boundary cadence. (barnard#187)
- Overflow-marker expiry (barnard#181) is untouched by this change: the
  33rd handle in a density window still saturates without being retained, and
  the relay driving inherits whatever #181 settles. (barnard#187)
- `configureOwnEventInfoEnvelopeV2(container:)` (Swift) /
  `configureOwnEventInfoEnvelopeV2(container)` (Kotlin) supplies a
  pre-encoded, pre-signed B005 v2 container the device serves as its own
  event-info value at hop zero, and clears it when passed `nil`/`null`. The
  host builds the container with `BarnardB005EnvelopeV2.encodeContainer` in
  either authority-direct or delegate mode. The SDK does not sign, re-encode,
  or re-verify it, and it never assigns `REGISTRY_VERIFIED`: it checks only
  that the bytes are a well-formed `0x03` container at hop zero, then serves
  them byte for byte. That shape check is
  `BarnardB005EnvelopeV2.validateStructure`, a new public entry point holding
  every clock-independent structural guard, which `verify` now calls first as
  well — so a host cannot serve a container a receiver would refuse on shape.
  A rejected container throws
  `BarnardOwnEnvelopeV2Error` (Swift) / `BarnardOwnEnvelopeV2Exception`
  (Kotlin) and leaves any previously supplied one in place.
  `ownEventInfoEnvelopeV2` reads back what is set. (barnard#189)
- Serving precedence is now own v2 container, then the v1
  `BarnardEventInfoCodec` payload, then a relayed container. With no v2
  container supplied the v1 payload is served exactly as before, so existing
  consumers see no change. A supplied container counts as an own value for the
  relay's election gate as well as the read chooser: supplying one ends any
  lease this device holds, with decision reason `own_value_precedence`, and
  keeps it from observing or electing while it is set. A supplied container is
  not gated on
  `configureEventInfoServing`, and stopping Advertise does not clear it —
  unlike the relay lease, it is host state the engine was handed rather than
  engine-elected state spec 134 requires be rechecked on resume. `leaveEvent`
  does clear it, since a container is signed for one event and leaving is the
  one call that says this device has left it; `joinEvent` and
  `configureEventInfoServing` leave it in place. Documented in
  `specs/122-b005-v2-signed-envelope/DESIGN-NOTES.md` §0.2d. (barnard#189)
