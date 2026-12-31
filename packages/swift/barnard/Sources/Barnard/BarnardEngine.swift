// Use of this source code is governed by a BSD-style license.

#if canImport(BarnardCore)
import BarnardCore
#endif
import CoreBluetooth
import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// Flutter-free, Swift-first public event/value types for `BarnardEngine`.
///
/// These mirror the shapes emitted on the Flutter `barnard/events` and
/// `barnard/debugEvents` channels (see
/// `packages/dart/barnard/ios/barnard/Sources/barnard/BarnardBleController.swift`)
/// but are expressed as native Swift types instead of untyped
/// `[String: Any]` dictionaries.

public struct BarnardBeaconChain: Equatable {
  public let chainId: String
  public let genesisUnixSeconds: Int
  public let slotSeconds: Int

  public static let ethereumMainnet = BarnardBeaconChain(
    chainId: "mainnet",
    genesisUnixSeconds: 1_606_824_023,
    slotSeconds: 12
  )

  public init(chainId: String, genesisUnixSeconds: Int, slotSeconds: Int) {
    self.chainId = chainId
    self.genesisUnixSeconds = genesisUnixSeconds
    self.slotSeconds = slotSeconds
  }

  fileprivate var internalConfig: BarnardCrypto.BeaconChainConfig {
    BarnardCrypto.BeaconChainConfig(
      chainId: chainId,
      genesisUnixSeconds: genesisUnixSeconds,
      slotSeconds: slotSeconds
    )
  }
}

public enum BarnardEninMode: String {
  case fixedLength
  case beaconSlot

  fileprivate var internalMode: BarnardCrypto.EninMode {
    switch self {
    case .fixedLength: return .fixedLength
    case .beaconSlot: return .beaconSlot
    }
  }
}

public struct BarnardCapabilities {
  public let supportedTransports: [String]
  public let supportsConnectionlessRpid: Bool
  public let supportsGattFallback: Bool
  public let supportsBackground: Bool
  public let supportsHighRateRssi: Bool
  public let eninMode: BarnardEninMode
  public let eninSeconds: Int
  public let beaconChain: BarnardBeaconChain
}

public struct BarnardState {
  public let isScanning: Bool
  public let isAdvertising: Bool
  public let eventCode: String?
  public let eninMode: BarnardEninMode
  public let eninSeconds: Int
  public let beaconChain: BarnardBeaconChain
  public let reasonCode: String?
}

public struct BarnardPermissionStatus {
  public let platform: String
  public let permissions: [String: String]
  public let requiredPermissions: [String]
  public let missingPermissions: [String]
  public let requestablePermissions: [String]
  public let blockedPermissions: [String]
  public let canScan: Bool
  public let canAdvertise: Bool
}

public struct BarnardDetectionEvent {
  public let timestamp: Date
  public let rssi: Int
  public let formatVersion: Int
  /// Lowercase hex, 17 bytes.
  public let rpid: String
  /// Lowercase hex, this device's own current RPID at `timestamp`.
  public let reporterRpid: String
  public let detectedDisplayId: String?
  public let enin: Int
  public let debugLocalName: String?
}

public struct BarnardRssiUpdateEvent {
  public let timestamp: Date
  public let rssi: Int
  public let rpid: String
  public let reporterRpid: String
  public let enin: Int
  public let detectedDisplayId: String?
  public let debugLocalName: String?
}

public struct BarnardErrorEvent {
  public let code: String
  public let message: String
  public let recoverable: Bool?
}

public struct BarnardConstraintEvent {
  public let code: String
  public let message: String?
}

public struct BarnardEventInfoHintEvent {
  public let peripheralId: UUID
  /// Empty for an overflow marker. Hosts must not retain hint data past the discovery session.
  public let eventInfo: BarnardEventInfo
  public let additionalNamesOmitted: Bool
  public let additionalEventsOmitted: Bool
}

/// Outcome of running a B005 v2 container (spec 122) through
/// `BarnardB005EnvelopeV2.verify` on the receive path.
///
/// Deliberately a two-case sum rather than a state field: `REGISTRY_VERIFIED`
/// is unrepresentable here, so the SDK cannot assign it even by mistake. That
/// tier is the host's to assign, and only after the host has performed an
/// authenticated registry read (spec 122, "Receiver policy").
public enum BarnardB005EnvelopeV2Receipt {
  /// Steps 1-7 passed: the signature verifies and `eventId` is self-consistent
  /// with the key set carried in the envelope. Registration is NOT confirmed,
  /// and this MUST NOT be presented to a user as "verified" or "registered".
  case radioSelfVerified(BarnardB005VerifiedEnvelope)
  /// Verification did not succeed. The SDK reports *that* it failed, not *why*:
  /// `verify` returns nothing for a malformed container and for a container
  /// whose signature does not check out, and the two are not distinguished.
  case unverified

  public var receiverState: BarnardB005ReceiverState {
    switch self {
    case .radioSelfVerified: return .RADIO_SELF_VERIFIED
    case .unverified: return .UNVERIFIED
    }
  }

  public var verifiedEnvelope: BarnardB005VerifiedEnvelope? {
    switch self {
    case .radioSelfVerified(let envelope): return envelope
    case .unverified: return nil
    }
  }
}

/// A B005 v2 signed envelope read from a peer's event-info characteristic.
///
/// Emitted for every container whose `formatVersion` is
/// `BarnardB005EnvelopeV2.formatVersion` (0x03), verified or not: a failed
/// envelope is surfaced to the host rather than silently dropped.
public struct BarnardEventInfoEnvelopeV2Event {
  public let peripheralId: UUID
  public let receipt: BarnardB005EnvelopeV2Receipt
  /// The container exactly as it came off the wire. Spec 134 re-broadcast
  /// copies the signature byte for byte, so this is never re-encoded.
  public let rawContainer: Data

  public var receiverState: BarnardB005ReceiverState { receipt.receiverState }
  public var verifiedEnvelope: BarnardB005VerifiedEnvelope? { receipt.verifiedEnvelope }
}

/// What the spec 134 density controller decided about the selected envelope.
///
/// The controller renews a lease by ending the old one and electing again, so
/// a `.keep` is always preceded by a `.stop` for the same digest. `.keep` is
/// the engine's name for "elected again with the digest that was just being
/// served"; the relay itself draws no distinction.
public enum BarnardRelayDecision: String {
  case broadcast
  case keep
  case stop
}

/// A spec 134 relay decision, surfaced so a host can observe whether and why
/// an envelope was re-broadcast. No peer handle, election secret, or density
/// count leaves the controller: the envelope is identified by its payload
/// digest, which is already derivable from the bytes on the wire.
public struct BarnardRelayDecisionEvent {
  public let decision: BarnardRelayDecision
  /// `SHA256(signedEnvelope)` of the envelope the decision is about.
  public let payloadDigest: Data
  /// The `relayHopCount` this device serves (observed minimum + 1). For
  /// `.stop` it is the hop last served.
  public let hop: Int
  /// `elected`, `renewed`, `lease_ended`, `host_stop`,
  /// `definition_invalidated`, or `own_value_precedence`.
  public let reason: String
}

/// Why a host-supplied own B005 v2 container was refused.
///
/// The checks are structural only: the SDK never signs, re-encodes, or
/// re-verifies what the host hands it, so a container that is well formed at
/// this layer is served byte for byte even if its signature or its validity
/// window would fail a peer's `BarnardB005EnvelopeV2.verify`.
public enum BarnardOwnEnvelopeV2Error: Error, Equatable {
  /// Byte 1 is not zero. The device's own value is a hop-zero source, and a
  /// container already carrying a hop is a relayed copy, not ours to serve.
  ///
  /// This is the one guard the shared structural validator does not supply:
  /// `BarnardB005EnvelopeV2.validateStructure` allows any hop within the spec
  /// 134 limit, because a receiver must accept relayed copies.
  case nonZeroHopCount
  /// The container failed a clock-independent structural check that
  /// `BarnardB005EnvelopeV2.verify` applies to any container it is given.
  case malformedContainer(BarnardB005StructureError)
}

public enum BarnardEvent {
  case state(BarnardState)
  case constraint(BarnardConstraintEvent)
  case error(BarnardErrorEvent)
  case detection(BarnardDetectionEvent)
  case rssiUpdate(BarnardRssiUpdateEvent)
  case eventInfoHint(BarnardEventInfoHintEvent)
  case eventInfoEnvelopeV2(BarnardEventInfoEnvelopeV2Event)
  case relayDecision(BarnardRelayDecisionEvent)
}

/// Default relay clock: uptime milliseconds, unaffected by wall-clock jumps.
internal final class BarnardEngineRelayUptimeClock: BarnardRelayMonotonicClock {
  func relayNowMilliseconds() -> Int64 { Int64(ProcessInfo.processInfo.systemUptime * 1000.0) }
}

/// Default relay ENIN source: whatever the engine's own B004 clock reports.
internal final class BarnardEngineRelayEninSource: BarnardRelayEninSource {
  private let read: () -> UInt32?
  init(_ read: @escaping () -> UInt32?) { self.read = read }
  func relayCurrentEnin() -> UInt32? { read() }
}

/// Default joined-event provider: spec 134 decision 3 lets a verified but
/// unjoined receiver relay, so "no joined event" is a valid default.
internal final class BarnardEngineRelayNoJoinedEvent: BarnardRelayJoinedEventProvider {
  func relayJoinedEventId() -> [UInt8]? { nil }
}

/// Bridges the relay's start/stop output onto the engine's B005 serving path.
internal final class BarnardEngineRelaySink: BarnardRelayOutputSink {
  weak var engine: BarnardEngine?
  func startServingRelayContainer(_ bytes: [UInt8]) { engine?.relaySinkDidStart(Data(bytes)) }
  func stopServingRelayContainer() { engine?.relaySinkDidStop() }
}

public struct BarnardDebugEvent {
  public let timestamp: Date
  public let level: String
  public let name: String
  public let data: [String: Any]?
}

/// A B002 response dispatched locally to CoreBluetooth.
public struct BarnardB002ReadResponse {
  /// Full B002 value for this request, including the format-version byte.
  public let payload: Data
  public let formatVersion: UInt8
  /// Time used to select the payload for this request.
  public let generatedAt: Date
  public let generationEnin: UInt32
  /// Zero for an initial read, positive for a continuation.
  public let offset: Int
  /// Bytes handed to CoreBluetooth after applying the offset.
  public let responseValue: Data
  /// Time sampled after handing the response to CoreBluetooth.
  public let dispatchedAt: Date
}

/// Barnard v2 BLE engine — Flutter-free, Swift-first port of
/// `BarnardBleController` (the Flutter plugin's native controller). Same
/// GATT service (fixed UUID), same v2 wire behavior:
///
/// - B002 RPID (Read, 17 bytes)
/// - B003 displayId (Read, 4 bytes when joined to an event) — `SHA256(TEK)[0:4]`. v2 no longer serves TEK.
/// - B004 EventCodeHash (Read, 0 or 8 bytes)
///
/// TEK is never transmitted over BLE in v2. No device-unique persistent
/// identifier is placed on the wire (same invariant as the Flutter plugin).
public final class BarnardEngine: NSObject {
  // MARK: - UUIDs

  private let discoveryServiceUUID = CBUUID(string: "0000B001-0000-1000-8000-00805F9B34FB")
  private let rpidCharacteristicUUID = CBUUID(string: "0000B002-0000-1000-8000-00805F9B34FB")
  private let displayIdCharacteristicUUID = CBUUID(string: "0000B003-0000-1000-8000-00805F9B34FB")
  private let eventCodeHashCharacteristicUUID = CBUUID(string: "0000B004-0000-1000-8000-00805F9B34FB")
  private let eventInfoCharacteristicUUID = CBUUID(string: "0000B005-0000-1000-8000-00805F9B34FB")
  private let localName = "BNRD"
  private let unavailableRssi = 127

  private var debugLocalName: String {
    #if DEBUG
    let suffix = debugDeviceSuffix()
    return "BND-\(suffix)"
    #else
    return localName
    #endif
  }

  private func debugDeviceSuffix() -> String {
    let deviceSecret = rpid.getDeviceSecret()
    let tail = deviceSecret.suffix(2)
    let hex = tail.map { String(format: "%02x", $0) }.joined().uppercased()
    return hex.isEmpty ? "DEAD" : hex
  }

  private let iso8601: ISO8601DateFormatter = {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f
  }()

  // MARK: - Components

  private let rpid: BarnardRpidGenerator

  // MARK: - BLE Managers

  private var centralManager: CBCentralManager?
  private var peripheralManager: CBPeripheralManager?
  private var pendingPermissionCompletions: [(BarnardPermissionStatus) -> Void] = []

  // MARK: - GATT Characteristics (Peripheral)

  private var serviceRegistration = BarnardV2Policy.ServiceRegistration.idle

  // MARK: - State

  private var isScanning = false
  private var isAdvertising = false
  private var gattReadGate = BarnardGattReadGate()
  private var eventInfoServePolicy = BarnardEventInfoServePolicy()
  private var eventInfoDisplayName: String?
  private final class EventInfoSnapshot {
    let value: Data
    var lastRequest = Date()
    var expiry: DispatchWorkItem?

    init(value: Data) { self.value = value }
    deinit { expiry?.cancel() }
  }
  /// A host-supplied, host-signed hop-zero v2 container (spec 122), served in
  /// place of the v1 payload while it is set.
  private var ownEnvelopeV2Container: Data?
  private var eventInfoSnapshots: [UUID: EventInfoSnapshot] = [:]
  let eventInfoRetryBudget = BarnardEventInfoRetryBudget()

  // MARK: - Spec 134 participant relay

  private var relayVerifier: (any BarnardRelayVerifier)?
  private var relayJoinedEventProvider: (any BarnardRelayJoinedEventProvider)?
  private var relaySeedMaterial: [UInt8] = []
  private var relayClock: (any BarnardRelayMonotonicClock)?
  private var relayEninSource: (any BarnardRelayEninSource)?
  private let relaySink = BarnardEngineRelaySink()
  private var participantRelay: BarnardParticipantRelay?
  private var relayGeneration: UInt64 = 0
  private var relayTimer: DispatchSourceTimer?
  private var relayServedContainer: Data?
  private var relayLastServedDigest: Data?
  /// Set around each relay call so the sink can name the cause of a start or
  /// stop. The relay's sink protocol carries no reason of its own.
  private var relayDecisionReason = "elected"
  private(set) var eventInfoDiscoverySession = BarnardEventInfoDiscoverySession(startedAt: Date().timeIntervalSince1970)
  private var shouldStartScanWhenReady = false
  private var shouldStartAdvertiseWhenReady = false
  private var allowDuplicates = true
  private var formatVersion: UInt8 = 1
  private var eninMode: BarnardCrypto.EninMode = .fixedLength
  private var eninSeconds: Int = 300
  private var beaconChain: BarnardCrypto.BeaconChainConfig = .ethereumMainnet

  private var lastDiscoveryNameById: [UUID: String] = [:]

  // MARK: - Discovery State

  private var discoveredRssi: [UUID: Int] = [:]
  private var discoveredAt: [UUID: Date] = [:]

  // MARK: - Connection Queue

  private var connectQueue: [(id: UUID, eventInfoOnly: Bool)] = []
  private var peripheralsById: [UUID: CBPeripheral] = [:]
  private var lastConnectAttemptAt: [UUID: Date] = [:]
  private var resolutionBackoffUntil: [UUID: Date] = [:]
  private var boundaryRetryOverrides: Set<UUID> = []
  private var usedBoundaryRetryOverrides: Set<UUID> = []
  // A synchronous host callback can stop and restart Scan before it returns.
  private var discoveryGeneration: UInt64 = 0
  private var pendingBoundaryRetryPeripherals: [UUID: CBPeripheral] = [:]
  private var activePeripheral: CBPeripheral?
  private var activeDidConnect = false
  private let cancelledConnections = NSHashTable<CBPeripheral>(options: [.weakMemory, .objectPointerPersonality])

  private let maxConcurrentConnections = 1
  private let cooldownPerPeerSeconds: TimeInterval = 10
  private let resolutionFailureBackoffSeconds: TimeInterval = 30
  private let resolutionRejectedBackoffSeconds: TimeInterval = 5 * 60
  private let rpidBoundaryRetryDelaySeconds: TimeInterval = 0.25
  private let maxConnectQueue = 20
  // See BarnardBleController (issue this mirrors): CoreBluetooth's
  // connection/GATT callbacks have no built-in deadline, so a manual
  // watchdog releases a hung `activePeripheral` pin after this many seconds.
  private let connectTimeoutSeconds: TimeInterval = 8
  private var connectWatchdog: DispatchWorkItem?
  private var connectCooldown: (deadline: DispatchTime, work: DispatchWorkItem)?

  // MARK: - Central GATT State (per connection)

  private var peripheralCharacteristics: [UUID: [CBUUID: CBCharacteristic]] = [:]
  private(set) var peripheralReadValues: [UUID: PeripheralGattValues] = [:]
  private var b004ReadRetries: [UUID: Int] = [:]
  private let maxB004ReadRetries = 2
  private let b004ReadRetryDelaySeconds: TimeInterval = 0.25

  enum EventInfoOutcome {
    case success, retryable, unavailable

    func combined(with previous: Self?) -> Self {
      if self == .success || previous == .success { return .success }
      if self == .retryable || previous == .retryable { return .retryable }
      return .unavailable
    }
  }

  struct PeripheralGattValues {
    var remainingServices: ArraySlice<CBService> = []
    var resolved = false
    var previousEventInfo: EventInfoOutcome?
    // A service that ends before B005 returns a result is retryable.
    var eventInfo: EventInfoOutcome = .retryable
    var combinedEventInfo: EventInfoOutcome { eventInfo.combined(with: previousEventInfo) }
    var multipleServices = false
    var eventCodeHash: Data?
    var rpid: Data?
    var rpidReadStartedAt: Date?
    var rpidReadCompletedAt: Date?
    var detectedDisplayId: Data?
    var waitingForDisplayId = false
    var waitingForEventInfo = false
    var eventInfoAttempt = false
    var eventInfoOnly = false
  }

  // MARK: - Known Peers (for high-rate RSSI updates)

  private struct KnownPeer {
    let rpid: Data
    let enin: UInt32
    var detectedDisplayId: String?
    var debugLocalName: String?
  }

  private var knownPeers: [UUID: KnownPeer] = [:]

  private func shouldServeGattDisplayId() -> Bool {
    BarnardV2Policy.shouldServeGattDisplayId(eventCode: rpid.eventCode)
  }

  private func currentEnin(_ date: Date = Date()) -> UInt32 {
    BarnardCrypto.calculateEnin(
      for: date,
      mode: eninMode,
      eninSeconds: eninSeconds,
      beaconChain: beaconChain
    )
  }

  private func currentPayload(now: Date) -> Data {
    rpid.currentPayload(
      formatVersion: formatVersion,
      now: now,
      eninMode: eninMode,
      eninSeconds: eninSeconds,
      beaconChain: beaconChain
    )
  }

  private func eninModeName() -> BarnardEninMode {
    switch eninMode {
    case .beaconSlot: return .beaconSlot
    case .fixedLength: return .fixedLength
    }
  }

  private func beaconChainInfo() -> BarnardBeaconChain {
    BarnardBeaconChain(
      chainId: beaconChain.chainId,
      genesisUnixSeconds: beaconChain.effectiveGenesisUnixSeconds,
      slotSeconds: beaconChain.effectiveSlotSeconds
    )
  }

  // MARK: - Event Delivery

  /// Called on the main queue with the same event stream the Flutter plugin
  /// exposes on the `barnard/events` channel.
  public var onEvent: ((BarnardEvent) -> Void)?
  /// Called on the main queue with the same event stream the Flutter plugin
  /// exposes on the `barnard/debugEvents` channel.
  public var onDebugEvent: ((BarnardDebugEvent) -> Void)?

  /// Called synchronously on the main queue after a successful B002 response
  /// is handed to CoreBluetooth. This observes local dispatch only.
  /// Set on the main queue to opt in, or set to nil to detach. Defaults to nil.
  /// The event contains the raw rotating identifier.
  public var onB002ReadResponse: ((BarnardB002ReadResponse) -> Void)?

  // MARK: - Initialization

  override public init() {
    rpid = BarnardRpidGenerator()
    super.init()

    registerForApplicationLifecycleNotifications()
  }

  /// Creates an engine whose RPID and TEK path reads and creates its
  /// DeviceSecret through `keyStorage` under the `barnard.rpidSeed` key.
  ///
  /// Inject the same storage instance into `BarnardIdentity` to keep the TEK
  /// and signing-identity roots aligned.
  public init(keyStorage: any BarnardCoreKeyStorage) {
    rpid = BarnardRpidGenerator(keyStorage: keyStorage)
    super.init()

    registerForApplicationLifecycleNotifications()
  }

  // UIKit-only. macOS AppKit has no equivalent worth observing here: the
  // advertising bounce below exists solely to undo iOS's backgrounding of our
  // service UUID into the AdvData overflow area, which macOS does not do. On
  // macOS this registers nothing and advertising simply keeps running.
  private func registerForApplicationLifecycleNotifications() {
    #if canImport(UIKit)
    NotificationCenter.default.addObserver(
      self,
      selector: #selector(appDidBecomeActive),
      name: UIApplication.didBecomeActiveNotification,
      object: nil
    )
    NotificationCenter.default.addObserver(
      self,
      selector: #selector(appWillResignActive),
      name: UIApplication.willResignActiveNotification,
      object: nil
    )
    #endif
  }

  deinit {
    NotificationCenter.default.removeObserver(self)
    // A resumed DispatchSourceTimer traps if it is released without being
    // cancelled, so this is required rather than tidiness.
    relayTimer?.cancel()
    relayTimer = nil
  }

  private func ensureCentralManager() -> CBCentralManager {
    if let manager = centralManager {
      return manager
    }
    let manager = CBCentralManager(delegate: self, queue: nil)
    centralManager = manager
    return manager
  }

  private func ensurePeripheralManager() -> CBPeripheralManager {
    if let manager = peripheralManager {
      return manager
    }
    let manager = CBPeripheralManager(delegate: self, queue: nil)
    peripheralManager = manager
    return manager
  }

  private func ensureBleManagers() {
    _ = ensureCentralManager()
    _ = ensurePeripheralManager()
  }

  private func bluetoothPermissionStatus() -> String {
    switch CBManager.authorization {
    case .allowedAlways:
      return "granted"
    case .denied:
      return "denied"
    case .restricted:
      return "restricted"
    case .notDetermined:
      return "notDetermined"
    @unknown default:
      return "unknown"
    }
  }

  private func permissionStatusPayload() -> BarnardPermissionStatus {
    let permissionName = "ios.bluetooth"
    let status = bluetoothPermissionStatus()
    let missing = status == "granted" ? [] : [permissionName]
    let blocked = (status == "denied" || status == "restricted") ? [permissionName] : []
    let requestable = missing.filter { !blocked.contains($0) }
    // iOS Simulator cannot scan or advertise over BLE even when CoreBluetooth
    // authorization is granted, so capability flags must reflect that gap
    // independently of authorization state. See issue #57.
    let canBle = status == "granted" && !Self.isIosSimulator
    return BarnardPermissionStatus(
      platform: "ios",
      permissions: [permissionName: status],
      requiredPermissions: [permissionName],
      missingPermissions: missing,
      requestablePermissions: requestable,
      blockedPermissions: blocked,
      canScan: canBle,
      canAdvertise: canBle
    )
  }

  private static var isIosSimulator: Bool {
    #if targetEnvironment(simulator)
    return true
    #else
    return false
    #endif
  }

  // MARK: - Public API

  public func getCapabilities() -> BarnardCapabilities {
    BarnardCapabilities(
      supportedTransports: ["ble"],
      supportsConnectionlessRpid: false,
      supportsGattFallback: true,
      supportsBackground: false,
      supportsHighRateRssi: false,
      eninMode: eninModeName(),
      eninSeconds: eninSeconds,
      beaconChain: beaconChainInfo()
    )
  }

  public func getState() -> BarnardState {
    BarnardState(
      isScanning: isScanning,
      isAdvertising: isAdvertising,
      eventCode: rpid.eventCode,
      eninMode: eninModeName(),
      eninSeconds: eninSeconds,
      beaconChain: beaconChainInfo(),
      reasonCode: nil
    )
  }

  public func configure(
    eninMode: BarnardEninMode = .fixedLength,
    eninSeconds requestedSeconds: Int = 300,
    beaconChain requestedBeaconChain: BarnardBeaconChain = .ethereumMainnet,
    eventCode: String? = nil
  ) {
    let mode = eninMode.internalMode
    let seconds = min(max(requestedSeconds, 12), 3600)
    let config = requestedBeaconChain.internalConfig
    if self.eninMode != mode || self.eninSeconds != seconds
      || beaconChain.chainId != config.chainId
      || beaconChain.genesisUnixSeconds != config.genesisUnixSeconds
      || beaconChain.slotSeconds != config.slotSeconds {
      resetPeerDiscoveryState(reason: "configure")
    }
    self.eninMode = mode
    self.eninSeconds = seconds
    beaconChain = config

    if let eventCode = eventCode, !eventCode.isEmpty, eventCode != rpid.eventCode {
      resetPeerDiscoveryState(reason: "configure_event")
      setJoinedEvent(eventCode)
      rebuildGattServiceIfNeeded()
      emitState(reasonCode: "configure_event")
    }

    knownPeers.removeAll()
    emitDebug(level: "info", name: "configure", data: [
      "eninMode": eninModeName().rawValue,
      "eninSeconds": self.eninSeconds,
      "beaconChain": beaconChainInfo().chainId,
    ])
  }

  /// Sets B005's host-local serving state. Both booleans default to false and
  /// are never placed on wire. Join the event first: joining another event or
  /// leaving clears the display name.
  public func configureEventInfoServing(
    organizerDesignated: Bool = false,
    eventActiveForDiscovery: Bool = false,
    eventDisplayName: String? = nil
  ) throws {
    if let eventDisplayName { try BarnardEventInfoCodec.validateEventDisplayName(eventDisplayName) }
    eventInfoServePolicy = BarnardEventInfoServePolicy(
      organizerDesignated: organizerDesignated,
      eventActiveForDiscovery: eventActiveForDiscovery
    )
    eventInfoDisplayName = eventDisplayName
  }

  /// Supplies the pre-encoded, pre-signed B005 v2 container (spec 122) this
  /// device serves as its own event-info value, or clears it when `container`
  /// is nil.
  ///
  /// The host builds the container with `BarnardB005EnvelopeV2.encodeContainer`
  /// in either authority-direct or delegate mode. The SDK does not sign,
  /// re-encode, or re-verify it, and it never assigns `REGISTRY_VERIFIED`: it
  /// only checks that the bytes are a well-formed `0x03` container at hop zero
  /// and then serves them byte for byte.
  ///
  /// A supplied container is not gated on `configureEventInfoServing`. The v1
  /// payload needs that policy because it carries no signature of its own;
  /// supplying a signed container is itself the decision to serve.
  ///
  /// Call on the main queue, like every other engine method.
  ///
  /// - Throws: `BarnardOwnEnvelopeV2Error` when the bytes are not such a
  ///   container. Nothing is stored and any previous container stays in place.
  public func configureOwnEventInfoEnvelopeV2(container: Data?) throws {
    guard let container else {
      ownEnvelopeV2Container = nil
      emitDebug(level: "info", name: "own_envelope_v2", data: ["supplied": false])
      return
    }
    try Self.validateOwnEnvelopeV2Container(container)
    ownEnvelopeV2Container = container
    // This device now has an own value, so it can no longer put a relayed
    // container on the wire. Drop any lease here rather than at the next
    // `advanceParticipantRelay`, so `isRelayServing` never claims a broadcast
    // that has already stopped being possible. The teardown's relay decisions
    // are emitted before this call's own debug event, so a host reading the
    // debug stream sees the lease end and then the container take over.
    tearDownParticipantRelay(reason: "own_value_precedence")
    emitDebug(level: "info", name: "own_envelope_v2", data: [
      "supplied": true, "bytes": container.count,
    ])
  }

  /// The container this device serves as its own hop-zero value, if any.
  public var ownEventInfoEnvelopeV2: Data? { ownEnvelopeV2Container }

  /// Structural gate for a host-supplied own container: every clock-independent
  /// guard `BarnardB005EnvelopeV2.verify` applies, plus a hop-zero requirement.
  ///
  /// `verify` itself is deliberately not called — it needs the current ENIN and
  /// would reject a container provisioned ahead of its own validity window — but
  /// the structural half of it is shared rather than restated, so this gate
  /// cannot drift into accepting a shape a receiver would refuse.
  internal static func validateOwnEnvelopeV2Container(_ container: Data) throws {
    let bytes = [UInt8](container)
    if let structure = BarnardB005EnvelopeV2.validateStructure(container: bytes) {
      throw BarnardOwnEnvelopeV2Error.malformedContainer(structure)
    }
    guard bytes[1] == 0 else { throw BarnardOwnEnvelopeV2Error.nonZeroHopCount }
  }

  /// Enables spec 134 participant relay, or disables it when `verifier` is nil.
  ///
  /// The verifier is host-supplied on purpose. Spec 134 step 3 requires the
  /// authoritative on-chain definition before an envelope may be relayed, and
  /// the SDK has no registry access, so only a `.registryVerified` answer from
  /// the host unlocks re-broadcast. The engine pre-filters on its own radio
  /// verification: an unverified container never reaches this verifier.
  ///
  /// `clock` and `eninSource` default to the engine's uptime clock and its own
  /// B004 ENIN; they exist so tests can step 30-second decision epochs.
  ///
  /// Call on the main queue, like every other engine method. The relay state
  /// machine is not thread-safe, and the Swift engine serializes nothing on
  /// your behalf (the Kotlin engine holds a lock because its GATT server
  /// callbacks genuinely arrive on binder threads).
  public func configureParticipantRelay(
    verifier: (any BarnardRelayVerifier)?,
    joinedEventProvider: (any BarnardRelayJoinedEventProvider)? = nil,
    randomnessSeedMaterial: [UInt8]? = nil,
    clock: (any BarnardRelayMonotonicClock)? = nil,
    eninSource: (any BarnardRelayEninSource)? = nil
  ) {
    tearDownParticipantRelay(reason: "definition_invalidated")
    relayVerifier = verifier
    relayJoinedEventProvider = joinedEventProvider
    relayClock = clock
    relayEninSource = eninSource
    relaySeedMaterial = randomnessSeedMaterial ?? [UInt8](BarnardCrypto.sha256(rpid.getDeviceSecret()))
    relaySink.engine = self
    emitDebug(level: "info", name: "relay_configured", data: ["enabled": verifier != nil])
  }

  /// Runs the relay's expiry, selection, contention, and lease decisions.
  ///
  /// This is the only path that consults the lease clock. Observations do not
  /// take lease decisions, so it must be driven on a timer: a device that
  /// stops hearing anything would otherwise keep serving a lease that has
  /// already run out. The engine drives it internally while a relay is
  /// configured, and also calls it before answering a B005 read. A host that
  /// wants tighter control may call it as well, at least at the decision
  /// boundary cadence of `BarnardEngine.relayDecisionBoundaryMilliseconds`;
  /// calling it more often is harmless because the relay takes at most one
  /// election decision per 30-second epoch.
  ///
  /// Call on the main queue, like every other engine method: the relay state
  /// machine is not thread-safe and the engine serializes nothing for you.
  public func advanceParticipantRelay() {
    // Precedence is enforced here rather than at read time, so the relay never
    // holds a lease this device could not actually put on the wire.
    guard !isServingOwnEventInfo() else {
      tearDownParticipantRelay(reason: "own_value_precedence")
      return
    }
    relayDecisionReason = participantRelay?.isServing == true ? "lease_ended" : "elected"
    participantRelay?.advance()
  }

  /// True while this device is re-broadcasting a relayed envelope, and hence
  /// while a peer reading B005 gets the relayed container rather than nothing
  /// or this device's own value.
  ///
  /// Call on the main queue.
  public var isRelayServing: Bool { participantRelay?.isServing ?? false }

  /// This device's own B005 event-info value, when it has one to serve.
  ///
  /// Two forms, and the signed one wins: a host-supplied hop-zero v2 container
  /// (spec 122), else the v1 `BarnardEventInfoCodec` payload. Both count as an
  /// own value everywhere precedence is decided, including the election gate —
  /// a device serving a signed hop-zero container of its own cannot put a
  /// relayed one on the wire either, so it must not elect or hold density
  /// state for one.
  private func ownEventInfoValue() -> Data? {
    if let ownEnvelopeV2Container { return ownEnvelopeV2Container }
    return try? BarnardEventInfoCodec.payloadIfServing(
      policy: eventInfoServePolicy,
      eventCode: rpid.eventCode,
      eventDisplayName: eventInfoDisplayName,
      b004EventCodeHash: rpid.getEventCodeHash()
    )
  }

  private func isServingOwnEventInfo() -> Bool { ownEventInfoValue() != nil }

  /// Spec 134's decision boundary: `T` = 30 seconds.
  public static let relayDecisionBoundaryMilliseconds = 30_000

  /// How often the engine's internal timer runs the relay forward.
  ///
  /// Deliberately shorter than the decision boundary. A lease starts when a
  /// contention delay ends, so it expires at an arbitrary offset within an
  /// epoch rather than on the boundary; ticking only every 30 seconds would
  /// let a lease be served for up to twice its length before anything noticed.
  /// This bounds that overshoot to one tick. It does not make the device
  /// decide more often -- the relay still takes at most one election decision
  /// per epoch -- and it starts no radio work, so the cost is a timer wake-up
  /// while relaying and nothing at all when the relay is idle.
  internal static let relayTimerIntervalMilliseconds = 5_000

  /// Test seam: the engine's own timer callback, distinct from a host calling
  /// `advanceParticipantRelay`.
  internal func relayTimerDidFire() { advanceParticipantRelay() }

  /// Test seam: whether the self-protecting timer is currently armed.
  internal var relayTimerIsScheduled: Bool { relayTimer != nil }

  private func startRelayTimerIfNeeded() {
    guard relayTimer == nil else { return }
    let timer = DispatchSource.makeTimerSource(queue: .main)
    let interval = DispatchTimeInterval.milliseconds(Self.relayTimerIntervalMilliseconds)
    timer.schedule(deadline: .now() + interval, repeating: interval)
    timer.setEventHandler { [weak self] in self?.relayTimerDidFire() }
    relayTimer = timer
    timer.resume()
  }

  private func stopRelayTimer() {
    relayTimer?.cancel()
    relayTimer = nil
  }

  private func ensureParticipantRelay() -> BarnardParticipantRelay? {
    guard let verifier = relayVerifier else { return nil }
    if let existing = participantRelay { return existing }
    let relay = BarnardParticipantRelay(
      clock: relayClock ?? BarnardEngineRelayUptimeClock(),
      eninSource: relayEninSource ?? BarnardEngineRelayEninSource { [weak self] in self?.currentEnin() },
      verifier: verifier,
      outputSink: relaySink,
      joinedEventProvider: relayJoinedEventProvider ?? BarnardEngineRelayNoJoinedEvent(),
      randomnessSeedMaterial: relaySeedMaterial
    )
    participantRelay = relay
    startRelayTimerIfNeeded()
    return relay
  }

  /// Spec 134: stopping Scan or Advertise clears the lease and the cached
  /// envelope. `hostStop()` is terminal, so the instance is dropped and a
  /// later observation builds a fresh one that rechecks every guard.
  private func tearDownParticipantRelay(reason: String) {
    relayGeneration &+= 1
    stopRelayTimer()
    guard let relay = participantRelay else { return }
    relayDecisionReason = reason
    relay.hostStop()
    participantRelay = nil
    relayServedContainer = nil
    relayLastServedDigest = nil
  }

  internal func relaySinkDidStart(_ container: Data) {
    relayServedContainer = container
    let envelope = container.count > 4 ? container.subdata(in: 4..<container.count) : Data()
    let digest = BarnardCrypto.sha256(envelope)
    let decision: BarnardRelayDecision = digest == relayLastServedDigest ? .keep : .broadcast
    relayLastServedDigest = digest
    let hop = container.count > 1 ? Int(container[1]) : 0
    let reason = decision == .keep ? "renewed" : relayDecisionReason
    emitDebug(level: "info", name: "relay_decision", data: [
      "decision": decision.rawValue, "hop": hop, "reason": reason,
    ])
    onEvent?(.relayDecision(BarnardRelayDecisionEvent(
      decision: decision, payloadDigest: digest, hop: hop, reason: reason
    )))
  }

  internal func relaySinkDidStop() {
    let container = relayServedContainer
    relayServedContainer = nil
    let digest = relayLastServedDigest ?? Data()
    let hop = (container?.count ?? 0) > 1 ? Int(container![1]) : 0
    emitDebug(level: "info", name: "relay_decision", data: [
      "decision": BarnardRelayDecision.stop.rawValue, "hop": hop, "reason": relayDecisionReason,
    ])
    onEvent?(.relayDecision(BarnardRelayDecisionEvent(
      decision: .stop, payloadDigest: digest, hop: hop, reason: relayDecisionReason
    )))
  }

  /// The relayed container this device is currently serving, if any.
  internal func relayContainerForServing() -> Data? { relayServedContainer }

  /// The value B005 answers a read at offset zero with.
  ///
  /// Precedence: this device's own event-info value wins over a relayed one.
  /// Spec 134 is silent on the collision, and this is the conservative
  /// reading -- a device that is itself an organizer-designated direct source
  /// must keep serving hop zero rather than demote itself to a forwarder, and
  /// the spec's one-payload-at-a-time rule forbids serving both.
  ///
  /// The own value itself has two forms, and the signed one wins: a
  /// host-supplied hop-zero v2 container, else the v1 `BarnardEventInfoCodec`
  /// payload, else the relayed container, else the read is refused.
  ///
  /// `advanceParticipantRelay` enforces the same precedence before this
  /// chooses, so a device with an own value has no lease left to fall back to.
  internal func eventInfoValueForRead() -> Data? {
    advanceParticipantRelay()
    return ownEventInfoValue() ?? relayServedContainer
  }

  public func getCurrentEventCode() -> String? {
    rpid.eventCode
  }

  public func getMyDisplayId() -> String {
    BarnardCrypto.displayIdString(from: rpid.getCurrentTek())
  }

  public func getCurrentRpi() -> String {
    let rpik = BarnardCrypto.deriveRpik(from: rpid.getCurrentTek())
    let rpi = BarnardCrypto.generateRpi(rpik: rpik, enin: currentEnin())
    return rpi.hexString
  }

  public func getCurrentEnin() -> Int {
    Int(currentEnin())
  }

  /// Explicit privacy egress. The SDK never transmits TEK over BLE; callers
  /// decide whether/how to transmit it via another channel. Deprecated
  /// (barnard#63): exposing the raw TEK lets anyone derive every RPID and
  /// the displayId for it. Prefer `BarnardIdentity.proveRpidOwnership`. Kept
  /// for parity with the Flutter plugin's `exportCurrentTek`.
  public func exportCurrentTek() -> String {
    rpid.getCurrentTek().hexString
  }

  public func getPermissionStatus() -> BarnardPermissionStatus {
    permissionStatusPayload()
  }

  public func requestPermissions(completion: @escaping (BarnardPermissionStatus) -> Void) {
    if bluetoothPermissionStatus() != "notDetermined" {
      completion(permissionStatusPayload())
      return
    }

    pendingPermissionCompletions.append(completion)
    ensureBleManagers()
    resolvePendingPermissionCompletionsIfPossible()
  }

  private func resolvePendingPermissionCompletionsIfPossible() {
    guard !pendingPermissionCompletions.isEmpty else { return }
    guard bluetoothPermissionStatus() != "notDetermined" else { return }

    let payload = permissionStatusPayload()
    let completions = pendingPermissionCompletions
    pendingPermissionCompletions.removeAll()
    for completion in completions {
      completion(payload)
    }
  }

  /// Opens the host app's system settings page.
  ///
  /// iOS only. On macOS this is a deliberate no-op: there is no per-app
  /// settings URL, and opening System Settings from a library call would be a
  /// surprising side effect for a headless or test process. macOS hosts should
  /// direct the user to System Settings > Privacy & Security > Bluetooth
  /// themselves.
  public func openAppSettings() {
    #if canImport(UIKit)
    guard let url = URL(string: UIApplication.openSettingsURLString) else { return }
    DispatchQueue.main.async {
      UIApplication.shared.open(url)
    }
    #endif
  }

  public func startScan(allowDuplicates: Bool = true) {
    self.allowDuplicates = allowDuplicates
    startScanInternal()
  }

  public func stopScan() {
    stopScanInternal()
  }

  /// Starts Advertise and resumes Peripheral GATT responses if `stopAuto()`
  /// suspended them.
  public func startAdvertise(formatVersion: Int = 1) {
    self.formatVersion = acceptFormatVersion(formatVersion)
    setGattReadServiceServing(true)
    startAdvertiseInternal()
  }

  public func stopAdvertise() {
    stopAdvertiseInternal()
  }

  /// Starts Scan and Advertise and resumes Peripheral GATT responses.
  @discardableResult
  public func startAuto(
    scanAllowDuplicates: Bool = true,
    advertiseFormatVersion: Int = 1
  ) -> (scanningStarted: Bool, advertisingStarted: Bool) {
    allowDuplicates = scanAllowDuplicates
    formatVersion = acceptFormatVersion(advertiseFormatVersion)
    setGattReadServiceServing(true)

    let wasScanning = isScanning
    let wasAdvertising = isAdvertising
    startScanInternal()
    startAdvertiseInternal()
    return (
      scanningStarted: !wasScanning && isScanning,
      advertisingStarted: !wasAdvertising && isAdvertising
    )
  }

  /// Stops Scan and Advertise and synchronously rejects Peripheral GATT reads.
  /// The joined event and configured event-info value are retained.
  public func stopAuto() {
    setGattReadServiceServing(false)
    stopScanInternal()
    stopAdvertiseInternal()
    // A host callback emitted while stopping may synchronously request another
    // start. Stop remains the final transition for this call.
    setGattReadServiceServing(false)
  }

  public func dispose() {
    setGattReadServiceServing(false)
    stopScanInternal()
    stopAdvertiseInternal()
    setGattReadServiceServing(false)
  }

  private func setJoinedEvent(_ code: String) {
    if let previous = rpid.eventCode, !previous.utf8.elementsEqual(code.utf8) {
      eventInfoDisplayName = nil
    }
    rpid.joinEvent(code)
  }

  public func joinEvent(_ eventCode: String) {
    resetPeerDiscoveryState(reason: "join_event")
    setJoinedEvent(eventCode)
    rebuildGattServiceIfNeeded()
    emitState(reasonCode: "join_event")
    emitDebug(level: "info", name: "join_event", data: [
      "eventCode": eventCode,
      "myDisplayId": rpid.getCurrentDisplayId(),
    ])
  }

  public func leaveEvent() {
    resetPeerDiscoveryState(reason: "leave_event")
    // A supplied v2 container commits to one event. Leaving is the single call
    // that unambiguously says this device is no longer part of it, so the
    // container goes with it rather than staying on the air under a signature
    // for an event the device has left. Joining and reconfiguring do not clear
    // it: neither says the previous event ended, and a host that provisions a
    // container before joining would lose it.
    ownEnvelopeV2Container = nil
    eventInfoDisplayName = nil
    rpid.leaveEvent()
    rebuildGattServiceIfNeeded()
    emitState(reasonCode: "leave_event")
    emitDebug(level: "info", name: "leave_event", data: nil)
  }

  /// Applies the Peripheral response transition shared by Auto and explicit
  /// Advertise starts. Kept separate from manager startup so tests can verify
  /// the state change without creating CoreBluetooth managers.
  internal func setGattReadServiceServing(_ serving: Bool) {
    if serving {
      gattReadGate.resume()
    } else {
      gattReadGate.suspend()
      eventInfoSnapshots.removeAll()
    }
  }

  // MARK: - Lifecycle

  // On background, iOS demotes our advertised service UUID from the AdvData
  // section to the overflow area (Apple-only scanners can still see it, but
  // generic centrals cannot). When the app returns to foreground, iOS does
  // not automatically repromote the UUID, so peers that started their scan
  // while we were backgrounded will never discover us. Bounce advertising on
  // foreground resume to repopulate the AdvData section. See issue #45.
  #if canImport(UIKit)
  @objc private func appDidBecomeActive() {
    guard isAdvertising else {
      emitDebug(level: "trace", name: "foreground_resume", data: ["isAdvertising": false])
      return
    }
    peripheralManager?.stopAdvertising()
    isAdvertising = false
    eventInfoSnapshots.removeAll()
    startAdvertiseInternal()
    emitDebug(level: "info", name: "advertise_restart_on_foreground", data: nil)
  }

  @objc private func appWillResignActive() {
    emitDebug(level: "info", name: "advertise_backgrounded", data: [
      "isAdvertising": isAdvertising,
    ])
  }
  #endif

  // MARK: - Scan Control

  private func startScanInternal() {
    let manager = ensureCentralManager()
    startScanInternal(state: manager.state) {
      let options: [String: Any] = [CBCentralManagerScanOptionAllowDuplicatesKey: allowDuplicates]
      manager.scanForPeripherals(withServices: [discoveryServiceUUID], options: options)
    }
  }

  func startScanInternal(state: CBManagerState, scan: () -> Void) {
    if isScanning {
      shouldStartScanWhenReady = false
      return
    }
    guard state == .poweredOn else {
      if state == .unknown || state == .resetting {
        shouldStartScanWhenReady = true
        emitDebug(level: "info", name: "scan_waiting_for_powered_on", data: [
          "state": state.rawValue,
        ])
      } else {
        shouldStartScanWhenReady = false
        emitConstraint(code: "bluetooth_not_ready", message: "CentralManager state=\(state.rawValue)")
      }
      return
    }
    shouldStartScanWhenReady = false
    let now = Date().timeIntervalSince1970
    eventInfoRetryBudget.reset(startingAt: now)
    eventInfoDiscoverySession = BarnardEventInfoDiscoverySession(startedAt: now)
    scan()
    isScanning = true
    emitState(reasonCode: "scan_start")
    emitDebug(level: "info", name: "scan_start", data: ["allowDuplicates": allowDuplicates])
  }

  private func stopScanInternal() {
    shouldStartScanWhenReady = false
    // Spec 134: stopping Scan clears the relay lease, the density handles, and
    // the cached envelope, whether or not Scan was actually running.
    tearDownParticipantRelay(reason: "host_stop")
    if !isScanning { return }
    centralManager?.stopScan()
    isScanning = false
    resetPeerDiscoveryState(reason: "scan_stop")

    emitState(reasonCode: "scan_stop")
    emitDebug(level: "info", name: "scan_stop", data: nil)
  }

  private func resetPeerDiscoveryState(reason: String) {
    discoveryGeneration &+= 1
    connectQueue.removeAll()
    if let active = activePeripheral {
      cancelledConnections.add(active)
      centralManager?.cancelPeripheralConnection(active)
    }
    activePeripheral = nil
    cancelConnectWatchdog()
    cancelConnectCooldownWorkItem()

    discoveredRssi.removeAll()
    discoveredAt.removeAll()
    peripheralsById.removeAll()
    lastConnectAttemptAt.removeAll()
    resolutionBackoffUntil.removeAll()
    boundaryRetryOverrides.removeAll()
    usedBoundaryRetryOverrides.removeAll()
    pendingBoundaryRetryPeripherals.removeAll()
    peripheralCharacteristics.removeAll()
    peripheralReadValues.removeAll()
    b004ReadRetries.removeAll()
    let now = Date().timeIntervalSince1970
    eventInfoRetryBudget.reset(startingAt: now)
    eventInfoDiscoverySession = BarnardEventInfoDiscoverySession(startedAt: now)
    lastDiscoveryNameById.removeAll()
    knownPeers.removeAll()

    emitDebug(level: "info", name: "peer_cache_reset", data: ["reason": reason])
  }

  // MARK: - Advertise Control

  func waitForAdvertisePower(_ state: CBManagerState) {
    shouldStartAdvertiseWhenReady = true
    emitDebug(level: "info", name: "advertise_waiting_for_powered_on", data: [
      "state": state.rawValue,
    ])
  }

  private func startAdvertiseInternal() {
    let manager = ensurePeripheralManager()
    if isAdvertising {
      if manager.state == .poweredOn { ensureGattService(add: manager.add) }
      shouldStartAdvertiseWhenReady = false
      return
    }
    guard manager.state == .poweredOn else {
      if manager.state == .unknown || manager.state == .resetting {
        waitForAdvertisePower(manager.state)
      } else if !shouldStartAdvertiseWhenReady {
        emitConstraint(code: "bluetooth_not_ready", message: "PeripheralManager state=\(manager.state.rawValue)")
      }
      return
    }
    shouldStartAdvertiseWhenReady = false
    ensureGattService(add: manager.add)
    var ad: [String: Any] = [
      CBAdvertisementDataServiceUUIDsKey: [discoveryServiceUUID],
    ]
    #if DEBUG
    ad[CBAdvertisementDataLocalNameKey] = debugLocalName
    #endif
    manager.startAdvertising(ad)
    isAdvertising = true
    emitState(reasonCode: "advertise_start")
    emitDebug(
      level: "info",
      name: "advertise_start",
      data: [
        "formatVersion": Int(formatVersion),
        "serviceUuid": discoveryServiceUUID.uuidString,
        "localName": debugLocalName,
      ]
    )
  }

  private func stopAdvertiseInternal() {
    shouldStartAdvertiseWhenReady = false
    // Spec 134: without Advertise there is no way to serve a relayed value.
    tearDownParticipantRelay(reason: "host_stop")
    if !isAdvertising { return }
    peripheralManager?.stopAdvertising()
    isAdvertising = false
    emitState(reasonCode: "advertise_stop")
    emitDebug(level: "info", name: "advertise_stop", data: nil)
  }

  // MARK: - GATT Service Management

  private func rebuildGattServiceIfNeeded() {
    guard let manager = peripheralManager, manager.state == .poweredOn else { return }

    manager.removeAllServices()
    serviceRegistration = .idle

    ensureGattService(rebuilding: true, add: manager.add)
  }

  func ensureGattService(rebuilding: Bool = false, add: (CBMutableService) -> Void) {
    guard serviceRegistration.needsRegistration else { return }

    // B002 RPID (Read only)
    let rpidCh = CBMutableCharacteristic(
      type: rpidCharacteristicUUID,
      properties: [.read],
      value: nil,
      permissions: [.readable]
    )

    // B003 displayId (Read only, 4 bytes) — v2: was TEK, now event-scoped SHA256(TEK)[0:4]
    let displayIdCh = CBMutableCharacteristic(
      type: displayIdCharacteristicUUID,
      properties: [.read],
      value: nil,
      permissions: [.readable]
    )

    // B004 EventCodeHash (Read only)
    let eventCodeHashCh = CBMutableCharacteristic(
      type: eventCodeHashCharacteristicUUID,
      properties: [.read],
      value: nil,
      permissions: [.readable]
    )
    let eventInfoCh = CBMutableCharacteristic(
      type: eventInfoCharacteristicUUID,
      properties: [.read],
      value: nil,
      permissions: [.readable]
    )

    let svc = CBMutableService(type: discoveryServiceUUID, primary: true)
    svc.characteristics = [rpidCh, displayIdCh, eventCodeHashCh, eventInfoCh]
    serviceRegistration = .pending(svc, rebuilding: rebuilding)
    add(svc)
  }

  // MARK: - Connection Queue

  private func enqueueConnect(_ peripheral: CBPeripheral, eventInfoOnly: Bool = false) {
    let id = peripheral.identifier
    peripheralsById[id] = peripheral

    guard canEnqueue(id, eventInfoOnly: eventInfoOnly, now: Date()) else { return }
    connectQueue.append((id, eventInfoOnly))
    pumpConnectQueue()
  }

  func canEnqueue(_ id: UUID, eventInfoOnly: Bool, now: Date) -> Bool {
    if !eventInfoOnly && isResolutionBackedOff(id, now: now) && boundaryRetryOverrides.remove(id) == nil {
      emitResolutionBackoff(id, now: now)
      return false
    }

    if connectQueue.contains(where: { $0.id == id }) || (activePeripheral?.identifier == id) { return false }

    if connectQueue.count >= maxConnectQueue {
      emitDebug(level: "warn", name: "connect_queue_full", data: ["max": maxConnectQueue])
      return false
    }
    return true
  }

  private func pumpConnectQueue() {
    if maxConcurrentConnections <= 0 { return }
    if activePeripheral != nil { return }
    guard let manager = centralManager else { return }

    while !connectQueue.isEmpty {
      let now = Date()
      let next = BarnardV2Policy.nextConnection(
        in: &connectQueue, now: now, cooldown: cooldownPerPeerSeconds
      ) { lastConnectAttemptAt[$0.id] }
      guard let peer = next.peer else {
        if let wait = next.wait { scheduleConnectQueuePump(after: wait) }
        return
      }
      let nextId = peer.id
      guard let p = peripheralsById[nextId] else { continue }
      guard beginGattAttempt(nextId, eventInfoOnly: peer.eventInfoOnly, now: now) else { continue }
      activePeripheral = p
      activeDidConnect = false
      lastConnectAttemptAt[nextId] = now

      b004ReadRetries[nextId] = 0

      p.delegate = self
      manager.connect(p, options: nil)
      emitDebug(level: "trace", name: "connect_attempt", data: ["id": nextId.uuidString])
      guard activePeripheral === p else { return }
      armConnectWatchdog(for: nextId)
      return
    }
  }

  func beginGattAttempt(_ id: UUID, eventInfoOnly: Bool, now: Date) -> Bool {
    let time = now.timeIntervalSince1970
    guard eventInfoRetryBudget.canConnect(id, now: time, eventInfoOnly: eventInfoOnly) else { return false }
    peripheralReadValues[id] = PeripheralGattValues(
      eventInfoAttempt: eventInfoRetryBudget.beginAttempt(id, now: time),
      eventInfoOnly: eventInfoOnly
    )
    return true
  }

  private func armConnectWatchdog(for id: UUID) {
    connectWatchdog?.cancel()
    let work = DispatchWorkItem { [weak self] in
      guard let self = self else { return }
      guard let pinned = self.activePeripheral, pinned.identifier == id else {
        return
      }
      self.peripheralReadValues[id]?.remainingServices = []
      self.emitDebug(level: "warn", name: "gatt_exchange_timeout", data: [
        "id": id.uuidString,
        "seconds": self.connectTimeoutSeconds,
      ])
      guard self.activePeripheral === pinned else { return }
      self.handleGattTimeout(
        id,
        retryEventInfo: { self.retryEventInfoRead(for: pinned, reason: "timeout") },
        retryBoundary: { self.retryAfterRpidBoundaryCrossing(pinned) },
        finish: { self.finishConnection(pinned) }
      )
      guard self.activePeripheral === pinned else { return }
      self.cancelledConnections.add(pinned)
      self.activePeripheral = nil
      self.schedulePendingBoundaryRetry(for: id)
      self.pumpConnectQueue()
    }
    connectWatchdog = work
    DispatchQueue.main.asyncAfter(
      deadline: .now() + connectTimeoutSeconds,
      execute: work
    )
  }

  func handleGattTimeout(
    _ id: UUID, retryEventInfo: () -> Void, retryBoundary: () -> Void, finish: () -> Void
  ) {
    if peripheralReadValues[id]?.waitingForEventInfo == true {
      retryEventInfo()
    } else if let values = peripheralReadValues[id], !resolveGattTimeout(id, values: values) {
      retryBoundary()
    } else if let values = peripheralReadValues[id], values.waitingForDisplayId, values.eventInfoAttempt {
      retryEventInfo()
    } else {
      finish()
    }
  }

  func resolveGattTimeout(_ id: UUID, values: PeripheralGattValues) -> Bool {
    if values.waitingForDisplayId {
      let generation = discoveryGeneration
      emitDebug(level: "warn", name: "gatt_b003_read_failed", data: ["id": id.uuidString, "reason": "timeout"])
      guard generation == discoveryGeneration else { return true }
      return resolveGattRpid(id, values: values)
    }
    // B005 shares the deadline and cannot change an already resolved or refused RPID.
    if values.rpid == nil {
      markGattResolutionFailed(
        id,
        reason: "gatt_exchange_timeout",
        recoverable: true,
        extra: ["seconds": connectTimeoutSeconds]
      )
    }
    return true
  }

  private func cancelConnectWatchdog() {
    connectWatchdog?.cancel()
    connectWatchdog = nil
  }

  private func scheduleConnectQueuePump(after delay: TimeInterval) {
    let deadline = DispatchTime.now() + delay
    if let pending = connectCooldown, pending.deadline <= deadline { return }
    cancelConnectCooldownWorkItem()
    let work = DispatchWorkItem { [weak self] in
      guard let self = self else { return }
      self.connectCooldown = nil
      self.pumpConnectQueue()
    }
    connectCooldown = (deadline, work)
    DispatchQueue.main.asyncAfter(deadline: deadline, execute: work)
  }

  private func cancelConnectCooldownWorkItem() {
    connectCooldown?.work.cancel()
    connectCooldown = nil
  }

  private func clearResolutionBackoff(_ id: UUID) {
    resolutionBackoffUntil.removeValue(forKey: id)
    boundaryRetryOverrides.remove(id)
    usedBoundaryRetryOverrides.remove(id)
  }

  func isResolutionBackedOff(_ id: UUID, now: Date) -> Bool {
    guard let until = resolutionBackoffUntil[id] else { return false }
    if now < until { return true }
    clearResolutionBackoff(id)
    return false
  }

  private func emitResolutionBackoff(_ id: UUID, now: Date) {
    guard let until = resolutionBackoffUntil[id] else { return }
    emitDebug(level: "trace", name: "gatt_resolution_backoff", data: [
      "id": id.uuidString,
      "remainingMs": max(0, Int(until.timeIntervalSince(now) * 1000)),
    ])
  }

  private func markGattResolutionFailed(
    _ id: UUID,
    reason: String,
    recoverable: Bool,
    extra: [String: Any] = [:]
  ) {
    guard peripheralReadValues[id]?.eventInfoOnly != true else { return }
    guard peripheralReadValues[id]?.resolved != true else { return }
    let backoffSeconds = recoverable ? resolutionFailureBackoffSeconds : resolutionRejectedBackoffSeconds
    let now = Date()
    let previousDeadline = resolutionBackoffUntil[id] ?? now
    if now >= previousDeadline { usedBoundaryRetryOverrides.remove(id) }
    let deadline = max(now.addingTimeInterval(backoffSeconds), previousDeadline)
    resolutionBackoffUntil[id] = deadline
    boundaryRetryOverrides.remove(id)
    var data: [String: Any] = [
      "id": id.uuidString,
      "reason": reason,
      "recoverable": recoverable,
      "backoffMs": Int(deadline.timeIntervalSince(now) * 1000),
    ]
    for (key, value) in extra {
      data[key] = value
    }
    emitDebug(
      level: recoverable ? "warn" : "info",
      name: "gatt_resolution_failed",
      data: data
    )
  }

  // MARK: - GATT Exchange (Central side, v2 flow: B004 → B002 → B003)

  private func startGattExchange(for peripheral: CBPeripheral, service: CBService) {
    let id = peripheral.identifier
    var charMap: [CBUUID: CBCharacteristic] = [:]

    guard let characteristics = service.characteristics else {
      markGattResolutionFailed(id, reason: "characteristics_missing", recoverable: true)
      finishConnection(peripheral)
      return
    }

    for ch in characteristics {
      charMap[ch.uuid] = ch
    }
    peripheralCharacteristics[id] = charMap

    readEventCodeHash(for: peripheral)
  }

  private func readEventCodeHash(for peripheral: CBPeripheral) {
    let id = peripheral.identifier
    guard let eventCodeHashCh = peripheralCharacteristics[id]?[eventCodeHashCharacteristicUUID] else {
      markGattResolutionFailed(id, reason: "b004_missing", recoverable: true)
      emitDebug(level: "warn", name: "gatt_b004_missing", data: [
        "id": id.uuidString,
      ])
      finishConnection(peripheral)
      return
    }
    peripheral.readValue(for: eventCodeHashCh)
  }

  private func eventCodeHashMatches(_ peerHash: Data) -> Bool {
    peerHash == rpid.getEventCodeHash()
  }

  private func readRpidCharacteristic(for peripheral: CBPeripheral) {
    let id = peripheral.identifier
    guard let charMap = peripheralCharacteristics[id],
      let rpidCh = charMap[rpidCharacteristicUUID]
    else {
      markGattResolutionFailed(id, reason: "b002_missing", recoverable: true)
      readEventInfoAfterResolution(for: peripheral)
      return
    }
    peripheralReadValues[id]?.rpidReadStartedAt = Date()
    peripheral.readValue(for: rpidCh)
  }

  func recordGattRpid(_ id: UUID, value: Data, at completedAt: Date) {
    peripheralReadValues[id]?.rpid = value
    peripheralReadValues[id]?.rpidReadCompletedAt = completedAt
    peripheralReadValues[id]?.waitingForDisplayId = true
  }

  func recordGattDisplayId(_ id: UUID, value: Data?) -> Bool {
    guard peripheralReadValues[id]?.waitingForDisplayId == true else { return false }
    peripheralReadValues[id]?.waitingForDisplayId = false
    peripheralReadValues[id]?.detectedDisplayId = value?.count == 4 ? value : nil
    return true
  }

  private func readDisplayIdCharacteristic(for peripheral: CBPeripheral) {
    let id = peripheral.identifier
    guard let charMap = peripheralCharacteristics[id],
      let displayIdCh = charMap[displayIdCharacteristicUUID]
    else {
      // Missing B003 — per v2 policy, still emit detection with null displayId.
      emitDebug(level: "warn", name: "gatt_b003_missing", data: [
        "id": id.uuidString,
      ])
      completeGattExchange(for: peripheral)
      return
    }
    peripheral.readValue(for: displayIdCh)
  }

  private func completeGattExchange(for peripheral: CBPeripheral) {
    let id = peripheral.identifier
    guard let values = peripheralReadValues[id] else {
      finishConnection(peripheral)
      return
    }

    peripheralReadValues[id]?.waitingForDisplayId = false
    guard resolveGattRpid(id, values: values) else {
      retryAfterRpidBoundaryCrossing(peripheral)
      return
    }
    readEventInfoAfterResolution(for: peripheral)
  }

  // A read spanning two ENINs needs a fresh exchange.
  func resolveGattRpid(_ id: UUID, values: PeripheralGattValues) -> Bool {
    if let rpidData = values.rpid {
      let rssi = discoveredRssi[id] ?? 0
      let completedAt = values.rpidReadCompletedAt ?? Date()
      guard let peerEnin = BarnardCrypto.stableReadEnin(
        startedAt: values.rpidReadStartedAt ?? completedAt,
        completedAt: completedAt,
        mode: eninMode,
        eninSeconds: eninSeconds,
        beaconChain: beaconChain
      ) else {
        // A fresh ENIN requires another exchange before B005 can be read.
        if values.eventInfoAttempt {
          peripheralReadValues[id]?.eventInfoAttempt = false
          eventInfoRetryBudget.releaseUnreadAttempt(id)
        }
        peripheralReadValues[id]?.remainingServices = []
        // Only the first supported crossing can bypass this backoff.
        if BarnardV2Policy.isSupportedRpid(rpidData),
           isResolutionBackedOff(id, now: Date()),
           usedBoundaryRetryOverrides.insert(id).inserted {
          boundaryRetryOverrides.insert(id)
        }
        emitDebug(level: "warn", name: "gatt_rpid_read_crossed_enin_boundary", data: [
          "id": id.uuidString,
          "startedAt": (values.rpidReadStartedAt ?? completedAt).timeIntervalSince1970,
          "completedAt": completedAt.timeIntervalSince1970,
        ])
        return false
      }
      let detectedDisplayId = values.detectedDisplayId?.hexString
      if BarnardV2Policy.isSupportedRpid(rpidData) {
        let generation = discoveryGeneration
        emitDetection(
          timestamp: completedAt,
          rssi: rssi,
          payload: rpidData,
          detectedDisplayId: detectedDisplayId,
          debugLocalName: lastDiscoveryNameById[id]
        )
        guard generation == discoveryGeneration else { return true }
        knownPeers[id] = KnownPeer(
          rpid: rpidData,
          enin: peerEnin,
          detectedDisplayId: detectedDisplayId,
          debugLocalName: lastDiscoveryNameById[id]
        )
        peripheralReadValues[id]?.resolved = true
        clearResolutionBackoff(id)
      } else if rpidData.count != 17 {
        markGattResolutionFailed(id, reason: "payload_invalid_length", recoverable: false)
        emitDebug(level: "warn", name: "payload_invalid_length", data: ["length": rpidData.count])
      } else {
        markGattResolutionFailed(id, reason: "payload_unsupported_version", recoverable: false)
        emitDebug(level: "warn", name: "payload_unsupported_version", data: ["formatVersion": Int(rpidData[0])])
      }
    }
    return true
  }

  private func readEventInfoAfterResolution(for peripheral: CBPeripheral) {
    let id = peripheral.identifier
    let eventInfo = peripheralCharacteristics[id]?[eventInfoCharacteristicUUID]
    guard beginEventInfoRead(id, available: eventInfo != nil), let eventInfo else {
      finishConnection(peripheral)
      return
    }
    peripheral.readValue(for: eventInfo)
  }

  private func recordEventInfoSuccess(_ id: UUID) {
    guard peripheralReadValues[id]?.combinedEventInfo != .success else { return }
    peripheralReadValues[id]?.eventInfo = .success
    eventInfoRetryBudget.recordSuccessfulAttempt(id, now: Date().timeIntervalSince1970)
  }

  private func recordEventInfoUnavailable(_ id: UUID) {
    peripheralReadValues[id]?.eventInfo = .unavailable
    if let values = peripheralReadValues[id] {
      guard values.remainingServices.isEmpty, values.combinedEventInfo == .unavailable else { return }
    }
    eventInfoRetryBudget.recordSemanticUnavailable(id)
  }

  func beginEventInfoRead(_ id: UUID, available: Bool) -> Bool {
    guard peripheralReadValues[id]?.eventInfoAttempt == true else { return false }
    guard available else {
      recordEventInfoUnavailable(id)
      emitDebug(level: "info", name: "gatt_event_info_unavailable", data: ["id": id.uuidString, "reason": "missing"])
      return false
    }
    peripheralReadValues[id]?.waitingForEventInfo = true
    return true
  }

  private func retryEventInfoRead(for peripheral: CBPeripheral, reason: String) {
    if peripheralReadValues[peripheral.identifier]?.multipleServices != true {
      scheduleEventInfoRetry(peripheral.identifier, reason: reason, now: Date())
    }
    finishConnection(peripheral)
  }

  private func scheduleEventInfoRetry(_ id: UUID, reason: String, now: Date) {
    let retry = eventInfoRetry(id, reason: reason, now: now) { [weak self] only in
      guard let self, let peripheral = self.peripheralsById[id] else { return }
      self.enqueueConnect(peripheral, eventInfoOnly: only)
    }
    if let retry {
      DispatchQueue.main.asyncAfter(deadline: .now() + retry.delay, execute: retry.work)
    }
  }

  func eventInfoRetry(
    _ id: UUID, reason: String, now: Date, enqueue: @escaping (_ eventInfoOnly: Bool) -> Void
  ) -> (delay: TimeInterval, work: DispatchWorkItem)? {
    let work = discoveryRetry { enqueue(true) }
    let time = now.timeIntervalSince1970
    let deadline = eventInfoRetryBudget.recordRecoverableFailure(id, now: time)
    emitDebug(level: "info", name: "gatt_event_info_unavailable", data: ["id": id.uuidString, "error": reason])
    guard let deadline else { return nil }
    return (max(0, deadline - time), work)
  }

  func endGattAttempt(_ id: UUID, now: Date = Date()) {
    guard let values = peripheralReadValues[id] else { return }
    if values.waitingForDisplayId {
      if resolveGattRpid(id, values: values) {
        guard peripheralReadValues[id] != nil else { return }
        if values.eventInfoAttempt && !values.multipleServices {
          scheduleEventInfoRetry(id, reason: "disconnected", now: now)
        }
      } else if let peripheral = activePeripheral, peripheral.identifier == id {
        lastConnectAttemptAt.removeValue(forKey: id)
        pendingBoundaryRetryPeripherals[id] = peripheral
      }
    } else if !values.waitingForEventInfo, !isResolutionBackedOff(id, now: now) {
      markGattResolutionFailed(id, reason: "disconnected", recoverable: true)
    }
    clearGattAttempt(id, now: now)
  }

  private func clearGattAttempt(_ id: UUID, now: Date = Date()) {
    guard let values = peripheralReadValues.removeValue(forKey: id) else { return }
    if values.eventInfoAttempt && values.multipleServices && values.combinedEventInfo == .retryable {
      scheduleEventInfoRetry(id, reason: "incomplete_read", now: now)
    }
    eventInfoRetryBudget.endConnection(id, now: now.timeIntervalSince1970)
  }

  func nextGattService(_ id: UUID, services: [CBService]? = nil) -> CBService? {
    guard var values = peripheralReadValues[id] else { return nil }
    if let services {
      let matching = services.lazy.filter { $0.uuid == self.discoveryServiceUUID }
      values.remainingServices = ArraySlice(matching.prefix(4))
    }
    guard let service = values.remainingServices.popFirst() else { return nil }
    peripheralReadValues[id] = PeripheralGattValues(
      remainingServices: values.remainingServices,
      resolved: values.resolved,
      previousEventInfo: services == nil ? values.combinedEventInfo : nil,
      multipleServices: values.multipleServices || !values.remainingServices.isEmpty,
      eventInfoAttempt: values.eventInfoAttempt,
      eventInfoOnly: values.eventInfoOnly
    )
    peripheralCharacteristics.removeValue(forKey: id)
    b004ReadRetries[id] = 0
    return service
  }

  private func discoverCharacteristics(_ peripheral: CBPeripheral, service svc: CBService) {
    peripheral.discoverCharacteristics(
      [rpidCharacteristicUUID, displayIdCharacteristicUUID, eventCodeHashCharacteristicUUID, eventInfoCharacteristicUUID],
      for: svc
    )
  }

  private func finishConnection(_ peripheral: CBPeripheral) {
    guard activePeripheral === peripheral else { return }
    let id = peripheral.identifier
    if peripheral.state == .connected, let service = nextGattService(id) {
      armConnectWatchdog(for: id)
      discoverCharacteristics(peripheral, service: service)
      return
    }
    peripheralCharacteristics.removeValue(forKey: id)
    clearGattAttempt(id)
    b004ReadRetries.removeValue(forKey: id)
    lastDiscoveryNameById.removeValue(forKey: id)
    centralManager?.cancelPeripheralConnection(peripheral)
  }

  private func retryAfterRpidBoundaryCrossing(_ peripheral: CBPeripheral) {
    guard activePeripheral === peripheral else { return }
    let id = peripheral.identifier
    lastConnectAttemptAt.removeValue(forKey: id)
    pendingBoundaryRetryPeripherals[id] = peripheral
    finishConnection(peripheral)
  }

  private func schedulePendingBoundaryRetry(for id: UUID) {
    guard let peripheral = pendingBoundaryRetryPeripherals.removeValue(forKey: id) else { return }
    let retry = boundaryRetry { [weak self, weak peripheral] in
      guard let peripheral else { return }
      self?.enqueueConnect(peripheral)
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + retry.delay, execute: retry.work)
  }

  func boundaryRetry(_ enqueue: @escaping () -> Void) -> (delay: TimeInterval, work: DispatchWorkItem) {
    (rpidBoundaryRetryDelaySeconds, discoveryRetry(enqueue))
  }

  private func discoveryRetry(_ enqueue: @escaping () -> Void) -> DispatchWorkItem {
    let generation = discoveryGeneration
    return DispatchWorkItem { [weak self] in
      guard let self, self.isScanning, generation == self.discoveryGeneration else { return }
      enqueue()
    }
  }

  func shouldReadRpid(_ id: UUID, afterB004 value: Data) -> Bool {
    peripheralReadValues[id]?.eventCodeHash = value
    if peripheralReadValues[id]?.eventInfoOnly == true { return false }
    let matches = eventCodeHashMatches(value)
    let generation = discoveryGeneration
    emitDebug(level: "trace", name: "gatt_read_event_code_hash", data: [
      "id": id.uuidString,
      "bytes": value.count,
      "isEmpty": value.isEmpty,
      "matches": matches,
    ])
    guard generation == discoveryGeneration else { return false }
    if !matches {
      markGattResolutionFailed(
        id,
        reason: "b004_mismatch",
        recoverable: false,
        extra: ["bytes": value.count]
      )
      emitDebug(level: "info", name: "gatt_b004_mismatch", data: [
        "id": id.uuidString,
        "bytes": value.count,
      ])
    }
    return matches
  }

  // MARK: - Event Emission

  private func emitState(reasonCode: String?) {
    onEvent?(.state(BarnardState(
      isScanning: isScanning,
      isAdvertising: isAdvertising,
      eventCode: rpid.eventCode,
      eninMode: eninModeName(),
      eninSeconds: eninSeconds,
      beaconChain: beaconChainInfo(),
      reasonCode: reasonCode
    )))
  }

  private func emitConstraint(code: String, message: String?) {
    onEvent?(.constraint(BarnardConstraintEvent(code: code, message: message)))
  }

  private func emitError(code: String, message: String, recoverable: Bool? = nil) {
    onEvent?(.error(BarnardErrorEvent(code: code, message: message, recoverable: recoverable)))
  }

  private func emitEventInfoHint(peripheralId: UUID, eventInfo: BarnardEventInfo) {
    let observation = eventInfoDiscoverySession.observe(eventInfo, now: Date().timeIntervalSince1970)
    onEvent?(.eventInfoHint(BarnardEventInfoHintEvent(
      peripheralId: peripheralId,
      eventInfo: eventInfoForDiscoveryHint(
        eventInfo,
        shouldEmitGenericHint: observation.shouldEmitGenericHint
      ),
      additionalNamesOmitted: observation.additionalNamesOmitted,
      additionalEventsOmitted: observation.additionalEventsOmitted
    )))
  }

  /// The B005 event-info read path with the CoreBluetooth plumbing removed:
  /// everything the `didUpdateValueFor` delegate does with the characteristic
  /// value, minus tearing the connection down. `CBPeripheral` cannot be
  /// constructed in a unit test, so this is the seam the tests drive.
  ///
  /// A container whose first byte is `BarnardB005EnvelopeV2.formatVersion`
  /// (0x03) is a spec 122 v2 signed envelope and is verified in the SDK: hosts
  /// have no GATT access of their own, so leaving the verify call to them
  /// would make the verifier unreachable from the radio path. Everything else
  /// stays on the unchanged v1 hint path.
  internal func processEventInfoValue(
    peripheralId id: UUID,
    value: Data,
    b004EventCodeHash: Data,
    receivedAtUnixSeconds: Int64
  ) {
    if value.first == BarnardB005EnvelopeV2.formatVersion {
      processEventInfoEnvelopeV2(peripheralId: id, container: value, receivedAtUnixSeconds: receivedAtUnixSeconds)
      return
    }

    do {
      let hint = try BarnardEventInfoCodec.parse(value)
      guard BarnardEventInfoCodec.matchesB004(hint, b004EventCodeHash: b004EventCodeHash) else {
        recordEventInfoUnavailable(id)
        emitDebug(level: "info", name: "gatt_event_info_unavailable", data: ["id": id.uuidString, "reason": "b004_mismatch"])
        return
      }
      var data: [String: Any] = [
        "id": id.uuidString,
        "eventCodeHash": hint.eventCodeHash.hexString,
      ]
      #if DEBUG
      data["displayName"] = hint.eventDisplayName
      #endif
      let generation = discoveryGeneration
      emitDebug(level: "info", name: "gatt_event_info_hint", data: data)
      guard generation == discoveryGeneration else { return }
      recordEventInfoSuccess(id)
      emitEventInfoHint(peripheralId: id, eventInfo: hint)
    } catch {
      recordEventInfoUnavailable(id)
      emitDebug(level: "info", name: "gatt_event_info_unavailable", data: ["id": id.uuidString])
    }
  }

  private func processEventInfoEnvelopeV2(peripheralId id: UUID, container: Data, receivedAtUnixSeconds: Int64) {
    let bytes = [UInt8](container)
    // Use the untrusted mode only to select a clock. Only verify can issue a receipt.
    let currentEnin = BarnardB005EnvelopeV2.schedulingFields(container: bytes).flatMap { fields -> Int64? in
      guard receivedAtUnixSeconds >= 0 else { return nil }
      if fields.hasDelegationCertificate {
        // The delegate signs the envelope interval. Keep both windows on the receiver's clock.
        return BarnardCoreCrypto.calculateEninIfRepresentable(
          unixSeconds: receivedAtUnixSeconds, mode: eninMode.coreValue,
          eninSeconds: Int64(eninSeconds), beaconChain: beaconChain.coreValue
        ).map { Int64($0) }
      }
      return receivedAtUnixSeconds / Int64(fields.eninSeconds)
    }
    let verified = BarnardB005EnvelopeV2.verify(
      container: bytes,
      currentEnin: currentEnin,
      nameValidator: BarnardB005NativeDisplayNameNormalizer()
    )
    let receipt: BarnardB005EnvelopeV2Receipt = verified.map { .radioSelfVerified($0) } ?? .unverified

    // A container came back, so the GATT exchange succeeded, and this consumes
    // one of the peer's two session attempts exactly as a valid v1 hint does.
    // Verification failure is not radio unavailability: marking the peer
    // semantically unavailable would bar every further read of it for the rest
    // of the discovery session, including one whose envelope becomes valid in a
    // later ENIN.
    recordEventInfoSuccess(id)
    let generation = discoveryGeneration
    let relayAtRead = relayGeneration
    emitDebug(level: "info", name: "gatt_event_info_envelope_v2", data: [
      "id": id.uuidString,
      "bytes": container.count,
      "receiverState": String(describing: receipt.receiverState),
    ])
    guard generation == discoveryGeneration else { return }
    onEvent?(.eventInfoEnvelopeV2(BarnardEventInfoEnvelopeV2Event(
      peripheralId: id,
      receipt: receipt,
      rawContainer: container
    )))

    // Spec 134: only a receipt that this device verified from the radio is
    // offered to the relay. The relay's own host-supplied verifier then
    // applies step 3 (registry agreement) before any re-broadcast.
    guard generation == discoveryGeneration, relayAtRead == relayGeneration else { return }
    guard case .radioSelfVerified = receipt else { return }
    // A device serving its own event-info value cannot put a relayed container
    // on the wire, so it does not observe, elect, or hold density state for one.
    guard !isServingOwnEventInfo() else {
      tearDownParticipantRelay(reason: "own_value_precedence")
      return
    }
    guard let relay = ensureParticipantRelay() else { return }
    // Observe only. Spec 134 takes lease decisions "at each 30-second decision
    // boundary", not on arrival, and `observe` already does the dedup, hop
    // retention and selection that an observation is responsible for.
    // Deciding here instead would fix each epoch's decision to the density
    // observed at that epoch's *first* arrival, so a burst of neighbours
    // arriving moments later could not suppress it. Decisions run in
    // `advanceParticipantRelay`, which the host calls at its scheduled wake-up
    // and which the B005 read path calls before answering.
    _ = relay.observe(container: bytes, peerHandle: relayPeerHandle(id))
  }

  /// Observer-local peer handle. Spec 134: never transmitted, never persisted
  /// beyond the density window, never interpreted as a person or a device.
  /// CoreBluetooth's peripheral identifier is already rotated per install.
  private func relayPeerHandle(_ id: UUID) -> [UInt8] {
    withUnsafeBytes(of: id.uuid) { Array($0) }
  }

  /// Emit v2 detection event. Byte fields are lowercase hex.
  private func emitDetection(
    timestamp: Date,
    rssi: Int,
    payload: Data,
    detectedDisplayId: String?,
    debugLocalName: String? = nil
  ) {
    let version = Int(payload[0])

    // Atomic snapshot: use the observation timestamp for both reporterRpid
    // and enin, so they always agree across ENIN boundaries.
    let reporterPayload = currentPayload(now: timestamp)
    let enin = Int(currentEnin(timestamp))

    var resolvedDebugLocalName: String?
    #if DEBUG
    resolvedDebugLocalName = debugLocalName
    #endif

    onEvent?(.detection(BarnardDetectionEvent(
      timestamp: timestamp,
      rssi: rssi,
      formatVersion: version,
      rpid: payload.hexString,
      reporterRpid: reporterPayload.hexString,
      detectedDisplayId: detectedDisplayId,
      enin: enin,
      debugLocalName: resolvedDebugLocalName
    )))
  }

  func emitRssiUpdate(peripheralId: UUID, rssi: Int, timestamp: Date) {
    guard isUsableRssi(rssi) else { return }
    guard let peer = knownPeers[peripheralId] else { return }

    // Atomic reporter snapshot (same contract as DetectionEvent).
    let reporterPayload = currentPayload(now: timestamp)
    let enin = Int(currentEnin(timestamp))

    onEvent?(.rssiUpdate(BarnardRssiUpdateEvent(
      timestamp: timestamp,
      rssi: rssi,
      rpid: peer.rpid.hexString,
      reporterRpid: reporterPayload.hexString,
      enin: enin,
      detectedDisplayId: peer.detectedDisplayId,
      debugLocalName: peer.debugLocalName
    )))
  }

  private func emitDebug(level: String, name: String, data: [String: Any]?) {
    onDebugEvent?(BarnardDebugEvent(timestamp: Date(), level: level, name: name, data: data))
  }

  /// Accept a caller-provided formatVersion. v2 only ships format 1, so
  /// clamp to 1 and emit a debug warning when callers request an
  /// unsupported value — advertising format 2+ would otherwise make the
  /// device silently undiscoverable to all v2 peers.
  private func acceptFormatVersion(_ raw: Int?) -> UInt8 {
    guard let v = raw else { return 1 }
    if v == 1 { return 1 }
    emitDebug(
      level: "warn",
      name: "format_version_clamped",
      data: ["requested": v, "applied": 1]
    )
    return 1
  }

  private func characteristicName(_ uuid: CBUUID) -> String {
    switch uuid {
    case rpidCharacteristicUUID:
      return "B002_RPID"
    case displayIdCharacteristicUUID:
      return "B003_displayId"
    case eventCodeHashCharacteristicUUID:
      return "B004_eventCodeHash"
    case eventInfoCharacteristicUUID:
      return "B005_eventInfo"
    default:
      return uuid.uuidString
    }
  }

  private func respondRead(
    offset: Int,
    value: Data,
    debugName: String,
    debugData: [String: Any],
    respond: (Data?, CBATTError.Code) -> Void,
    didDispatch: (Data) -> Void = { _ in }
  ) {
    guard (0...value.count).contains(offset) else {
      respond(nil, .invalidOffset)
      emitDebug(level: "warn", name: "\(debugName)_invalid_offset", data: [
        "offset": offset,
        "bytes": value.count,
      ])
      return
    }
    let responseValue = value.subdata(in: offset..<value.count)
    respond(responseValue, .success)
    didDispatch(responseValue)
    var data = debugData
    data["bytes"] = value.count
    data["offset"] = offset
    emitDebug(level: "trace", name: debugName, data: data)
  }

  // The delegate supplies the CoreBluetooth response operation. The injected
  // clock also lets tests advance time across a rotation during that operation.
  internal func processB002Read(
    offset: Int,
    expectedGeneration: UInt64? = nil,
    now: () -> Date = Date.init,
    respond: (Data?, CBATTError.Code) -> Void
  ) {
    guard let readGeneration = expectedGeneration ?? gattReadGate.beginRead(),
          gattReadGate.canCompleteRead(generation: readGeneration) else {
      respond(nil, .readNotPermitted)
      return
    }
    let generatedAt = now()
    let enin = currentEnin(generatedAt)
    let payload = rpid.currentPayload(formatVersion: formatVersion, enin: enin)
    guard gattReadGate.canCompleteRead(generation: readGeneration) else {
      respond(nil, .readNotPermitted)
      return
    }
    respondRead(
      offset: offset,
      value: payload,
      debugName: "gatt_respond_rpid",
      debugData: ["formatVersion": Int(formatVersion)],
      respond: respond,
      didDispatch: { responseValue in
        guard let handler = onB002ReadResponse else { return }
        handler(BarnardB002ReadResponse(
          payload: payload,
          formatVersion: payload[payload.startIndex],
          generatedAt: generatedAt,
          generationEnin: enin,
          offset: offset,
          responseValue: responseValue,
          dispatchedAt: now()
        ))
      }
    )
  }

  private func isUsableRssi(_ rssi: Int) -> Bool {
    // CoreBluetooth uses 127 when RSSI is unavailable. Do not surface it as a
    // real dBm value because downstream timelines and aggregations treat RSSI
    // numerically.
    rssi != unavailableRssi
  }
}

// MARK: - CBCentralManagerDelegate

extension BarnardEngine: CBCentralManagerDelegate {
  public func centralManagerDidUpdateState(_ central: CBCentralManager) {
    resolvePendingPermissionCompletionsIfPossible()
    emitDebug(level: "info", name: "central_state", data: ["state": central.state.rawValue])
    if central.state == .poweredOn, shouldStartScanWhenReady {
      startScanInternal()
    } else if central.state != .poweredOn, isScanning {
      stopScanInternal()
    }
  }

  public func centralManager(
    _ central: CBCentralManager,
    didDiscover peripheral: CBPeripheral,
    advertisementData: [String: Any],
    rssi RSSI: NSNumber
  ) {
    guard isScanning else { return }
    let rssi = RSSI.intValue
    guard isUsableRssi(rssi) else {
      emitDebug(level: "trace", name: "ble_discovery_rssi_unavailable", data: [
        "id": peripheral.identifier.uuidString,
        "rssi": rssi,
        "name": (advertisementData[CBAdvertisementDataLocalNameKey] as? String) as Any,
      ])
      return
    }
    let now = Date()
    discoveredRssi[peripheral.identifier] = rssi
    discoveredAt[peripheral.identifier] = now

    let generation = discoveryGeneration
    emitDebug(level: "trace", name: "ble_discovery_result", data: [
      "id": peripheral.identifier.uuidString,
      "rssi": rssi,
      "name": (advertisementData[CBAdvertisementDataLocalNameKey] as? String) as Any,
    ])

    guard generation == discoveryGeneration else { return }
    #if DEBUG
    if let name = advertisementData[CBAdvertisementDataLocalNameKey] as? String, !name.isEmpty {
      lastDiscoveryNameById[peripheral.identifier] = name
    }
    #endif

    if let knownPeer = knownPeers[peripheral.identifier] {
      let currentEninValue = currentEnin(now)
      if BarnardV2Policy.shouldEmitRssiUpdate(cachedPeerEnin: knownPeer.enin, currentEnin: currentEninValue) {
        emitRssiUpdate(peripheralId: peripheral.identifier, rssi: rssi, timestamp: now)
      } else {
        knownPeers.removeValue(forKey: peripheral.identifier)
        emitDebug(level: "trace", name: "known_peer_rpid_expired", data: [
          "id": peripheral.identifier.uuidString,
          "cachedEnin": Int(knownPeer.enin),
          "currentEnin": Int(currentEninValue),
        ])
        guard generation == discoveryGeneration else { return }
        // Force a fresh resolution. enqueueConnect dedups against in-flight /
        // queued connects, so following advertisements on the same identifier
        // remain safe.
        enqueueConnect(peripheral)
      }
    } else if isResolutionBackedOff(peripheral.identifier, now: now) {
      emitResolutionBackoff(peripheral.identifier, now: now)
    } else {
      enqueueConnect(peripheral)
    }
  }

  public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
    guard activePeripheral === peripheral, peripheral.state == .connected else {
      emitDebug(level: "trace", name: "stale_connect_ignored", data: [
        "id": peripheral.identifier.uuidString,
      ])
      return
    }
    emitDebug(level: "trace", name: "connected", data: ["id": peripheral.identifier.uuidString])
    guard activePeripheral === peripheral else { return }
    activeDidConnect = true
    peripheral.discoverServices([discoveryServiceUUID])
  }

  public func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
    cancelledConnections.remove(peripheral)
    guard activePeripheral === peripheral, peripheral.state == .disconnected else {
      emitDebug(level: "trace", name: "stale_connect_failed_ignored", data: [
        "id": peripheral.identifier.uuidString,
      ])
      return
    }
    cancelConnectWatchdog()
    emitError(code: "connect_failed", message: error?.localizedDescription ?? "unknown", recoverable: true)
    guard activePeripheral === peripheral else { return }
    let id = peripheral.identifier
    markGattResolutionFailed(
      id,
      reason: "connect_failed",
      recoverable: true,
      extra: ["error": error?.localizedDescription ?? "unknown"]
    )
    peripheralCharacteristics.removeValue(forKey: id)
    clearGattAttempt(id)
    activePeripheral = nil
    pumpConnectQueue()
  }

  public func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
    let wasCancelled = cancelledConnections.contains(peripheral)
    cancelledConnections.remove(peripheral)
    guard activePeripheral === peripheral, activeDidConnect || !wasCancelled,
          peripheral.state == .disconnected else {
      emitDebug(level: "trace", name: "stale_disconnect_ignored", data: [
        "id": peripheral.identifier.uuidString,
      ])
      return
    }
    cancelConnectWatchdog()
    let id = peripheral.identifier
    peripheralCharacteristics.removeValue(forKey: id)
    endGattAttempt(id)
    activePeripheral = nil
    schedulePendingBoundaryRetry(for: id)
    pumpConnectQueue()
  }
}

// MARK: - CBPeripheralDelegate

extension BarnardEngine: CBPeripheralDelegate {
  public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
    guard activePeripheral === peripheral, activeDidConnect,
          peripheralReadValues[peripheral.identifier] != nil else { return }
    if let error = error {
      markGattResolutionFailed(
        peripheral.identifier,
        reason: "service_discovery_failed",
        recoverable: true,
        extra: ["error": error.localizedDescription]
      )
      emitError(code: "service_discovery_failed", message: error.localizedDescription, recoverable: true)
      finishConnection(peripheral)
      return
    }
    guard let svc = nextGattService(peripheral.identifier, services: peripheral.services ?? []) else {
      markGattResolutionFailed(peripheral.identifier, reason: "service_not_found", recoverable: true)
      emitError(code: "service_not_found", message: "Barnard service not found", recoverable: true)
      finishConnection(peripheral)
      return
    }
    discoverCharacteristics(peripheral, service: svc)
  }

  public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
    guard activePeripheral === peripheral, activeDidConnect,
          peripheralReadValues[peripheral.identifier] != nil else { return }
    if let error = error {
      markGattResolutionFailed(
        peripheral.identifier,
        reason: "characteristic_discovery_failed",
        recoverable: true,
        extra: ["error": error.localizedDescription]
      )
      emitError(code: "characteristic_discovery_failed", message: error.localizedDescription, recoverable: true)
      finishConnection(peripheral)
      return
    }
    startGattExchange(for: peripheral, service: service)
  }

  public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
    let id = peripheral.identifier
    guard activePeripheral === peripheral, activeDidConnect, peripheralReadValues[id] != nil,
          peripheralCharacteristics[id]?[characteristic.uuid] === characteristic else { return }

    // Distinguish B003 read failure (still emit detection with null) from
    // B002 read failure (drop the detection — no RPID, nothing to emit).
    if let error = error {
      if characteristic.uuid == eventInfoCharacteristicUUID {
        if let attError = error as? CBATTError, attError.code == .readNotPermitted {
          recordEventInfoUnavailable(id)
          emitDebug(level: "info", name: "gatt_event_info_unavailable", data: ["id": id.uuidString, "reason": "read_not_permitted"])
          finishConnection(peripheral)
        } else {
          retryEventInfoRead(for: peripheral, reason: error.localizedDescription)
        }
        return
      }
      if characteristic.uuid == displayIdCharacteristicUUID {
        guard recordGattDisplayId(id, value: nil) else { return }
        emitDebug(level: "warn", name: "gatt_b003_read_failed", data: [
          "id": id.uuidString,
          "error": error.localizedDescription,
        ])
        completeGattExchange(for: peripheral)
        return
      }
      if characteristic.uuid == eventCodeHashCharacteristicUUID {
        let retries = b004ReadRetries[id] ?? 0
        if retries < maxB004ReadRetries {
          b004ReadRetries[id] = retries + 1
          emitDebug(level: "warn", name: "gatt_b004_read_retry", data: [
            "id": id.uuidString,
            "attempt": retries + 1,
            "max": maxB004ReadRetries,
            "error": error.localizedDescription,
          ])
          let generation = discoveryGeneration
          let watchdog = connectWatchdog
          DispatchQueue.main.asyncAfter(deadline: .now() + b004ReadRetryDelaySeconds) { [weak self, weak peripheral] in
            guard let self = self, let peripheral = peripheral else { return }
            guard generation == self.discoveryGeneration, self.activePeripheral === peripheral,
                  self.connectWatchdog === watchdog, peripheral.state == .connected,
                  self.peripheralReadValues[id] != nil else { return }
            peripheral.readValue(for: characteristic)
          }
          return
        }
      }
      let name = characteristicName(characteristic.uuid)
      markGattResolutionFailed(
        id,
        reason: "read_failed",
        recoverable: true,
        extra: [
          "characteristic": name,
          "error": error.localizedDescription,
        ]
      )
      emitDebug(level: "warn", name: "gatt_read_failed", data: [
        "id": id.uuidString,
        "characteristic": name,
        "error": error.localizedDescription,
      ])
      emitError(code: "read_failed", message: "\(name): \(error.localizedDescription)", recoverable: true)
      finishConnection(peripheral)
      return
    }

    let value = characteristic.value ?? Data()

    switch characteristic.uuid {
    case eventInfoCharacteristicUUID:
      processEventInfoValue(
        peripheralId: id,
        value: value,
        b004EventCodeHash: peripheralReadValues[id]?.eventCodeHash ?? Data(),
        receivedAtUnixSeconds: Int64(Date().timeIntervalSince1970)
      )
      finishConnection(peripheral)
    case eventCodeHashCharacteristicUUID:
      if shouldReadRpid(id, afterB004: value) {
        readRpidCharacteristic(for: peripheral)
      } else {
        readEventInfoAfterResolution(for: peripheral)
      }

    case rpidCharacteristicUUID:
      recordGattRpid(id, value: value, at: Date())
      emitDebug(level: "trace", name: "gatt_read_rpid", data: [
        "id": id.uuidString,
        "bytes": value.count,
      ])
      readDisplayIdCharacteristic(for: peripheral)

    case displayIdCharacteristicUUID:
      guard recordGattDisplayId(id, value: value) else { return }
      if value.count == 4 {
        emitDebug(level: "trace", name: "gatt_read_display_id", data: [
          "id": id.uuidString,
          "displayId": value.hexString,
        ])
      } else {
        emitDebug(level: "warn", name: "gatt_b003_invalid_length", data: [
          "id": id.uuidString,
          "length": value.count,
        ])
      }
      completeGattExchange(for: peripheral)

    default:
      break
    }
  }
}

// MARK: - CBPeripheralManagerDelegate

extension BarnardEngine: CBPeripheralManagerDelegate {
  func updateGattServiceState(_ state: CBManagerState) {
    // CoreBluetooth clears its service database below poweredOff. At poweredOff it only pauses.
    if state.rawValue < CBManagerState.poweredOff.rawValue {
      serviceRegistration = .idle
    }
  }

  public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
    updateGattServiceState(peripheral.state)
    resolvePendingPermissionCompletionsIfPossible()
    emitDebug(level: "info", name: "peripheral_state", data: ["state": peripheral.state.rawValue])
    // Only explicit host start calls resume GATT reads. A late manager-state
    // callback after stopAuto() must not reopen the response gate.
    updateAdvertiseState(peripheral.state, start: startAdvertiseInternal)
  }

  func updateAdvertiseState(_ state: CBManagerState, start: () -> Void) {
    if state == .poweredOn, shouldStartAdvertiseWhenReady {
      start()
    } else if state != .poweredOn, isAdvertising {
      stopAdvertiseInternal()
    } else if shouldStartAdvertiseWhenReady, state != .unknown, state != .resetting {
      emitConstraint(code: "bluetooth_not_ready", message: "PeripheralManager state=\(state.rawValue)")
    }
  }

  public func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
    didAddGattService(service, error: error)
  }

  func didAddGattService(_ service: CBService, error: Error?) {
    guard case .pending(_, let rebuilding) = serviceRegistration,
          serviceRegistration.complete(service, success: error == nil) else { return }
    if let error = error {
      emitError(code: "gatt_service_add_failed", message: error.localizedDescription, recoverable: false)
      return
    }
    emitDebug(level: "info", name: "gatt_service_added", data: [
      "characteristics": ["RPID", "displayId", "EventCodeHash", "eventInfo"],
    ])
    if rebuilding {
      emitDebug(level: "info", name: "gatt_service_rebuilt", data: nil)
    }
  }

  public func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
    if isAdvertising, let error = error {
      emitError(code: "advertise_failed", message: error.localizedDescription, recoverable: true)
      isAdvertising = false
      emitState(reasonCode: "advertise_failed")
    }
  }

  public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveRead request: CBATTRequest) {
    guard let readGeneration = gattReadGate.beginRead() else {
      peripheral.respond(to: request, withResult: .readNotPermitted)
      return
    }
    let respond: (Data?, CBATTError.Code) -> Void = { value, result in
      guard self.gattReadGate.canCompleteRead(generation: readGeneration) else {
        peripheral.respond(to: request, withResult: .readNotPermitted)
        return
      }
      if let value { request.value = value }
      peripheral.respond(to: request, withResult: result)
    }
    switch request.characteristic.uuid {
    case rpidCharacteristicUUID:
      processB002Read(offset: request.offset, expectedGeneration: readGeneration, respond: respond)

    case displayIdCharacteristicUUID:
      guard shouldServeGattDisplayId() else {
        respond(nil, .readNotPermitted)
        emitDebug(level: "trace", name: "gatt_reject_display_id_read", data: [
          "reason": "not_joined_to_event",
        ])
        return
      }

      // v2: event-scoped B003 serves 4-byte SHA256(TEK)[0:4]. Read-only.
      let displayId = BarnardCrypto.displayId4(from: rpid.getCurrentTek())
      respondRead(
        offset: request.offset,
        value: displayId,
        debugName: "gatt_respond_display_id",
        debugData: [:],
        respond: respond
      )

    case eventCodeHashCharacteristicUUID:
      let hash = rpid.getEventCodeHash()
      respondRead(
        offset: request.offset,
        value: hash,
        debugName: "gatt_respond_event_code_hash",
        debugData: ["isEmpty": hash.isEmpty],
        respond: respond
      )
    case eventInfoCharacteristicUUID:
      processEventInfoRead(
        request.central.identifier, offset: request.offset, expectedGeneration: readGeneration,
        schedule: { delay, work in
          DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
        },
        respond: respond
      )

    default:
      respond(nil, .attributeNotFound)
    }
  }

  var eventInfoSnapshotCount: Int { eventInfoSnapshots.count }

  func processEventInfoRead(
    _ id: UUID, offset: Int, expectedGeneration: UInt64? = nil,
    schedule: (TimeInterval, DispatchWorkItem) -> Void,
    respond: (Data?, CBATTError.Code) -> Void
  ) {
    guard let generation = expectedGeneration ?? gattReadGate.beginRead(),
          gattReadGate.canCompleteRead(generation: generation) else {
      respond(nil, .readNotPermitted)
      return
    }
    let now = Date()
    if let previous = eventInfoSnapshots[id], now.timeIntervalSince(previous.lastRequest) >= 30 {
      eventInfoSnapshots.removeValue(forKey: id)
    }
    if offset == 0 {
      guard let value = eventInfoValueForRead() else {
        respond(nil, .readNotPermitted)
        return
      }
      guard gattReadGate.canCompleteRead(generation: generation) else {
        respond(nil, .readNotPermitted)
        return
      }
      eventInfoSnapshots[id] = EventInfoSnapshot(value: value)
    }
    guard let snapshot = eventInfoSnapshots[id] else {
      respond(nil, .invalidOffset)
      return
    }
    guard offset <= snapshot.value.count else {
      eventInfoSnapshots.removeValue(forKey: id)
      respond(nil, .invalidOffset)
      return
    }
    respond(snapshot.value.subdata(in: offset..<snapshot.value.count), .success)
    if offset == snapshot.value.count {
      eventInfoSnapshots.removeValue(forKey: id)
    } else {
      snapshot.lastRequest = now
      snapshot.expiry?.cancel()
      let expiry = DispatchWorkItem { [weak self, weak snapshot] in
        guard let self, let snapshot, self.eventInfoSnapshots[id] === snapshot else { return }
        self.eventInfoSnapshots.removeValue(forKey: id)
      }
      snapshot.expiry = expiry
      schedule(30, expiry)
    }
  }

  // v2 has no writable characteristics. Reject any write attempt.
  public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
    for request in requests {
      peripheral.respond(to: request, withResult: .writeNotPermitted)
    }
    emitDebug(level: "warn", name: "gatt_write_rejected", data: [
      "count": requests.count,
    ])
  }
}
