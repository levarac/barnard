// Use of this source code is governed by a BSD-style license.

import CoreBluetooth
import Flutter
import Foundation
import UIKit

/// Barnard v2 BLE controller.
///
/// GATT service (fixed UUID):
/// - B002 RPID (Read, 17 bytes)
/// - B003 displayId (Read, 4 bytes when joined to an event) — `SHA256(TEK)[0:4]`. v2 no longer serves TEK.
/// - B004 EventCodeHash (Read, 0 or 8 bytes)
///
/// TEK is never transmitted over BLE in v2.
final class BarnardBleController: NSObject {
  // MARK: - UUIDs

  private let discoveryServiceUUID = CBUUID(string: "0000B001-0000-1000-8000-00805F9B34FB")
  private let rpidCharacteristicUUID = CBUUID(string: "0000B002-0000-1000-8000-00805F9B34FB")
  private let displayIdCharacteristicUUID = CBUUID(string: "0000B003-0000-1000-8000-00805F9B34FB")
  private let eventCodeHashCharacteristicUUID = CBUUID(string: "0000B004-0000-1000-8000-00805F9B34FB")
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

  private let rpid = BarnardRpidGenerator()

  // MARK: - BLE Managers

  private var centralManager: CBCentralManager?
  private var peripheralManager: CBPeripheralManager?
  private var pendingPermissionCompletions: [([String: Any]) -> Void] = []

  // MARK: - GATT Characteristics (Peripheral)

  private var serviceRegistration = BarnardV2Policy.ServiceRegistration.idle

  // MARK: - State

  private var isScanning = false
  private var isAdvertising = false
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

  private var connectQueue: [UUID] = []
  private var peripheralsById: [UUID: CBPeripheral] = [:]
  private var lastConnectAttemptAt: [UUID: Date] = [:]
  private var resolutionBackoffUntil: [UUID: Date] = [:]
  private var boundaryRetryOverrides: Set<UUID> = []
  private var usedBoundaryRetryOverrides: Set<UUID> = []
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
  // CoreBluetooth's connection and GATT callbacks have no built-in deadline.
  // A hung connection or service/characteristic discovery keeps
  // `activePeripheral` pinned forever and starves the connect queue, so every
  // subsequently-discovered peer shows up as "scan only, awaiting GATT".
  // Arm a manual watchdog that cancels and releases the pin after this many
  // seconds if the GATT exchange does not reach disconnection or failure.
  private let connectTimeoutSeconds: TimeInterval = 8
  private var connectWatchdog: DispatchWorkItem?
  private var connectCooldown: (deadline: DispatchTime, work: DispatchWorkItem)?

  // MARK: - Central GATT State (per connection)

  private var peripheralCharacteristics: [UUID: [CBUUID: CBCharacteristic]] = [:]
  private var peripheralReadValues: [UUID: PeripheralGattValues] = [:]
  private var b004ReadRetries: [UUID: Int] = [:]
  private let maxB004ReadRetries = 2
  private let b004ReadRetryDelaySeconds: TimeInterval = 0.25

  /// Values read from a peripheral during v2 GATT exchange.
  private struct PeripheralGattValues {
    var remainingServices: ArraySlice<CBService> = []
    var resolved = false
    var eventCodeHash: Data?
    var rpid: Data?
    var rpidReadStartedAt: Date?
    var rpidReadCompletedAt: Date?
    var detectedDisplayId: Data?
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

  private func configure(_ args: [String: Any]) {
    let mode: BarnardCrypto.EninMode = (args["eninMode"] as? String) == "beaconSlot" ? .beaconSlot : .fixedLength
    let requestedSeconds = (args["eninSeconds"] as? Int) ?? 300
    let seconds = min(max(requestedSeconds, 12), 3600)

    let chain = args["beaconChain"] as? [String: Any]
    let config = BarnardCrypto.BeaconChainConfig(
      chainId: (chain?["chainId"] as? String) ?? "mainnet",
      genesisUnixSeconds: (chain?["genesisUnixSeconds"] as? Int) ?? 1_606_824_023,
      slotSeconds: (chain?["slotSeconds"] as? Int) ?? 12
    )

    if self.eninMode != mode || self.eninSeconds != seconds
      || beaconChain.chainId != config.chainId
      || beaconChain.genesisUnixSeconds != config.genesisUnixSeconds
      || beaconChain.slotSeconds != config.slotSeconds {
      resetPeerDiscoveryState(reason: "configure")
    }
    self.eninMode = mode
    self.eninSeconds = seconds
    beaconChain = config

    if let eventCode = args["eventCode"] as? String,
      !eventCode.isEmpty,
      eventCode != rpid.eventCode
    {
      resetPeerDiscoveryState(reason: "configure_event")
      rpid.joinEvent(eventCode)
      rebuildGattServiceIfNeeded()
      emitState(reasonCode: "configure_event")
    }

    knownPeers.removeAll()
    emitDebug(level: "info", name: "configure", data: [
      "eninMode": eninModeName(),
      "eninSeconds": eninSeconds,
      "beaconChain": beaconChainDict(),
    ])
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

  private func eninModeName() -> String {
    switch eninMode {
    case .beaconSlot: return "beaconSlot"
    case .fixedLength: return "fixedLength"
    }
  }

  private func beaconChainDict() -> [String: Any] {
    [
      "chainId": beaconChain.chainId,
      "genesisUnixSeconds": beaconChain.effectiveGenesisUnixSeconds,
      "slotSeconds": beaconChain.effectiveSlotSeconds,
    ]
  }

  // MARK: - Event Sinks

  let eventsStreamHandler: BarnardStreamHandler
  let debugEventsStreamHandler: BarnardStreamHandler

  private var eventSink: FlutterEventSink?
  private var debugEventSink: FlutterEventSink?

  // MARK: - Initialization

  override init() {
    let eventsHandler = BarnardStreamHandler()
    let debugHandler = BarnardStreamHandler()
    eventsStreamHandler = eventsHandler
    debugEventsStreamHandler = debugHandler
    super.init()

    eventsHandler.onListen = { [weak self] sink in self?.eventSink = sink }
    eventsHandler.onCancel = { [weak self] in self?.eventSink = nil }
    debugHandler.onListen = { [weak self] sink in self?.debugEventSink = sink }
    debugHandler.onCancel = { [weak self] in self?.debugEventSink = nil }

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
  }

  deinit {
    NotificationCenter.default.removeObserver(self)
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

  private func permissionStatusPayload() -> [String: Any] {
    let permissionName = "ios.bluetooth"
    let status = bluetoothPermissionStatus()
    let missing = status == "granted" ? [] : [permissionName]
    let blocked = (status == "denied" || status == "restricted") ? [permissionName] : []
    let requestable = missing.filter { !blocked.contains($0) }
    // iOS Simulator cannot scan or advertise over BLE even when CoreBluetooth
    // authorization is granted, so capability flags must reflect that gap
    // independently of authorization state. See issue #57.
    let canBle = status == "granted" && !Self.isIosSimulator
    return [
      "platform": "ios",
      "permissions": [permissionName: status],
      "requiredPermissions": [permissionName],
      "missingPermissions": missing,
      "requestablePermissions": requestable,
      "blockedPermissions": blocked,
      "canScan": canBle,
      "canAdvertise": canBle,
    ]
  }

  private static var isIosSimulator: Bool {
    #if targetEnvironment(simulator)
    return true
    #else
    return false
    #endif
  }

  private func requestPermissions(completion: @escaping ([String: Any]) -> Void) {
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

  private func openAppSettings() {
    guard let url = URL(string: UIApplication.openSettingsURLString) else { return }
    DispatchQueue.main.async {
      UIApplication.shared.open(url)
    }
  }

  // MARK: - Lifecycle

  // On background, iOS demotes our advertised service UUID from the AdvData
  // section to the overflow area (Apple-only scanners can still see it, but
  // generic centrals cannot). When the app returns to foreground, iOS does
  // not automatically repromote the UUID, so peers that started their scan
  // while we were backgrounded will never discover us. Bounce advertising on
  // foreground resume to repopulate the AdvData section. See issue #45.
  @objc private func appDidBecomeActive() {
    guard isAdvertising else {
      emitDebug(level: "trace", name: "foreground_resume", data: ["isAdvertising": false])
      return
    }
    peripheralManager?.stopAdvertising()
    isAdvertising = false
    startAdvertise()
    emitDebug(level: "info", name: "advertise_restart_on_foreground", data: nil)
  }

  @objc private func appWillResignActive() {
    emitDebug(level: "info", name: "advertise_backgrounded", data: [
      "isAdvertising": isAdvertising,
    ])
  }

  // MARK: - Platform Channel Handler

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "getCapabilities":
      result([
        "supportedTransports": ["ble"],
        "supportsConnectionlessRpid": false,
        "supportsGattFallback": true,
        "supportsBackground": false,
        "supportsHighRateRssi": false,
        "eninMode": eninModeName(),
        "eninSeconds": eninSeconds,
        "beaconChain": beaconChainDict(),
      ])

    case "getState":
      result([
        "isScanning": isScanning,
        "isAdvertising": isAdvertising,
        "eventCode": rpid.eventCode as Any,
        "eninMode": eninModeName(),
        "eninSeconds": eninSeconds,
        "beaconChain": beaconChainDict(),
      ])

    case "configure":
      let args = (call.arguments as? [String: Any]) ?? [:]
      configure(args)
      result(nil)

    case "getCurrentEventCode":
      result(rpid.eventCode)

    case "getMyDisplayId":
      result(BarnardCrypto.displayIdString(from: rpid.getCurrentTek()))

    case "getCurrentRpi":
      let rpik = BarnardCrypto.deriveRpik(from: rpid.getCurrentTek())
      let rpi = BarnardCrypto.generateRpi(rpik: rpik, enin: currentEnin())
      result(rpi.hexString)

    case "getCurrentEnin":
      result(Int(currentEnin()))

    case "exportCurrentTek":
      // Explicit privacy egress. SDK never transmits TEK over BLE; caller
      // decides whether/how to transmit it via another channel.
      //
      // Deprecated (barnard#63): exposing the raw TEK lets anyone derive
      // every RPID and the displayId for it. Use
      // BarnardIdentityController's "proveRpidOwnership" instead. Kept
      // (not removed) for backward compatibility.
      result(rpid.getCurrentTek().hexString)

    case "getPermissionStatus":
      result(permissionStatusPayload())

    case "requestPermissions":
      requestPermissions { payload in
        result(payload)
      }

    case "openAppSettings":
      openAppSettings()
      result(nil)

    case "startScan":
      let args = (call.arguments as? [String: Any]) ?? [:]
      allowDuplicates = (args["allowDuplicates"] as? Bool) ?? true
      startScan()
      result(nil)

    case "stopScan":
      stopScan()
      result(nil)

    case "startAdvertise":
      let args = (call.arguments as? [String: Any]) ?? [:]
      formatVersion = acceptFormatVersion(args["formatVersion"])
      startAdvertise()
      result(nil)

    case "stopAdvertise":
      stopAdvertise()
      result(nil)

    case "startAuto":
      let args = (call.arguments as? [String: Any]) ?? [:]
      if let scan = args["scan"] as? [String: Any] {
        allowDuplicates = (scan["allowDuplicates"] as? Bool) ?? true
      }
      if let adv = args["advertise"] as? [String: Any] {
        formatVersion = acceptFormatVersion(adv["formatVersion"])
      }

      let wasScanning = isScanning
      let wasAdvertising = isAdvertising
      startScan()
      startAdvertise()
      result([
        "scanningStarted": (!wasScanning && isScanning),
        "advertisingStarted": (!wasAdvertising && isAdvertising),
        "issues": [],
      ])

    case "stopAuto":
      stopScan()
      stopAdvertise()
      result(nil)

    case "dispose":
      stopScan()
      stopAdvertise()
      result(nil)

    case "joinEvent":
      guard let args = call.arguments as? [String: Any],
        let eventCode = args["eventCode"] as? String
      else {
        result(FlutterError(code: "INVALID_ARGUMENT", message: "eventCode required", details: nil))
        return
      }
      resetPeerDiscoveryState(reason: "join_event")
      rpid.joinEvent(eventCode)
      rebuildGattServiceIfNeeded()
      emitState(reasonCode: "join_event")
      emitDebug(level: "info", name: "join_event", data: [
        "eventCode": eventCode,
        "myDisplayId": rpid.getCurrentDisplayId(),
      ])
      result(nil)

    case "leaveEvent":
      resetPeerDiscoveryState(reason: "leave_event")
      rpid.leaveEvent()
      rebuildGattServiceIfNeeded()
      emitState(reasonCode: "leave_event")
      emitDebug(level: "info", name: "leave_event", data: nil)
      result(nil)

    default:
      result(FlutterMethodNotImplemented)
    }
  }

  // MARK: - Scan Control

  private func startScan() {
    let manager = ensureCentralManager()
    if isScanning {
      shouldStartScanWhenReady = false
      return
    }
    guard manager.state == .poweredOn else {
      if manager.state == .unknown || manager.state == .resetting {
        shouldStartScanWhenReady = true
        emitDebug(level: "info", name: "scan_waiting_for_powered_on", data: [
          "state": manager.state.rawValue,
        ])
      } else {
        shouldStartScanWhenReady = false
        emitConstraint(code: "bluetooth_not_ready", message: "CentralManager state=\(manager.state.rawValue)")
      }
      return
    }
    shouldStartScanWhenReady = false
    let options: [String: Any] = [CBCentralManagerScanOptionAllowDuplicatesKey: allowDuplicates]
    manager.scanForPeripherals(withServices: [discoveryServiceUUID], options: options)
    isScanning = true
    emitState(reasonCode: "scan_start")
    emitDebug(level: "info", name: "scan_start", data: ["allowDuplicates": allowDuplicates])
  }

  private func stopScan() {
    shouldStartScanWhenReady = false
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
      active.delegate = nil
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
    lastDiscoveryNameById.removeAll()
    knownPeers.removeAll()

    emitDebug(level: "info", name: "peer_cache_reset", data: ["reason": reason])
  }

  // MARK: - Advertise Control

  private func startAdvertise() {
    let manager = ensurePeripheralManager()
    if isAdvertising {
      if manager.state == .poweredOn { ensureGattService() }
      shouldStartAdvertiseWhenReady = false
      return
    }
    guard manager.state == .poweredOn else {
      if manager.state == .unknown || manager.state == .resetting {
        shouldStartAdvertiseWhenReady = true
        emitDebug(level: "info", name: "advertise_waiting_for_powered_on", data: [
          "state": manager.state.rawValue,
        ])
      } else if !shouldStartAdvertiseWhenReady {
        emitConstraint(code: "bluetooth_not_ready", message: "PeripheralManager state=\(manager.state.rawValue)")
      }
      return
    }
    shouldStartAdvertiseWhenReady = false
    ensureGattService()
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

  private func stopAdvertise() {
    shouldStartAdvertiseWhenReady = false
    if !isAdvertising { return }
    peripheralManager?.stopAdvertising()
    isAdvertising = false
    emitState(reasonCode: "advertise_stop")
    emitDebug(level: "info", name: "advertise_stop", data: nil)
  }

  // MARK: - GATT Service Management

  private func ensureGattService() {
    _ = ensurePeripheralManager()
    guard serviceRegistration.needsRegistration else { return }
    buildAndAddGattService()
  }

  private func rebuildGattServiceIfNeeded() {
    guard let manager = peripheralManager, manager.state == .poweredOn else { return }

    manager.removeAllServices()
    serviceRegistration = .idle

    buildAndAddGattService(rebuilding: true)
  }

  private func buildAndAddGattService(rebuilding: Bool = false) {
    guard let manager = peripheralManager else { return }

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

    let svc = CBMutableService(type: discoveryServiceUUID, primary: true)
    svc.characteristics = [rpidCh, displayIdCh, eventCodeHashCh]
    serviceRegistration = .pending(svc, rebuilding: rebuilding)
    manager.add(svc)
  }

  // MARK: - Connection Queue

  private func enqueueConnect(_ peripheral: CBPeripheral) {
    let id = peripheral.identifier
    peripheralsById[id] = peripheral

    let now = Date()
    if isResolutionBackedOff(id, now: now) && boundaryRetryOverrides.remove(id) == nil {
      emitResolutionBackoff(id, now: now)
      return
    }

    if connectQueue.contains(id) || (activePeripheral?.identifier == id) { return }

    if connectQueue.count >= maxConnectQueue {
      emitDebug(level: "warn", name: "connect_queue_full", data: ["max": maxConnectQueue])
      return
    }

    connectQueue.append(id)
    pumpConnectQueue()
  }

  private func pumpConnectQueue() {
    if maxConcurrentConnections <= 0 { return }
    if activePeripheral != nil { return }
    guard let manager = centralManager else { return }

    while !connectQueue.isEmpty {
      let now = Date()
      let next = BarnardV2Policy.nextConnection(
        in: &connectQueue, now: now, cooldown: cooldownPerPeerSeconds
      ) { lastConnectAttemptAt[$0] }
      guard let nextId = next.peer else {
        if let wait = next.wait { scheduleConnectQueuePump(after: wait) }
        return
      }
      guard let p = peripheralsById[nextId] else { continue }
      activePeripheral = p
      activeDidConnect = false
      lastConnectAttemptAt[nextId] = now

      peripheralReadValues[nextId] = PeripheralGattValues()
      b004ReadRetries[nextId] = 0

      p.delegate = self
      manager.connect(p, options: nil)
      emitDebug(level: "trace", name: "connect_attempt", data: ["id": nextId.uuidString])
      armConnectWatchdog(for: nextId)
      return
    }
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
      if self.peripheralReadValues[id]?.rpid != nil {
        self.emitDebug(level: "warn", name: "gatt_b003_read_failed", data: ["id": id.uuidString, "reason": "timeout"])
        self.completeGattExchange(for: pinned)
      } else {
        if self.peripheralReadValues[id] != nil {
          self.markGattResolutionFailed(
            id,
            reason: "gatt_exchange_timeout",
            recoverable: true,
            extra: ["seconds": self.connectTimeoutSeconds]
          )
        }
        self.finishConnection(pinned)
      }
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

  private func isResolutionBackedOff(_ id: UUID, now: Date) -> Bool {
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

    // Step 1: EventCodeHash. B004 gates B002/B003 exchange.
    guard let eventCodeHashCh = charMap[eventCodeHashCharacteristicUUID] else {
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
      finishConnection(peripheral)
      return
    }
    peripheralReadValues[id]?.rpidReadStartedAt = Date()
    peripheral.readValue(for: rpidCh)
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
        retryAfterRpidBoundaryCrossing(peripheral)
        return
      }
      let detectedDisplayId = values.detectedDisplayId?.hexString
      if BarnardV2Policy.isSupportedRpid(rpidData) {
        emitDetection(
          timestamp: completedAt,
          rssi: rssi,
          payload: rpidData,
          detectedDisplayId: detectedDisplayId,
          debugLocalName: lastDiscoveryNameById[id]
        )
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

    finishConnection(peripheral)
  }

  private func nextGattService(_ id: UUID, services: [CBService]? = nil) -> CBService? {
    guard var values = peripheralReadValues[id] else { return nil }
    if let services {
      let matching = services.lazy.filter { $0.uuid == self.discoveryServiceUUID }
      values.remainingServices = ArraySlice(matching.prefix(4))
    }
    guard let service = values.remainingServices.popFirst() else { return nil }
    peripheralReadValues[id] = PeripheralGattValues(
      remainingServices: values.remainingServices,
      resolved: values.resolved
    )
    peripheralCharacteristics.removeValue(forKey: id)
    b004ReadRetries[id] = 0
    return service
  }

  private func discoverCharacteristics(_ peripheral: CBPeripheral, service svc: CBService) {
    peripheral.discoverCharacteristics(
      [rpidCharacteristicUUID, displayIdCharacteristicUUID, eventCodeHashCharacteristicUUID],
      for: svc
    )
  }

  private func finishConnection(_ peripheral: CBPeripheral) {
    let id = peripheral.identifier
    if peripheral.state == .connected, let service = nextGattService(id) {
      armConnectWatchdog(for: id)
      discoverCharacteristics(peripheral, service: service)
      return
    }
    peripheralCharacteristics.removeValue(forKey: id)
    peripheralReadValues.removeValue(forKey: id)
    b004ReadRetries.removeValue(forKey: id)
    lastDiscoveryNameById.removeValue(forKey: id)
    centralManager?.cancelPeripheralConnection(peripheral)
  }

  private func retryAfterRpidBoundaryCrossing(_ peripheral: CBPeripheral) {
    let id = peripheral.identifier
    lastConnectAttemptAt.removeValue(forKey: id)
    pendingBoundaryRetryPeripherals[id] = peripheral
    finishConnection(peripheral)
  }

  private func schedulePendingBoundaryRetry(for id: UUID) {
    guard let peripheral = pendingBoundaryRetryPeripherals.removeValue(forKey: id) else { return }
    let generation = discoveryGeneration
    DispatchQueue.main.asyncAfter(deadline: .now() + rpidBoundaryRetryDelaySeconds) { [weak self, weak peripheral] in
      guard let self = self, let peripheral = peripheral else { return }
      if self.isScanning, generation == self.discoveryGeneration {
        self.enqueueConnect(peripheral)
      }
    }
  }

  // MARK: - Event Emission

  private func emitState(reasonCode: String?) {
    eventSink?([
      "type": "state",
      "timestamp": iso8601.string(from: Date()),
      "state": [
        "isScanning": isScanning,
        "isAdvertising": isAdvertising,
        "eventCode": rpid.eventCode as Any,
        "eninMode": eninModeName(),
        "eninSeconds": eninSeconds,
        "beaconChain": beaconChainDict(),
      ],
      "reasonCode": reasonCode as Any,
    ])
  }

  private func emitConstraint(code: String, message: String?) {
    eventSink?([
      "type": "constraint",
      "timestamp": iso8601.string(from: Date()),
      "code": code,
      "message": message as Any,
      "requiredAction": NSNull(),
    ])
  }

  private func emitError(code: String, message: String, recoverable: Bool? = nil) {
    eventSink?([
      "type": "error",
      "timestamp": iso8601.string(from: Date()),
      "code": code,
      "message": message,
      "recoverable": recoverable as Any,
    ])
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

    var event: [String: Any] = [
      "type": "detection",
      "timestamp": iso8601.string(from: timestamp),
      "transport": "ble",
      "formatVersion": version,
      "rpid": payload.hexString,
      "reporterRpid": reporterPayload.hexString,
      "detectedDisplayId": detectedDisplayId as Any,
      "enin": enin,
      "rssi": rssi,
      "rssiSummary": NSNull(),
      "payloadRaw": payload.hexString,
    ]

    #if DEBUG
    if let name = debugLocalName {
      event["debugLocalName"] = name
    }
    #endif

    eventSink?(event)
  }

  private func emitRssiUpdate(peripheralId: UUID, rssi: Int, timestamp: Date) {
    guard isUsableRssi(rssi) else { return }
    guard let peer = knownPeers[peripheralId] else { return }

    // Atomic reporter snapshot (same contract as DetectionEvent).
    let reporterPayload = currentPayload(now: timestamp)
    let enin = Int(currentEnin(timestamp))

    var event: [String: Any] = [
      "type": "rssi_update",
      "timestamp": iso8601.string(from: timestamp),
      "rpid": peer.rpid.hexString,
      "reporterRpid": reporterPayload.hexString,
      "enin": enin,
      "rssi": rssi,
    ]

    if let detectedId = peer.detectedDisplayId {
      event["detectedDisplayId"] = detectedId
    }
    if let name = peer.debugLocalName {
      event["debugLocalName"] = name
    }

    eventSink?(event)
  }

  private func emitDebug(level: String, name: String, data: [String: Any]?) {
    debugEventSink?([
      "type": "debug",
      "timestamp": iso8601.string(from: Date()),
      "level": level,
      "name": name,
      "data": data as Any,
    ])
  }

  /// Accept a caller-provided formatVersion. v2 only ships format 1, so
  /// clamp to 1 and emit a debug warning when callers request an
  /// unsupported value — advertising format 2+ would otherwise make the
  /// device silently undiscoverable to all v2 peers.
  private func acceptFormatVersion(_ raw: Any?) -> UInt8 {
    guard let v = raw as? Int else { return 1 }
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
    default:
      return uuid.uuidString
    }
  }

  private func respondRead(
    _ peripheral: CBPeripheralManager,
    request: CBATTRequest,
    value: Data,
    debugName: String,
    debugData: [String: Any] = [:]
  ) {
    guard request.offset <= value.count else {
      peripheral.respond(to: request, withResult: .invalidOffset)
      emitDebug(level: "warn", name: "\(debugName)_invalid_offset", data: [
        "offset": request.offset,
        "bytes": value.count,
      ])
      return
    }
    request.value = value.subdata(in: request.offset..<value.count)
    peripheral.respond(to: request, withResult: .success)
    var data = debugData
    data["bytes"] = value.count
    data["offset"] = request.offset
    emitDebug(level: "trace", name: debugName, data: data)
  }

  private func isUsableRssi(_ rssi: Int) -> Bool {
    // CoreBluetooth uses 127 when RSSI is unavailable. Do not surface it as a
    // real dBm value because downstream timelines and aggregations treat RSSI
    // numerically.
    rssi != unavailableRssi
  }
}

// MARK: - CBCentralManagerDelegate

extension BarnardBleController: CBCentralManagerDelegate {
  func centralManagerDidUpdateState(_ central: CBCentralManager) {
    resolvePendingPermissionCompletionsIfPossible()
    emitDebug(level: "info", name: "central_state", data: ["state": central.state.rawValue])
    if central.state == .poweredOn, shouldStartScanWhenReady {
      startScan()
    } else if central.state != .poweredOn, isScanning {
      stopScan()
    }
  }

  func centralManager(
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

    emitDebug(level: "trace", name: "ble_discovery_result", data: [
      "id": peripheral.identifier.uuidString,
      "rssi": rssi,
      "name": (advertisementData[CBAdvertisementDataLocalNameKey] as? String) as Any,
    ])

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

  func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
    guard activePeripheral === peripheral, peripheral.state == .connected else {
      emitDebug(level: "trace", name: "stale_connect_ignored", data: [
        "id": peripheral.identifier.uuidString,
      ])
      return
    }
    emitDebug(level: "trace", name: "connected", data: ["id": peripheral.identifier.uuidString])
    activeDidConnect = true
    peripheral.discoverServices([discoveryServiceUUID])
  }

  func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
    cancelledConnections.remove(peripheral)
    guard activePeripheral === peripheral, peripheral.state == .disconnected else {
      emitDebug(level: "trace", name: "stale_connect_failed_ignored", data: [
        "id": peripheral.identifier.uuidString,
      ])
      return
    }
    cancelConnectWatchdog()
    emitError(code: "connect_failed", message: error?.localizedDescription ?? "unknown", recoverable: true)
    let id = peripheral.identifier
    markGattResolutionFailed(
      id,
      reason: "connect_failed",
      recoverable: true,
      extra: ["error": error?.localizedDescription ?? "unknown"]
    )
    peripheralCharacteristics.removeValue(forKey: id)
    peripheralReadValues.removeValue(forKey: id)
    activePeripheral = nil
    pumpConnectQueue()
  }

  func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
    // CoreBluetooth can reuse the same object while a cancelled connection is winding down.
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
    // finishConnection clears the read state before an intentional disconnect.
    if peripheralReadValues[id]?.rpid != nil {
      completeGattExchange(for: peripheral)
    } else if peripheralReadValues[id] != nil {
      markGattResolutionFailed(id, reason: "disconnected", recoverable: true)
    }
    b004ReadRetries.removeValue(forKey: id)
    peripheralCharacteristics.removeValue(forKey: id)
    peripheralReadValues.removeValue(forKey: id)
    activePeripheral = nil
    schedulePendingBoundaryRetry(for: id)
    pumpConnectQueue()
  }
}

// MARK: - CBPeripheralDelegate

extension BarnardBleController: CBPeripheralDelegate {
  func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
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

  func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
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

  func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
    let id = peripheral.identifier
    guard activePeripheral === peripheral, activeDidConnect, peripheralReadValues[id] != nil,
          peripheralCharacteristics[id]?[characteristic.uuid] === characteristic else { return }
    if characteristic.uuid == displayIdCharacteristicUUID, peripheralReadValues[id]?.rpid == nil { return }

    // Distinguish B003 read failure (still emit detection with null) from
    // B002 read failure (drop the detection — no RPID, nothing to emit).
    if let error = error {
      if characteristic.uuid == displayIdCharacteristicUUID {
        emitDebug(level: "warn", name: "gatt_b003_read_failed", data: [
          "id": id.uuidString,
          "error": error.localizedDescription,
        ])
        peripheralReadValues[id]?.detectedDisplayId = nil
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
    case eventCodeHashCharacteristicUUID:
      peripheralReadValues[id]?.eventCodeHash = value
      let matches = eventCodeHashMatches(value)
      emitDebug(level: "trace", name: "gatt_read_event_code_hash", data: [
        "id": id.uuidString,
        "bytes": value.count,
        "isEmpty": value.isEmpty,
        "matches": matches,
      ])
      guard matches else {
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
        finishConnection(peripheral)
        return
      }
      readRpidCharacteristic(for: peripheral)

    case rpidCharacteristicUUID:
      peripheralReadValues[id]?.rpid = value
      peripheralReadValues[id]?.rpidReadCompletedAt = Date()
      emitDebug(level: "trace", name: "gatt_read_rpid", data: [
        "id": id.uuidString,
        "bytes": value.count,
      ])
      readDisplayIdCharacteristic(for: peripheral)

    case displayIdCharacteristicUUID:
      if value.count == 4 {
        peripheralReadValues[id]?.detectedDisplayId = value
        emitDebug(level: "trace", name: "gatt_read_display_id", data: [
          "id": id.uuidString,
          "displayId": value.hexString,
        ])
      } else {
        emitDebug(level: "warn", name: "gatt_b003_invalid_length", data: [
          "id": id.uuidString,
          "length": value.count,
        ])
        peripheralReadValues[id]?.detectedDisplayId = nil
      }
      completeGattExchange(for: peripheral)

    default:
      break
    }
  }
}

// MARK: - CBPeripheralManagerDelegate

extension BarnardBleController: CBPeripheralManagerDelegate {
  func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
    // CoreBluetooth clears its service database below poweredOff. At poweredOff it only pauses.
    if peripheral.state.rawValue < CBManagerState.poweredOff.rawValue {
      serviceRegistration = .idle
    }
    resolvePendingPermissionCompletionsIfPossible()
    emitDebug(level: "info", name: "peripheral_state", data: ["state": peripheral.state.rawValue])
    if peripheral.state == .poweredOn, shouldStartAdvertiseWhenReady {
      startAdvertise()
    } else if peripheral.state != .poweredOn, isAdvertising {
      stopAdvertise()
    } else if shouldStartAdvertiseWhenReady, peripheral.state != .unknown, peripheral.state != .resetting {
      emitConstraint(code: "bluetooth_not_ready", message: "PeripheralManager state=\(peripheral.state.rawValue)")
    }
  }

  func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
    guard case .pending(_, let rebuilding) = serviceRegistration,
          serviceRegistration.complete(service, success: error == nil) else { return }
    if let error = error {
      emitError(code: "gatt_service_add_failed", message: error.localizedDescription, recoverable: false)
      return
    }
    emitDebug(level: "info", name: "gatt_service_added", data: [
      "characteristics": ["RPID", "displayId", "EventCodeHash"],
    ])
    if rebuilding {
      emitDebug(level: "info", name: "gatt_service_rebuilt", data: nil)
    }
  }

  func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
    if isAdvertising, let error = error {
      emitError(code: "advertise_failed", message: error.localizedDescription, recoverable: true)
      isAdvertising = false
      emitState(reasonCode: "advertise_failed")
    }
  }

  func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveRead request: CBATTRequest) {
    switch request.characteristic.uuid {
    case rpidCharacteristicUUID:
      let payload = currentPayload(now: Date())
      respondRead(
        peripheral,
        request: request,
        value: payload,
        debugName: "gatt_respond_rpid",
        debugData: ["formatVersion": Int(formatVersion)]
      )

    case displayIdCharacteristicUUID:
      guard shouldServeGattDisplayId() else {
        peripheral.respond(to: request, withResult: .readNotPermitted)
        emitDebug(level: "trace", name: "gatt_reject_display_id_read", data: [
          "reason": "not_joined_to_event",
        ])
        return
      }

      // v2: event-scoped B003 serves 4-byte SHA256(TEK)[0:4]. Read-only.
      let displayId = BarnardCrypto.displayId4(from: rpid.getCurrentTek())
      respondRead(
        peripheral,
        request: request,
        value: displayId,
        debugName: "gatt_respond_display_id"
      )

    case eventCodeHashCharacteristicUUID:
      let hash = rpid.getEventCodeHash()
      respondRead(
        peripheral,
        request: request,
        value: hash,
        debugName: "gatt_respond_event_code_hash",
        debugData: ["isEmpty": hash.isEmpty]
      )

    default:
      peripheral.respond(to: request, withResult: .attributeNotFound)
    }
  }

  // v2 has no writable characteristics. Reject any write attempt.
  func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
    for request in requests {
      peripheral.respond(to: request, withResult: .writeNotPermitted)
    }
    emitDebug(level: "warn", name: "gatt_write_rejected", data: [
      "count": requests.count,
    ])
  }
}
