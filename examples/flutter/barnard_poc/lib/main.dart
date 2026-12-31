import "dart:async";
import "dart:convert";
import "dart:io";
import "dart:typed_data";

import "package:barnard/barnard.dart";
import "package:barnard/barnard_ble.dart";
import "package:flutter/material.dart";
import "package:flutter/services.dart" show Clipboard, ClipboardData;

void main() => runApp(const MyApp());

const Key barnardPermissionStripKey = ValueKey<String>(
  "barnard_permission_strip",
);
const Key barnardAllowBluetoothButtonKey = ValueKey<String>(
  "barnard_allow_bluetooth_button",
);
const Key barnardStartAutoButtonKey = ValueKey<String>(
  "barnard_start_auto_button",
);
const Key barnardControlMenuButtonKey = ValueKey<String>(
  "barnard_control_menu_button",
);

bool shouldJoinEventForInput(String? currentEventCode, String input) {
  final String code = input.trim();
  return code.isNotEmpty && currentEventCode != code;
}

enum ScanResolutionState { awaitingGatt, retrying, resolved, failed, rejected }

ScanResolutionState scanResolutionFromDebugName(String name) {
  switch (name) {
    case "gatt_read_display_id":
      return ScanResolutionState.resolved;
    case "gatt_b004_mismatch":
      return ScanResolutionState.rejected;
    case "gatt_resolution_failed":
    case "connect_timeout":
      return ScanResolutionState.failed;
    default:
      return ScanResolutionState.awaitingGatt;
  }
}

ScanResolutionState scanResolutionForDebugEvent(
  String name,
  Map<String, Object?>? data,
) {
  final ScanResolutionState state = scanResolutionFromDebugName(name);
  if (state == ScanResolutionState.failed && data?["recoverable"] == true) {
    return ScanResolutionState.retrying;
  }
  return state;
}

bool isDebugPeerLocalName(String? name) =>
    name != null && RegExp(r"^BND-[0-9A-F]{4}$").hasMatch(name);

bool shouldRefreshPermissionsForLifecycle(AppLifecycleState state) {
  return state == AppLifecycleState.resumed;
}

/// Whether Barnard reports the device as capable of BLE Scan + Advertise
/// right now. Combines authorization state with hardware capability flags so
/// the UI does not enable Start on iOS Simulator / Android Emulator / BLE-less
/// devices, where authorization can be granted but Scan / Advertise are not
/// actually available. See issue #57.
bool canStartBleFromStatus(BarnardPermissionStatus? status) {
  if (status == null) return false;
  return status.allGranted && status.canScan && status.canAdvertise;
}

bool canStartScanFromStatus(BarnardPermissionStatus? status) {
  if (status == null) return false;
  return status.allGranted && status.canScan;
}

bool canStartAdvertiseFromStatus(BarnardPermissionStatus? status) {
  if (status == null) return false;
  return status.allGranted && status.canAdvertise;
}

/// High-level UI state for the BLE permission strip. Captures the three cases
/// the host app must distinguish:
/// * permission missing / blocked,
/// * permission granted but device lacks BLE capability (simulator / emulator
///   / BLE-less hardware),
/// * permission granted and device is capable.
enum BlePermissionStripState { checking, missing, blocked, unsupported, ready }

BlePermissionStripState blePermissionStripStateFor(
  BarnardPermissionStatus? status,
) {
  if (status == null) return BlePermissionStripState.checking;
  if (status.hasBlockedPermissions) return BlePermissionStripState.blocked;
  if (!status.allGranted) return BlePermissionStripState.missing;
  if (!status.canScan || !status.canAdvertise) {
    return BlePermissionStripState.unsupported;
  }
  return BlePermissionStripState.ready;
}

String blePermissionStripLabel(BarnardPermissionStatus? status) {
  switch (blePermissionStripStateFor(status)) {
    case BlePermissionStripState.checking:
      return "Bluetooth: Checking";
    case BlePermissionStripState.blocked:
      return "Bluetooth: Open Settings";
    case BlePermissionStripState.missing:
      final String missing = status!.missingPermissions.join(", ");
      if (missing.isEmpty) return "Bluetooth: Not allowed";
      return "Bluetooth: ${missing.replaceAll("ios.bluetooth", "Not determined")}";
    case BlePermissionStripState.unsupported:
      return "Bluetooth: Not available on this device";
    case BlePermissionStripState.ready:
      return "Bluetooth: Allowed";
  }
}

class MyApp extends StatefulWidget {
  const MyApp({super.key});

  @override
  State<MyApp> createState() => _MyAppState();
}

class _MyAppState extends State<MyApp> with WidgetsBindingObserver {
  final GlobalKey<ScaffoldMessengerState> _messengerKey =
      GlobalKey<ScaffoldMessengerState>();
  BarnardBleClient? _client;
  StreamSubscription<BarnardEvent>? _eventsSub;
  StreamSubscription<BarnardDebugEvent>? _debugSub;

  final TextEditingController _eventCodeController = TextEditingController(
    text: "BND",
  );

  BarnardState _state = BarnardState.idle;
  BarnardPermissionStatus? _permissionStatus;
  final List<BarnardEvent> _events = <BarnardEvent>[];
  final List<BarnardDebugEvent> _debugEvents = <BarnardDebugEvent>[];
  final Map<String, _SeenEntry> _seenById = <String, _SeenEntry>{};
  final _SelfAdvertiseInfo _selfInfo = _SelfAdvertiseInfo();

  bool _busy = false;
  bool _eventsOnlyDetections = false;
  bool _eventsOnlyIssues = false;
  bool _debugOnlyIssues = false;
  bool _debugHideTrace = true;
  String _debugQuery = "";
  Timer? _uiTicker;

  // Monotonic counters. These are "ever-seen" totals and are independent of
  // the 200-entry ring buffer above, so they do not shrink when old
  // DetectionEvents get evicted by high-rate RssiUpdateEvents.
  int _totalEvents = 0;
  int _totalDetections = 0;
  int _totalRssiUpdates = 0;
  int _totalIssues = 0;
  int _totalDebug = 0;
  int _totalDebugIssues = 0;

  // Timeline samples for the fourth tab. Keyed by rpid (17-byte wire form).
  final Map<String, _PeerTrack> _tracks = <String, _PeerTrack>{};
  // Scan-only observations (BLE scan hits not yet resolved to rpid via GATT).
  // Keyed by peripheral id/address (the `id` field of ble_discovery_result
  // debug events). Populated when v2 central sees a peripheral advertise the
  // Barnard service UUID but the follow-up GATT read has not completed.
  final Map<String, _PeerTrack> _scanOnlyTracks = <String, _PeerTrack>{};
  final _SmokeLog _smokeLog = _SmokeLog();

  // Peripheral ids (iOS CBPeripheral.identifier / Android MAC) that have
  // already completed v2 GATT. Further `ble_discovery_result` events for
  // these peers should not add to _scanOnlyTracks — otherwise the UI double-
  // counts each peer as both "GATT-resolved" and "scan only · awaiting
  // GATT" which is misleading. Populated from `gatt_read_display_id` debug
  // events (the last read in the v2 GATT exchange).
  final Set<String> _gattResolvedPeerIds = <String>{};

  static const Duration _staleAfter = Duration(seconds: 15);
  static const String _serviceUuid = "0000B001-0000-1000-8000-00805F9B34FB";
  static const String _localName = "BNRD";

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _init();
    _uiTicker = Timer.periodic(const Duration(seconds: 1), (_) {
      if (!mounted) return;
      setState(() {});
    });
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _eventsSub?.cancel();
    _debugSub?.cancel();
    _client?.dispose();
    _eventCodeController.dispose();
    _uiTicker?.cancel();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (!shouldRefreshPermissionsForLifecycle(state)) return;
    unawaited(_refreshPermissions());
  }

  Future<void> _init() async {
    await _smokeLog.reset();
    if (!mounted) return;
    final BarnardBleClient client = await BarnardBleClient.create();
    if (!mounted) {
      await client.dispose();
      return;
    }
    final BarnardPermissionStatus permissionStatus;
    try {
      permissionStatus = await client.getPermissionStatus();
    } catch (_) {
      await client.dispose();
      rethrow;
    }
    if (!mounted) {
      await client.dispose();
      return;
    }

    _eventsSub = client.events.listen((BarnardEvent e) {
      unawaited(_smokeLog.write(_formatEventForSmokeLog(e)));
      if (!mounted) return;
      setState(() {
        _events.add(e);
        if (_events.length > 200) _events.removeRange(0, _events.length - 200);
        _totalEvents += 1;
        if (e is StateEvent) _state = e.state;
        if (e is DetectionEvent) {
          _totalDetections += 1;
          _updateSeen(e);
          _pushTrackSample(
            e.rpid,
            e.timestamp,
            e.rssi,
            _TrackKind.detection,
            detectedDisplayId: e.detectedDisplayId,
            debugLocalName: e.debugLocalName,
          );
        }
        if (e is RssiUpdateEvent) {
          _totalRssiUpdates += 1;
          _pushTrackSample(
            e.rpid,
            e.timestamp,
            e.rssi,
            _TrackKind.rssiUpdate,
            detectedDisplayId: e.detectedDisplayId,
            debugLocalName: e.debugLocalName,
          );
        }
        if (e is ConstraintEvent || e is ErrorEvent) {
          _totalIssues += 1;
        }
      });
    });
    _debugSub = client.debugEvents.listen((BarnardDebugEvent e) {
      unawaited(_smokeLog.write(_formatDebugForSmokeLog(e)));
      if (!mounted) return;
      // Surface every debug event to stdout so `flutter run` CLI sessions
      // (e.g. three concurrent tmux panes across iPhone/iPad/Pixel) can be
      // tailed for cross-device diagnostics. Format is `[BND-DBG] level
      // name data` — grep-friendly.
      debugPrint(
        "[BND-DBG] ${e.level.name} ${e.name}"
        "${e.data == null ? '' : ' ${e.data}'}",
      );
      setState(() {
        _debugEvents.add(e);
        if (_debugEvents.length > 200) {
          _debugEvents.removeRange(0, _debugEvents.length - 200);
        }
        _totalDebug += 1;
        if (e.level == DebugLevel.warn || e.level == DebugLevel.error) {
          _totalDebugIssues += 1;
        }
        _updateSelfInfo(e);
        if (e.name == "peer_cache_reset") {
          _gattResolvedPeerIds.clear();
          _scanOnlyTracks.clear();
        }
        final ScanResolutionState resolution = scanResolutionForDebugEvent(
          e.name,
          e.data,
        );
        if (resolution == ScanResolutionState.resolved) {
          final String? peerId = _peerIdFromDebug(e);
          if (peerId != null) {
            _gattResolvedPeerIds.add(peerId);
            _scanOnlyTracks.remove(peerId);
          }
        } else if (resolution == ScanResolutionState.retrying ||
            resolution == ScanResolutionState.failed ||
            resolution == ScanResolutionState.rejected) {
          _markScanResolution(e, resolution);
        } else if (e.name == "ble_discovery_result") {
          _pushScanOnlySample(e);
        }
      });
    });

    setState(() {
      _client = client;
      _state = client.state;
      _permissionStatus = permissionStatus;
      if (client.currentEventCode != null &&
          client.currentEventCode!.isNotEmpty) {
        _eventCodeController.text = client.currentEventCode!;
      }
    });
  }

  Future<void> _refreshPermissions() async {
    final BarnardBleClient? client = _client;
    if (client == null) return;
    final BarnardPermissionStatus status = await client.getPermissionStatus();
    if (!mounted) return;
    setState(() => _permissionStatus = status);
  }

  Future<bool> _ensurePermissionsForStart(
    BarnardBleClient client,
    bool Function(BarnardPermissionStatus?) canStart,
  ) async {
    BarnardPermissionStatus status = await client.getPermissionStatus();
    if (mounted) setState(() => _permissionStatus = status);

    if (!status.allGranted) {
      if (status.hasBlockedPermissions) {
        _showMessage("Enable Nearby devices in app settings");
        return false;
      }
      status = await client.requestPermissions();
      if (mounted) setState(() => _permissionStatus = status);
      if (status.hasBlockedPermissions) {
        _showMessage("Enable Nearby devices in app settings");
        return false;
      }
      if (!status.allGranted) {
        _showMessage("Bluetooth permission is required");
        return false;
      }
    }

    if (!canStart(status)) {
      _showMessage("BLE Scan / Advertise is not available on this device");
      return false;
    }
    return true;
  }

  Future<void> _requestPermissionsNow() => _run((c) async {
    final BarnardPermissionStatus status = await c.getPermissionStatus();
    if (mounted) setState(() => _permissionStatus = status);
    if (status.hasBlockedPermissions) {
      await c.openAppSettings();
      return;
    }

    final BarnardPermissionStatus requested = await c.requestPermissions();
    if (mounted) setState(() => _permissionStatus = requested);
    if (requested.hasBlockedPermissions) {
      _showMessage("Enable Nearby devices in app settings");
      return;
    }
    if (!requested.allGranted) {
      _showMessage("Bluetooth permission is required");
      return;
    }
    if (!canStartBleFromStatus(requested)) {
      _showMessage("BLE Scan / Advertise is not available on this device");
    }
  });

  String _formatEventForSmokeLog(BarnardEvent e) {
    if (e is DetectionEvent) {
      return jsonEncode(<String, Object?>{
        "kind": "event",
        "type": "detection",
        "timestamp": e.timestamp.toIso8601String(),
        "rpid": bytesToHex(e.rpid),
        "reporterRpid": bytesToHex(e.reporterRpid),
        "detectedDisplayId": e.detectedDisplayId,
        "enin": e.enin,
        "rssi": e.rssi,
        "debugLocalName": e.debugLocalName,
      });
    }
    if (e is RssiUpdateEvent) {
      return jsonEncode(<String, Object?>{
        "kind": "event",
        "type": "rssi_update",
        "timestamp": e.timestamp.toIso8601String(),
        "rpid": bytesToHex(e.rpid),
        "reporterRpid": bytesToHex(e.reporterRpid),
        "detectedDisplayId": e.detectedDisplayId,
        "enin": e.enin,
        "rssi": e.rssi,
      });
    }
    if (e is StateEvent) {
      return jsonEncode(<String, Object?>{
        "kind": "event",
        "type": "state",
        "timestamp": e.timestamp.toIso8601String(),
        "state": e.state.toString(),
        "reasonCode": e.reasonCode,
      });
    }
    if (e is ConstraintEvent) {
      return jsonEncode(<String, Object?>{
        "kind": "event",
        "type": "constraint",
        "timestamp": e.timestamp.toIso8601String(),
        "code": e.code,
        "message": e.message,
        "requiredAction": e.requiredAction,
      });
    }
    if (e is ErrorEvent) {
      return jsonEncode(<String, Object?>{
        "kind": "event",
        "type": "error",
        "timestamp": e.timestamp.toIso8601String(),
        "code": e.code,
        "message": e.message,
        "recoverable": e.recoverable,
      });
    }
    return jsonEncode(<String, Object?>{
      "kind": "event",
      "type": e.runtimeType.toString(),
      "timestamp": e.timestamp.toIso8601String(),
    });
  }

  String _formatDebugForSmokeLog(BarnardDebugEvent e) {
    return jsonEncode(<String, Object?>{
      "kind": "debug",
      "timestamp": e.timestamp.toIso8601String(),
      "level": e.level.name,
      "name": e.name,
      "data": e.data,
    });
  }

  Future<void> _run(
    Future<void> Function(BarnardBleClient client) action,
  ) async {
    final BarnardBleClient? client = _client;
    if (client == null) return;
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await action(client);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _ensureEventJoined(BarnardBleClient client) async {
    final String code = _eventCodeController.text.trim();
    if (!shouldJoinEventForInput(client.currentEventCode, code)) return;
    await client.joinEvent(code);
  }

  Future<void> _toggleScan() => _run((c) async {
    if (_state.isScanning) {
      await c.stopScan();
    } else {
      if (!await _ensurePermissionsForStart(c, canStartScanFromStatus)) return;
      await _ensureEventJoined(c);
      await c.startScan(const ScanConfig(allowDuplicates: true));
    }
  });

  Future<void> _toggleAdvertise() => _run((c) async {
    if (_state.isAdvertising) {
      await c.stopAdvertise();
    } else {
      if (!await _ensurePermissionsForStart(c, canStartAdvertiseFromStatus)) {
        return;
      }
      await _ensureEventJoined(c);
      await c.startAdvertise(const AdvertiseConfig());
    }
  });

  Future<void> _toggleAuto() => _run((c) async {
    if (_state.isScanning || _state.isAdvertising) {
      await c.stopAuto();
    } else {
      if (!await _ensurePermissionsForStart(c, canStartBleFromStatus)) return;
      await _ensureEventJoined(c);
      await c.startAuto(const AutoConfig());
    }
  });

  Future<void> _exportTek() async {
    final BarnardBleClient? client = _client;
    if (client == null) return;
    try {
      final Uint8List tek = await client.exportCurrentTek();
      final String hex = bytesToHex(tek);
      _messengerKey.currentState?.showSnackBar(
        SnackBar(
          content: Text(
            "TEK (hex): $hex",
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
          ),
          duration: const Duration(seconds: 8),
          action: SnackBarAction(
            label: "Copy",
            onPressed: () async {
              await _copyToClipboard(hex);
            },
          ),
        ),
      );
    } catch (e, stack) {
      debugPrint("exportCurrentTek failed: $e\n$stack");
      _messengerKey.currentState?.showSnackBar(
        SnackBar(content: Text("exportCurrentTek failed: $e")),
      );
    }
  }

  Future<void> _copyToClipboard(String value) async {
    await Clipboard.setData(ClipboardData(text: value));
    _messengerKey.currentState?.showSnackBar(
      const SnackBar(content: Text("TEK copied to clipboard")),
    );
  }

  void _showMessage(String message) {
    _messengerKey.currentState?.showSnackBar(
      SnackBar(content: Text(message), duration: const Duration(seconds: 2)),
    );
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      scaffoldMessengerKey: _messengerKey,
      theme: ThemeData(
        useMaterial3: true,
        colorSchemeSeed: Colors.deepPurple,
        visualDensity: VisualDensity.compact,
      ),
      home: DefaultTabController(
        length: 4,
        child: Scaffold(
          appBar: AppBar(
            title: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: Platform.isIOS || Platform.isMacOS
                  ? CrossAxisAlignment.center
                  : CrossAxisAlignment.start,
              children: <Widget>[
                const Text("barnard"),
                Text(
                  "v2 protocol · B003 = SHA256(TEK)[0:4]",
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w400,
                    color: Theme.of(
                      context,
                    ).colorScheme.onSurfaceVariant.withValues(alpha: 0.8),
                  ),
                ),
              ],
            ),
            bottom: const TabBar(
              isScrollable: true,
              tabs: <Widget>[
                Tab(icon: Icon(Icons.timeline), text: "Timeline"),
                Tab(icon: Icon(Icons.radar), text: "Events"),
                Tab(icon: Icon(Icons.bug_report), text: "Debug"),
                Tab(icon: Icon(Icons.tune), text: "Diagnostics"),
              ],
            ),
          ),
          body: _client == null
              ? const Center(child: CircularProgressIndicator())
              : Column(
                  children: <Widget>[
                    _IdentityCard(
                      state: _state,
                      myDisplayId: _client!.myDisplayId,
                      enin: _client!.currentEnin,
                      eventCode: _client!.currentEventCode,
                    ),
                    _ControlPanel(
                      eventCodeController: _eventCodeController,
                      state: _state,
                      permissionStatus: _permissionStatus,
                      busy: _busy,
                      onToggleScan: _toggleScan,
                      onToggleAdvertise: _toggleAdvertise,
                      onToggleAuto: _toggleAuto,
                      onExportTek: _exportTek,
                      onRequestPermissions: _requestPermissionsNow,
                    ),
                    const Divider(height: 1),
                    Expanded(
                      child: TabBarView(
                        children: <Widget>[
                          _TimelineTab(
                            tracks: _tracks,
                            scanOnlyTracks: _scanOnlyTracks,
                            totalDetections: _totalDetections,
                            totalRssiUpdates: _totalRssiUpdates,
                            onClear:
                                (_tracks.isEmpty && _scanOnlyTracks.isEmpty)
                                ? null
                                : () => setState(() {
                                    _tracks.clear();
                                    _scanOnlyTracks.clear();
                                  }),
                          ),
                          _EventsTab(
                            events: _events,
                            totalEvents: _totalEvents,
                            totalDetections: _totalDetections,
                            totalRssiUpdates: _totalRssiUpdates,
                            totalIssues: _totalIssues,
                            onlyDetections: _eventsOnlyDetections,
                            onlyIssues: _eventsOnlyIssues,
                            seenById: _seenById,
                            onOnlyDetectionsChanged: (v) =>
                                setState(() => _eventsOnlyDetections = v),
                            onOnlyIssuesChanged: (v) =>
                                setState(() => _eventsOnlyIssues = v),
                            onClear: _events.isEmpty
                                ? null
                                : () => setState(_events.clear),
                          ),
                          _DebugTab(
                            events: _debugEvents,
                            deviceLabel: _selfInfo.localName ?? _localName,
                            myDisplayId: _client?.myDisplayId,
                            currentEnin: _client?.currentEnin,
                            currentEventCode: _client?.currentEventCode,
                            onlyIssues: _debugOnlyIssues,
                            hideTrace: _debugHideTrace,
                            query: _debugQuery,
                            onOnlyIssuesChanged: (v) =>
                                setState(() => _debugOnlyIssues = v),
                            onHideTraceChanged: (v) =>
                                setState(() => _debugHideTrace = v),
                            onQueryChanged: (v) =>
                                setState(() => _debugQuery = v.trim()),
                            onClear: _debugEvents.isEmpty
                                ? null
                                : () => setState(_debugEvents.clear),
                            showMessage: _showMessage,
                          ),
                          _DiagnosticsTab(
                            state: _state,
                            permissionStatus: _permissionStatus,
                            selfInfo: _selfInfo,
                            seen: _seenById.values.toList()
                              ..sort(
                                (a, b) => b.lastSeen.compareTo(a.lastSeen),
                              ),
                            staleAfter: _staleAfter,
                            serviceUuid: _serviceUuid,
                            defaultLocalName: _localName,
                            totalEvents: _totalEvents,
                            totalDetections: _totalDetections,
                            totalRssiUpdates: _totalRssiUpdates,
                            totalDebug: _totalDebug,
                            debugIssues: _totalDebugIssues,
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
        ),
      ),
    );
  }

  // iOS emits CBPeripheral identifier under `id`, Android emits the BLE
  // MAC under `address`. Return whichever is present.
  String? _peerIdFromDebug(BarnardDebugEvent e) {
    final Map<String, Object?>? data = e.data;
    if (data == null) return null;
    return (data["id"] as String?) ?? (data["address"] as String?);
  }

  void _markScanResolution(
    BarnardDebugEvent e,
    ScanResolutionState resolution,
  ) {
    final String? id = _peerIdFromDebug(e);
    if (id == null || _gattResolvedPeerIds.contains(id)) return;
    final _PeerTrack track = _scanOnlyTracks.putIfAbsent(
      id,
      () => _PeerTrack(),
    );
    track.resolutionState = resolution;
    final Map<String, Object?>? data = e.data;
    final String? reason = data?["reason"] as String?;
    track.resolutionReason = reason ?? e.name;
    final int? backoffMs = _asInt(data?["backoffMs"]);
    if (backoffMs != null && backoffMs > 0) {
      track.resolutionUntil = e.timestamp.add(
        Duration(milliseconds: backoffMs),
      );
    }
  }

  void _pushScanOnlySample(BarnardDebugEvent e) {
    final Map<String, Object?>? data = e.data;
    if (data == null) return;
    final String? id = _peerIdFromDebug(e);
    final int? rssi = _asInt(data["rssi"]);
    if (id == null || rssi == null) return;
    if (!isUsableBleRssi(rssi)) return;
    // Skip peers that have already finished v2 GATT — they render in the
    // main `_tracks` map via detection/rssiUpdate samples.
    if (_gattResolvedPeerIds.contains(id)) return;
    final String? name = data["name"] as String?;
    if (isDebugPeerLocalName(name) && _hasResolvedTrackWithLocalName(name!)) {
      _removeScanOnlyTracksWithLocalName(name);
      return;
    }
    final _PeerTrack track = _scanOnlyTracks.putIfAbsent(
      id,
      () => _PeerTrack(),
    );
    if (name != null && name.isNotEmpty) {
      track.localName = name;
    }
    track.samples.add(
      _TrackSample(at: e.timestamp, rssi: rssi, kind: _TrackKind.scanOnly),
    );
    final DateTime cutoff = e.timestamp.subtract(const Duration(minutes: 5));
    while (track.samples.isNotEmpty &&
        track.samples.first.at.isBefore(cutoff)) {
      track.samples.removeAt(0);
    }
    if (_scanOnlyTracks.length > 16) {
      final List<MapEntry<String, _PeerTrack>> entries =
          _scanOnlyTracks.entries.toList(growable: false)..sort((a, b) {
            final DateTime aT = a.value.samples.isEmpty
                ? DateTime.fromMillisecondsSinceEpoch(0)
                : a.value.samples.last.at;
            final DateTime bT = b.value.samples.isEmpty
                ? DateTime.fromMillisecondsSinceEpoch(0)
                : b.value.samples.last.at;
            return aT.compareTo(bT);
          });
      _scanOnlyTracks.remove(entries.first.key);
    }
  }

  void _pushTrackSample(
    Uint8List rpid,
    DateTime at,
    int rssi,
    _TrackKind kind, {
    String? detectedDisplayId,
    String? debugLocalName,
  }) {
    if (!isUsableBleRssi(rssi)) return;
    final String key = base64UrlEncode(rpid);
    final _PeerTrack track = _tracks.putIfAbsent(key, () => _PeerTrack());
    if (detectedDisplayId != null && detectedDisplayId.isNotEmpty) {
      track.detectedDisplayId = detectedDisplayId;
    }
    if (isDebugPeerLocalName(debugLocalName)) {
      track.localName = debugLocalName;
      _removeScanOnlyTracksWithLocalName(debugLocalName!);
    }
    track.samples.add(_TrackSample(at: at, rssi: rssi, kind: kind));
    // Keep only last 5 minutes of samples per peer.
    final DateTime cutoff = at.subtract(const Duration(minutes: 5));
    while (track.samples.isNotEmpty &&
        track.samples.first.at.isBefore(cutoff)) {
      track.samples.removeAt(0);
    }
    if (_tracks.length > 16) {
      // Evict the track with the oldest last sample.
      final List<MapEntry<String, _PeerTrack>> entries =
          _tracks.entries.toList(growable: false)..sort((a, b) {
            final DateTime aT = a.value.samples.isEmpty
                ? DateTime.fromMillisecondsSinceEpoch(0)
                : a.value.samples.last.at;
            final DateTime bT = b.value.samples.isEmpty
                ? DateTime.fromMillisecondsSinceEpoch(0)
                : b.value.samples.last.at;
            return aT.compareTo(bT);
          });
      _tracks.remove(entries.first.key);
    }
  }

  void _removeScanOnlyTracksWithLocalName(String localName) {
    _scanOnlyTracks.removeWhere(
      (_, _PeerTrack track) => track.localName == localName,
    );
  }

  bool _hasResolvedTrackWithLocalName(String localName) {
    return _tracks.values.any(
      (_PeerTrack track) => track.localName == localName,
    );
  }

  void _updateSeen(DetectionEvent e) {
    final String key = base64UrlEncode(e.rpid);
    final _SeenEntry existing = _seenById[key] ?? _SeenEntry();
    existing.lastSeen = e.timestamp;
    existing.lastRssi = e.rssi;
    existing.lastEnin = e.enin;
    if (e.detectedDisplayId != null && e.detectedDisplayId!.isNotEmpty) {
      existing.detectedDisplayId = e.detectedDisplayId;
    }
    if (e.debugLocalName != null && e.debugLocalName!.isNotEmpty) {
      existing.debugLocalName = e.debugLocalName!;
    }
    existing.count += 1;
    _seenById[key] = existing;
    if (_seenById.length > 50) {
      final List<MapEntry<String, _SeenEntry>> entries =
          _seenById.entries.toList(growable: false)
            ..sort((a, b) => a.value.lastSeen.compareTo(b.value.lastSeen));
      final int removeCount = _seenById.length - 50;
      for (int i = 0; i < removeCount; i++) {
        _seenById.remove(entries[i].key);
      }
    }
  }

  void _updateSelfInfo(BarnardDebugEvent e) {
    final Map<String, Object?>? data = e.data;
    if (data == null) return;
    if (e.name == "advertise_start") {
      _selfInfo.formatVersion =
          _asInt(data["formatVersion"]) ?? _selfInfo.formatVersion;
      _selfInfo.serviceUuid =
          data["serviceUuid"] as String? ?? _selfInfo.serviceUuid;
      _selfInfo.localName = data["localName"] as String? ?? _selfInfo.localName;
    } else if (e.name == "gatt_respond_rpid") {
      _selfInfo.formatVersion =
          _asInt(data["formatVersion"]) ?? _selfInfo.formatVersion;
      _selfInfo.lastPayloadAt = e.timestamp;
    } else if (e.name == "advertise_stop") {
      _selfInfo.lastPayloadAt = null;
    }
  }

  int? _asInt(Object? v) {
    if (v is int) return v;
    if (v is num) return v.toInt();
    if (v is String) return int.tryParse(v);
    return null;
  }
}

class _IdentityCard extends StatelessWidget {
  const _IdentityCard({
    required this.state,
    required this.myDisplayId,
    required this.enin,
    required this.eventCode,
  });

  final BarnardState state;
  final String myDisplayId;
  final int enin;
  final String? eventCode;

  @override
  Widget build(BuildContext context) {
    final ColorScheme cs = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
      decoration: BoxDecoration(
        color: cs.surfaceContainerLowest,
        border: Border(bottom: BorderSide(color: cs.outlineVariant)),
      ),
      child: Row(
        children: <Widget>[
          _StateIcon(
            icon: Icons.radar,
            active: state.isScanning,
            tooltip: state.isScanning ? "Scanning" : "Not scanning",
          ),
          const SizedBox(width: 8),
          _StateIcon(
            icon: Icons.cell_tower,
            active: state.isAdvertising,
            tooltip: state.isAdvertising ? "Advertising" : "Not advertising",
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Text(
                  myDisplayId,
                  style: const TextStyle(
                    fontFamily: "Menlo",
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                    letterSpacing: 0.5,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  "enin $enin  ${eventCode == null ? "(no event)" : "event=$eventCode"}",
                  style: TextStyle(color: cs.onSurfaceVariant, fontSize: 12),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _StateIcon extends StatelessWidget {
  const _StateIcon({
    required this.icon,
    required this.active,
    required this.tooltip,
  });

  final IconData icon;
  final bool active;
  final String tooltip;

  @override
  Widget build(BuildContext context) {
    final ColorScheme cs = Theme.of(context).colorScheme;
    return Tooltip(
      message: tooltip,
      child: Container(
        width: 34,
        height: 34,
        decoration: BoxDecoration(
          color: active ? cs.primary : cs.surfaceContainerHighest,
          borderRadius: BorderRadius.circular(10),
        ),
        child: Icon(
          icon,
          size: 18,
          color: active ? cs.onPrimary : cs.onSurfaceVariant,
        ),
      ),
    );
  }
}

class _ControlPanel extends StatelessWidget {
  const _ControlPanel({
    required this.eventCodeController,
    required this.state,
    required this.permissionStatus,
    required this.busy,
    required this.onToggleScan,
    required this.onToggleAdvertise,
    required this.onToggleAuto,
    required this.onExportTek,
    required this.onRequestPermissions,
  });

  final TextEditingController eventCodeController;
  final BarnardState state;
  final BarnardPermissionStatus? permissionStatus;
  final bool busy;
  final VoidCallback onToggleScan;
  final VoidCallback onToggleAdvertise;
  final VoidCallback onToggleAuto;
  final VoidCallback onExportTek;
  final VoidCallback onRequestPermissions;

  @override
  Widget build(BuildContext context) {
    final bool autoRunning = state.isScanning || state.isAdvertising;
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
      child: Column(
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: TextField(
                  controller: eventCodeController,
                  enabled: !autoRunning,
                  decoration: const InputDecoration(
                    labelText: "Event Code",
                    isDense: true,
                    border: OutlineInputBorder(),
                    helperText: "Auto-join on Start",
                    helperMaxLines: 1,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton.tonalIcon(
                onPressed: busy ? null : onExportTek,
                icon: const Icon(Icons.key, size: 18),
                label: const Text("Export TEK"),
              ),
            ],
          ),
          const SizedBox(height: 8),
          _PermissionStrip(
            status: permissionStatus,
            busy: busy,
            onRequestPermissions: onRequestPermissions,
          ),
          const SizedBox(height: 8),
          _PrimaryActionButton(
            state: state,
            busy: busy,
            canStartScan: canStartScanFromStatus(permissionStatus),
            canStartAdvertise: canStartAdvertiseFromStatus(permissionStatus),
            onToggleAuto: onToggleAuto,
            onToggleScan: onToggleScan,
            onToggleAdvertise: onToggleAdvertise,
          ),
        ],
      ),
    );
  }
}

class _PermissionStrip extends StatelessWidget {
  const _PermissionStrip({
    required this.status,
    required this.busy,
    required this.onRequestPermissions,
  });

  final BarnardPermissionStatus? status;
  final bool busy;
  final VoidCallback onRequestPermissions;

  @override
  Widget build(BuildContext context) {
    final ColorScheme cs = Theme.of(context).colorScheme;
    final BlePermissionStripState stripState = blePermissionStripStateFor(
      status,
    );
    final String label = blePermissionStripLabel(status);

    final Color bg;
    final Color fg;
    final IconData icon;
    switch (stripState) {
      case BlePermissionStripState.ready:
        bg = cs.secondaryContainer;
        fg = cs.onSecondaryContainer;
        icon = Icons.bluetooth_connected;
      case BlePermissionStripState.unsupported:
        bg = cs.surfaceContainerHighest;
        fg = cs.onSurfaceVariant;
        icon = Icons.info_outline;
      case BlePermissionStripState.checking:
      case BlePermissionStripState.missing:
      case BlePermissionStripState.blocked:
        bg = cs.errorContainer;
        fg = cs.onErrorContainer;
        icon = Icons.bluetooth_disabled;
    }

    return Container(
      key: barnardPermissionStripKey,
      height: 40,
      padding: const EdgeInsets.symmetric(horizontal: 10),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        children: <Widget>[
          Icon(icon, size: 18, color: fg),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              label,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: fg,
                fontWeight: FontWeight.w600,
                fontSize: 13,
              ),
            ),
          ),
          if (stripState == BlePermissionStripState.missing ||
              stripState == BlePermissionStripState.blocked)
            TextButton.icon(
              key: barnardAllowBluetoothButtonKey,
              onPressed: busy ? null : onRequestPermissions,
              icon: Icon(
                stripState == BlePermissionStripState.blocked
                    ? Icons.settings
                    : Icons.verified_user,
                size: 16,
              ),
              label: Text(
                stripState == BlePermissionStripState.blocked
                    ? "Settings"
                    : "Allow",
              ),
            ),
        ],
      ),
    );
  }
}

/// Split button: the large primary half toggles Start/Stop Auto (scan +
/// advertise), and the attached dropdown exposes the individual Scan-only
/// and Advertise-only toggles for granular control.
class _PrimaryActionButton extends StatelessWidget {
  const _PrimaryActionButton({
    required this.state,
    required this.busy,
    required this.canStartScan,
    required this.canStartAdvertise,
    required this.onToggleAuto,
    required this.onToggleScan,
    required this.onToggleAdvertise,
  });

  final BarnardState state;
  final bool busy;
  final bool canStartScan;
  final bool canStartAdvertise;
  final VoidCallback onToggleAuto;
  final VoidCallback onToggleScan;
  final VoidCallback onToggleAdvertise;

  @override
  Widget build(BuildContext context) {
    final ColorScheme cs = Theme.of(context).colorScheme;
    final bool autoRunning = state.isScanning || state.isAdvertising;
    // Both Scan and Advertise must be available to start Auto. Already-running
    // sessions remain stoppable so the user can recover from a permission /
    // capability change that landed after Start.
    final bool autoEnabled =
        autoRunning || (canStartScan && canStartAdvertise);
    final Color bg = autoRunning
        ? cs.error
        : (autoEnabled ? cs.primary : cs.surfaceContainerHighest);
    final Color fg = autoRunning
        ? cs.onError
        : (autoEnabled ? cs.onPrimary : cs.onSurfaceVariant);
    final VoidCallback? primaryOnTap = (busy || !autoEnabled)
        ? null
        : onToggleAuto;
    return SizedBox(
      height: 44,
      child: Row(
        mainAxisSize: MainAxisSize.max,
        children: <Widget>[
          Expanded(
            child: Material(
              color: bg,
              borderRadius: const BorderRadius.only(
                topLeft: Radius.circular(22),
                bottomLeft: Radius.circular(22),
              ),
              child: InkWell(
                key: barnardStartAutoButtonKey,
                onTap: primaryOnTap,
                borderRadius: const BorderRadius.only(
                  topLeft: Radius.circular(22),
                  bottomLeft: Radius.circular(22),
                ),
                child: Center(
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: <Widget>[
                      Icon(
                        autoRunning ? Icons.stop_circle : Icons.sync,
                        size: 18,
                        color: fg,
                      ),
                      const SizedBox(width: 8),
                      Text(
                        autoRunning ? "Stop Auto" : "Start Auto",
                        style: TextStyle(
                          color: fg,
                          fontWeight: FontWeight.w600,
                          fontSize: 14,
                        ),
                      ),
                      if (autoRunning) ...<Widget>[
                        const SizedBox(width: 8),
                        _StatusDot(
                          active: state.isScanning,
                          icon: Icons.radar,
                          tooltip: "Scan",
                          foreground: fg,
                        ),
                        const SizedBox(width: 4),
                        _StatusDot(
                          active: state.isAdvertising,
                          icon: Icons.cell_tower,
                          tooltip: "Advertise",
                          foreground: fg,
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ),
          ),
          Container(width: 1, height: 44, color: fg.withValues(alpha: 0.25)),
          Material(
            color: bg,
            borderRadius: const BorderRadius.only(
              topRight: Radius.circular(22),
              bottomRight: Radius.circular(22),
            ),
            child: PopupMenuButton<_ControlMenuAction>(
              key: barnardControlMenuButtonKey,
              tooltip: "Scan / Advertise only",
              enabled: !busy,
              onSelected: (action) {
                switch (action) {
                  case _ControlMenuAction.toggleScan:
                    onToggleScan();
                    break;
                  case _ControlMenuAction.toggleAdvertise:
                    onToggleAdvertise();
                    break;
                }
              },
              itemBuilder: (context) => <PopupMenuEntry<_ControlMenuAction>>[
                PopupMenuItem<_ControlMenuAction>(
                  value: _ControlMenuAction.toggleScan,
                  enabled: state.isScanning || canStartScan,
                  child: _MenuRow(
                    icon: state.isScanning ? Icons.stop : Icons.radar,
                    text: state.isScanning ? "Stop Scan" : "Start Scan only",
                  ),
                ),
                PopupMenuItem<_ControlMenuAction>(
                  value: _ControlMenuAction.toggleAdvertise,
                  enabled: state.isAdvertising || canStartAdvertise,
                  child: _MenuRow(
                    icon: state.isAdvertising ? Icons.stop : Icons.cell_tower,
                    text: state.isAdvertising
                        ? "Stop Advertise"
                        : "Start Advertise only",
                  ),
                ),
              ],
              child: Container(
                width: 44,
                height: 44,
                alignment: Alignment.center,
                decoration: BoxDecoration(
                  borderRadius: const BorderRadius.only(
                    topRight: Radius.circular(22),
                    bottomRight: Radius.circular(22),
                  ),
                ),
                child: Icon(Icons.arrow_drop_down, color: fg),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

enum _ControlMenuAction { toggleScan, toggleAdvertise }

class _StatusDot extends StatelessWidget {
  const _StatusDot({
    required this.active,
    required this.icon,
    required this.tooltip,
    required this.foreground,
  });

  final bool active;
  final IconData icon;
  final String tooltip;
  final Color foreground;

  @override
  Widget build(BuildContext context) {
    return Tooltip(
      message: "$tooltip ${active ? "ON" : "OFF"}",
      child: Opacity(
        opacity: active ? 1.0 : 0.4,
        child: Icon(icon, size: 14, color: foreground),
      ),
    );
  }
}

class _MenuRow extends StatelessWidget {
  const _MenuRow({required this.icon, required this.text});

  final IconData icon;
  final String text;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: <Widget>[
        Icon(icon, size: 18),
        const SizedBox(width: 10),
        Text(text),
      ],
    );
  }
}

class _EventsTab extends StatelessWidget {
  const _EventsTab({
    required this.events,
    required this.totalEvents,
    required this.totalDetections,
    required this.totalRssiUpdates,
    required this.totalIssues,
    required this.onlyDetections,
    required this.onlyIssues,
    required this.seenById,
    required this.onOnlyDetectionsChanged,
    required this.onOnlyIssuesChanged,
    required this.onClear,
  });

  final List<BarnardEvent> events;
  final int totalEvents;
  final int totalDetections;
  final int totalRssiUpdates;
  final int totalIssues;
  final bool onlyDetections;
  final bool onlyIssues;
  final Map<String, _SeenEntry> seenById;
  final ValueChanged<bool> onOnlyDetectionsChanged;
  final ValueChanged<bool> onOnlyIssuesChanged;
  final VoidCallback? onClear;

  @override
  Widget build(BuildContext context) {
    final DateTime now = DateTime.now();
    final List<BarnardEvent> filtered = events
        .where((e) {
          if (onlyDetections && e is! DetectionEvent) return false;
          if (onlyIssues && e is! ConstraintEvent && e is! ErrorEvent) {
            return false;
          }
          return true;
        })
        .toList(growable: false);
    return Column(
      children: <Widget>[
        _FilterBar(
          children: <Widget>[
            Flexible(
              child: Text(
                "total $totalEvents · det $totalDetections · rssi $totalRssiUpdates · iss $totalIssues",
                style: Theme.of(context).textTheme.bodySmall,
                overflow: TextOverflow.ellipsis,
              ),
            ),
            const SizedBox(width: 8),
            FilterChip(
              label: const Text("Detections"),
              selected: onlyDetections,
              onSelected: onOnlyDetectionsChanged,
            ),
            const SizedBox(width: 4),
            FilterChip(
              label: const Text("Issues"),
              selected: onlyIssues,
              onSelected: onOnlyIssuesChanged,
            ),
            const SizedBox(width: 4),
            IconButton(
              onPressed: onClear,
              icon: const Icon(Icons.clear_all, size: 20),
              tooltip: "Clear events",
            ),
          ],
        ),
        Expanded(
          child: ListView.builder(
            itemCount: filtered.length,
            itemBuilder: (BuildContext context, int index) {
              final BarnardEvent e = filtered[filtered.length - 1 - index];
              return _EventTile(event: e, now: now, seenById: seenById);
            },
          ),
        ),
      ],
    );
  }
}

class _EventTile extends StatelessWidget {
  const _EventTile({
    required this.event,
    required this.now,
    required this.seenById,
  });

  final BarnardEvent event;
  final DateTime now;
  final Map<String, _SeenEntry> seenById;

  @override
  Widget build(BuildContext context) {
    final BarnardEvent e = event;
    final String ts = _hms(e.timestamp);
    final Duration age = now.difference(e.timestamp);
    final String ageText = " · ${age.inSeconds}s ago";
    if (e is DetectionEvent) {
      final String rpidKey = base64UrlEncode(e.rpid);
      final _SeenEntry? latest = seenById[rpidKey];
      final bool isActive =
          latest != null &&
          now.difference(latest.lastSeen) <= _MyAppState._staleAfter;
      final String displayLabel = e.detectedDisplayId ?? "(no B003)";
      return ListTile(
        dense: true,
        leading: Icon(
          Icons.wifi_tethering,
          size: 18,
          color: isActive ? Colors.green : null,
        ),
        title: Text(
          "$ts  detection  $displayLabel · rssi ${e.rssi} · enin ${e.enin}",
        ),
        subtitle: Text(
          "${e.transport.name} · rpid ${_shortHex(e.rpid)} · reporter ${_shortHex(e.reporterRpid)}$ageText",
        ),
      );
    }
    if (e is RssiUpdateEvent) {
      return ListTile(
        dense: true,
        leading: const Icon(
          Icons.signal_cellular_alt,
          size: 18,
          color: Colors.blueGrey,
        ),
        title: Text(
          "$ts  rssi_update  ${e.detectedDisplayId ?? "(no B003)"} · ${e.rssi} dBm",
        ),
        subtitle: Text("rpid ${_shortHex(e.rpid)}$ageText"),
      );
    }
    if (e is StateEvent) {
      return ListTile(
        dense: true,
        leading: const Icon(Icons.tune, size: 18),
        title: Text(
          "$ts  state  scan=${e.state.isScanning} adv=${e.state.isAdvertising}",
        ),
        subtitle: Text("reason=${e.reasonCode ?? "-"}$ageText"),
      );
    }
    if (e is ConstraintEvent) {
      return ListTile(
        dense: true,
        leading: const Icon(
          Icons.warning_amber,
          size: 18,
          color: Colors.orange,
        ),
        title: Text("$ts  constraint  ${e.code}"),
        subtitle: Text("${e.message ?? "-"}$ageText"),
      );
    }
    if (e is ErrorEvent) {
      return ListTile(
        dense: true,
        leading: const Icon(Icons.error, size: 18, color: Colors.red),
        title: Text("$ts  error  ${e.code}"),
        subtitle: Text("${e.message}$ageText"),
      );
    }
    return ListTile(dense: true, title: Text("$ts  ${e.runtimeType}"));
  }
}

String _hms(DateTime t) {
  final DateTime local = t.toLocal();
  String pad(int n, [int width = 2]) => n.toString().padLeft(width, "0");
  return "${pad(local.hour)}:${pad(local.minute)}:${pad(local.second)}.${pad(local.millisecond, 3)}";
}

class _DebugTab extends StatelessWidget {
  const _DebugTab({
    required this.events,
    required this.deviceLabel,
    required this.myDisplayId,
    required this.currentEnin,
    required this.currentEventCode,
    required this.onlyIssues,
    required this.hideTrace,
    required this.query,
    required this.onOnlyIssuesChanged,
    required this.onHideTraceChanged,
    required this.onQueryChanged,
    required this.onClear,
    required this.showMessage,
  });

  final List<BarnardDebugEvent> events;
  final String deviceLabel;
  final String? myDisplayId;
  final int? currentEnin;
  final String? currentEventCode;
  final bool onlyIssues;
  final bool hideTrace;
  final String query;
  final ValueChanged<bool> onOnlyIssuesChanged;
  final ValueChanged<bool> onHideTraceChanged;
  final ValueChanged<String> onQueryChanged;
  final VoidCallback? onClear;
  final ValueChanged<String> showMessage;

  Future<void> _copyFiltered(List<BarnardDebugEvent> filtered) async {
    final StringBuffer buf = StringBuffer();
    buf.writeln("# barnard debug · $deviceLabel · ${filtered.length} events");
    buf.write("# self: ");
    buf.write("myDisplayId=${myDisplayId ?? '-'}");
    buf.write(" enin=${currentEnin ?? '-'}");
    buf.write(" eventCode=${currentEventCode ?? '-'}");
    buf.writeln();
    for (final BarnardDebugEvent e in filtered) {
      buf.write(e.timestamp.toIso8601String());
      buf.write("\t");
      buf.write(e.level.name);
      buf.write("\t");
      buf.write(e.name);
      if (e.data != null) {
        buf.write("\t");
        buf.write(e.data);
      }
      buf.writeln();
    }
    await Clipboard.setData(ClipboardData(text: buf.toString()));
    showMessage("Copied ${filtered.length} debug events");
  }

  @override
  Widget build(BuildContext context) {
    final String needle = query.toLowerCase();
    final int issueCount = events
        .where((e) => e.level == DebugLevel.warn || e.level == DebugLevel.error)
        .length;
    final List<BarnardDebugEvent> filtered = events
        .where((e) {
          if (hideTrace && e.level == DebugLevel.trace) return false;
          if (onlyIssues &&
              e.level != DebugLevel.warn &&
              e.level != DebugLevel.error) {
            return false;
          }
          if (needle.isEmpty) return true;
          return e.name.toLowerCase().contains(needle);
        })
        .toList(growable: false);
    return Column(
      children: <Widget>[
        _FilterBar(
          children: <Widget>[
            Text(
              "${events.length} total • $issueCount issues",
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const Spacer(),
            FilterChip(
              label: const Text("Issues"),
              selected: onlyIssues,
              onSelected: onOnlyIssuesChanged,
            ),
            const SizedBox(width: 4),
            FilterChip(
              label: const Text("Hide trace"),
              selected: hideTrace,
              onSelected: onHideTraceChanged,
            ),
            const SizedBox(width: 4),
            IconButton(
              onPressed: filtered.isEmpty
                  ? null
                  : () => _copyFiltered(filtered),
              icon: const Icon(Icons.copy_all, size: 20),
              tooltip: "Copy filtered events",
            ),
            IconButton(
              onPressed: onClear,
              icon: const Icon(Icons.clear_all, size: 20),
              tooltip: "Clear debug",
            ),
          ],
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 0, 12, 4),
          child: TextField(
            decoration: const InputDecoration(
              hintText: "Filter by name",
              isDense: true,
              prefixIcon: Icon(Icons.search, size: 18),
              border: OutlineInputBorder(),
            ),
            onChanged: onQueryChanged,
          ),
        ),
        Expanded(
          child: ListView.builder(
            itemCount: filtered.length,
            itemBuilder: (BuildContext context, int index) {
              final BarnardDebugEvent e = filtered[filtered.length - 1 - index];
              final Color? color = switch (e.level) {
                DebugLevel.error => Colors.red,
                DebugLevel.warn => Colors.orange,
                _ => null,
              };
              final String data = e.data == null ? "" : " data=${e.data}";
              return ListTile(
                dense: true,
                leading: Icon(
                  e.level == DebugLevel.error
                      ? Icons.error
                      : e.level == DebugLevel.warn
                      ? Icons.warning_amber
                      : Icons.bug_report,
                  size: 18,
                  color: color,
                ),
                title: Text(
                  "${e.level.name} ${e.name}",
                  style: TextStyle(color: color),
                ),
                subtitle: Text("${e.timestamp.toIso8601String()}$data"),
              );
            },
          ),
        ),
      ],
    );
  }
}

class _DiagnosticsTab extends StatelessWidget {
  const _DiagnosticsTab({
    required this.state,
    required this.permissionStatus,
    required this.selfInfo,
    required this.seen,
    required this.staleAfter,
    required this.serviceUuid,
    required this.defaultLocalName,
    required this.totalEvents,
    required this.totalDetections,
    required this.totalRssiUpdates,
    required this.totalDebug,
    required this.debugIssues,
  });

  final BarnardState state;
  final BarnardPermissionStatus? permissionStatus;
  final _SelfAdvertiseInfo selfInfo;
  final List<_SeenEntry> seen;
  final Duration staleAfter;
  final String serviceUuid;
  final String defaultLocalName;
  final int totalEvents;
  final int totalDetections;
  final int totalRssiUpdates;
  final int totalDebug;
  final int debugIssues;

  @override
  Widget build(BuildContext context) {
    final DateTime now = DateTime.now();
    final bool hasPayload = selfInfo.lastPayloadAt != null;
    final Duration? age = hasPayload
        ? now.difference(selfInfo.lastPayloadAt!)
        : null;
    final bool isStale = age != null && age > staleAfter;
    return ListView(
      padding: const EdgeInsets.all(12),
      children: <Widget>[
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                _sectionHeader(context, "BLE permissions"),
                const SizedBox(height: 8),
                _kv("Platform", permissionStatus?.platform ?? "—"),
                _kv(
                  "All granted",
                  permissionStatus == null
                      ? "—"
                      : (permissionStatus!.allGranted ? "yes" : "no"),
                ),
                _kv(
                  "canScan",
                  permissionStatus == null
                      ? "—"
                      : (permissionStatus!.canScan ? "yes" : "no"),
                ),
                _kv(
                  "canAdvertise",
                  permissionStatus == null
                      ? "—"
                      : (permissionStatus!.canAdvertise ? "yes" : "no"),
                ),
                if (permissionStatus != null &&
                    permissionStatus!.missingPermissions.isNotEmpty)
                  _kv(
                    "Missing",
                    permissionStatus!.missingPermissions.join(", "),
                    softWrap: true,
                  ),
                if (permissionStatus != null &&
                    permissionStatus!.blockedPermissions.isNotEmpty)
                  _kv(
                    "Blocked",
                    permissionStatus!.blockedPermissions.join(", "),
                    softWrap: true,
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                _sectionHeader(context, "Self advertise"),
                const SizedBox(height: 8),
                _kv("Advertising", state.isAdvertising ? "ON" : "OFF"),
                _kv("Local Name", selfInfo.localName ?? defaultLocalName),
                _kv(
                  "Service UUID",
                  selfInfo.serviceUuid ?? serviceUuid,
                  monospace: true,
                  softWrap: true,
                ),
                _kv("Format Version", "${selfInfo.formatVersion ?? 1}"),
                _kv(
                  "Last B002 read",
                  state.isAdvertising
                      ? (hasPayload
                            ? "${age!.inSeconds}s ago${isStale ? " (STALE)" : ""}"
                            : "never")
                      : "—",
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                _sectionHeader(
                  context,
                  "Recently seen (stale > ${staleAfter.inSeconds}s)",
                ),
                const SizedBox(height: 8),
                if (seen.isEmpty)
                  Text(
                    "No detections yet",
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                  ),
                for (final _SeenEntry e in seen.take(10))
                  _SeenRow(entry: e, now: now, staleAfter: staleAfter),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                _sectionHeader(context, "Counters (monotonic)"),
                const SizedBox(height: 8),
                _kv("total events", "$totalEvents"),
                _kv("detections", "$totalDetections"),
                _kv("rssi updates", "$totalRssiUpdates"),
                _kv("debug events", "$totalDebug"),
                _kv("debug issues", "$debugIssues"),
              ],
            ),
          ),
        ),
      ],
    );
  }

  static Widget _sectionHeader(BuildContext context, String text) {
    return Text(
      text,
      style: Theme.of(
        context,
      ).textTheme.titleSmall?.copyWith(fontWeight: FontWeight.w600),
    );
  }

  static Widget _kv(
    String k,
    String v, {
    bool monospace = false,
    bool softWrap = false,
  }) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(
            width: 110,
            child: Text(
              k,
              style: const TextStyle(color: Colors.black54, fontSize: 12),
            ),
          ),
          Expanded(
            child: Text(
              v,
              softWrap: softWrap,
              overflow: softWrap ? null : TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 13,
                fontFamily: monospace ? "Menlo" : null,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _SeenRow extends StatelessWidget {
  const _SeenRow({
    required this.entry,
    required this.now,
    required this.staleAfter,
  });

  final _SeenEntry entry;
  final DateTime now;
  final Duration staleAfter;

  @override
  Widget build(BuildContext context) {
    final Duration age = now.difference(entry.lastSeen);
    final bool isStale = age > staleAfter;
    final Color color = isStale ? Colors.orange : Colors.green;
    final String displayLabel = entry.detectedDisplayId ?? "(no B003)";
    final String nameLabel = entry.debugLocalName == null
        ? ""
        : " · ${entry.debugLocalName}";
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        children: <Widget>[
          Container(
            width: 8,
            height: 8,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  "$displayLabel$nameLabel",
                  style: const TextStyle(
                    fontFamily: "Menlo",
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                Text(
                  "enin ${entry.lastEnin} · rssi ${entry.lastRssi} · ${age.inSeconds}s ago · ${entry.count} obs",
                  style: const TextStyle(fontSize: 11, color: Colors.black54),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _FilterBar extends StatelessWidget {
  const _FilterBar({required this.children});
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 4, 12, 4),
      child: Row(children: children),
    );
  }
}

enum _TrackKind { detection, rssiUpdate, scanOnly }

class _TrackSample {
  _TrackSample({required this.at, required this.rssi, required this.kind});
  final DateTime at;
  final int rssi;
  final _TrackKind kind;
}

class _PeerTrack {
  String? detectedDisplayId;
  String? localName;
  ScanResolutionState resolutionState = ScanResolutionState.awaitingGatt;
  String? resolutionReason;
  DateTime? resolutionUntil;
  final List<_TrackSample> samples = <_TrackSample>[];
}

class _TimelineTab extends StatelessWidget {
  const _TimelineTab({
    required this.tracks,
    required this.scanOnlyTracks,
    required this.totalDetections,
    required this.totalRssiUpdates,
    required this.onClear,
  });

  final Map<String, _PeerTrack> tracks;
  final Map<String, _PeerTrack> scanOnlyTracks;
  final int totalDetections;
  final int totalRssiUpdates;
  final VoidCallback? onClear;

  static const Duration _window = Duration(seconds: 60);
  // Window used for the per-peer moving-average RSSI that drives sort
  // stability. Larger window = less flicker, slower adjustment.
  static const Duration _avgWindow = Duration(seconds: 10);

  @override
  Widget build(BuildContext context) {
    final DateTime now = DateTime.now();
    final DateTime cutoff = now.subtract(_window);
    final List<_TimelineRow> active = <_TimelineRow>[];
    for (final MapEntry<String, _PeerTrack> e in tracks.entries) {
      final List<_TrackSample> recent = e.value.samples
          .where((s) => s.at.isAfter(cutoff))
          .toList();
      if (recent.isEmpty) continue;
      final double avg = _avgRssi(e.value.samples, now, _avgWindow);
      active.add(
        _TimelineRow(key: e.key, track: e.value, avgRssi: avg, resolved: true),
      );
    }
    for (final MapEntry<String, _PeerTrack> e in scanOnlyTracks.entries) {
      final List<_TrackSample> recent = e.value.samples
          .where((s) => s.at.isAfter(cutoff))
          .toList();
      if (recent.isEmpty) continue;
      final double avg = _avgRssi(e.value.samples, now, _avgWindow);
      active.add(
        _TimelineRow(key: e.key, track: e.value, avgRssi: avg, resolved: false),
      );
    }
    // Stable ordering: sort by avg RSSI descending (stronger/closer first).
    // Within the same RSSI, sort by key so the order does not flip between
    // frames on high-rate scan updates.
    active.sort((a, b) {
      final int cmp = b.avgRssi.compareTo(a.avgRssi);
      if (cmp != 0) return cmp;
      return a.key.compareTo(b.key);
    });

    final int resolvedCount = active.where((r) => r.resolved).length;
    final int rejectedCount = active
        .where(
          (r) =>
              !r.resolved &&
              r.track.resolutionState == ScanResolutionState.rejected,
        )
        .length;
    final int failedCount = active
        .where(
          (r) =>
              !r.resolved &&
              r.track.resolutionState == ScanResolutionState.failed,
        )
        .length;
    final int retryingCount = active
        .where(
          (r) =>
              !r.resolved &&
              r.track.resolutionState == ScanResolutionState.retrying,
        )
        .length;
    final int pendingCount =
        active.length -
        resolvedCount -
        retryingCount -
        rejectedCount -
        failedCount;

    return Column(
      children: <Widget>[
        _FilterBar(
          children: <Widget>[
            Expanded(
              child: Text(
                "${_window.inSeconds}s · $resolvedCount peer${resolvedCount == 1 ? "" : "s"} · $pendingCount pending · $retryingCount retry · $failedCount failed · $rejectedCount rejected · det $totalDetections · rssi $totalRssiUpdates",
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ),
            IconButton(
              onPressed: onClear,
              icon: const Icon(Icons.clear_all, size: 20),
              tooltip: "Clear timeline",
            ),
          ],
        ),
        Expanded(
          child: active.isEmpty
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Text(
                      "No BLE activity in the last ${_window.inSeconds}s.\nStart scan/advertise to populate.",
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodyMedium,
                    ),
                  ),
                )
              : ListView.builder(
                  padding: const EdgeInsets.fromLTRB(12, 4, 12, 12),
                  itemCount: active.length,
                  itemBuilder: (BuildContext context, int index) {
                    final _TimelineRow row = active[index];
                    return _PeerTrackRow(
                      track: row.track,
                      avgRssi: row.avgRssi,
                      resolved: row.resolved,
                      peripheralId: row.key,
                      now: now,
                      window: _window,
                    );
                  },
                ),
        ),
      ],
    );
  }
}

double _avgRssi(List<_TrackSample> samples, DateTime now, Duration window) {
  final DateTime cutoff = now.subtract(window);
  int n = 0;
  int sum = 0;
  for (final _TrackSample s in samples) {
    if (s.at.isAfter(cutoff)) {
      sum += s.rssi;
      n += 1;
    }
  }
  if (n == 0) return -100.0;
  return sum / n;
}

class _TimelineRow {
  _TimelineRow({
    required this.key,
    required this.track,
    required this.avgRssi,
    required this.resolved,
  });

  final String key;
  final _PeerTrack track;
  final double avgRssi;
  final bool resolved;
}

class _PeerTrackRow extends StatelessWidget {
  const _PeerTrackRow({
    required this.track,
    required this.avgRssi,
    required this.resolved,
    required this.peripheralId,
    required this.now,
    required this.window,
  });

  final _PeerTrack track;
  final double avgRssi;
  final bool resolved;
  final String peripheralId;
  final DateTime now;
  final Duration window;

  @override
  Widget build(BuildContext context) {
    final DateTime cutoff = now.subtract(window);
    final List<_TrackSample> recent = track.samples
        .where((s) => s.at.isAfter(cutoff))
        .toList();
    final int detections = recent
        .where((s) => s.kind == _TrackKind.detection)
        .length;
    final String primaryLabel = resolved
        ? (track.detectedDisplayId ?? "(no B003)")
        : (track.localName ?? peripheralId);
    final String secondaryLabel = resolved
        ? (track.localName ?? peripheralId)
        : _scanResolutionLabel(track, now);
    final Color tag = resolved
        ? Colors.deepPurple
        : switch (track.resolutionState) {
            ScanResolutionState.rejected => Colors.orange,
            ScanResolutionState.retrying => Colors.blueGrey,
            ScanResolutionState.failed => Colors.redAccent,
            ScanResolutionState.awaitingGatt => Colors.grey,
            ScanResolutionState.resolved => Colors.deepPurple,
          };
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(12, 8, 12, 10),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: <Widget>[
                Container(
                  width: 10,
                  height: 10,
                  decoration: BoxDecoration(color: tag, shape: BoxShape.circle),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        primaryLabel,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontFamily: "Menlo",
                          fontSize: 14,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      Text(
                        secondaryLabel,
                        overflow: TextOverflow.ellipsis,
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                Column(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  children: <Widget>[
                    Text(
                      "${avgRssi.toStringAsFixed(0)}dBm",
                      style: const TextStyle(
                        fontWeight: FontWeight.w600,
                        fontSize: 13,
                      ),
                    ),
                    Text(
                      "${recent.length} / $detections det",
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ),
              ],
            ),
            const SizedBox(height: 6),
            SizedBox(
              height: 36,
              child: CustomPaint(
                size: const Size.fromHeight(36),
                painter: _TrackPainter(
                  samples: recent,
                  now: now,
                  window: window,
                ),
                child: const SizedBox.expand(),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

String _scanResolutionLabel(_PeerTrack track, DateTime now) {
  switch (track.resolutionState) {
    case ScanResolutionState.awaitingGatt:
      return "scan only · awaiting GATT";
    case ScanResolutionState.retrying:
      final DateTime? until = track.resolutionUntil;
      final String suffix = until != null && until.isAfter(now)
          ? " · retry in ${until.difference(now).inSeconds}s"
          : "";
      return "GATT retrying · ${track.resolutionReason ?? "unknown"}$suffix";
    case ScanResolutionState.failed:
      final DateTime? until = track.resolutionUntil;
      final String suffix = until != null && until.isAfter(now)
          ? " · retry in ${until.difference(now).inSeconds}s"
          : "";
      return "GATT failed · ${track.resolutionReason ?? "unknown"}$suffix";
    case ScanResolutionState.rejected:
      return "ignored · ${track.resolutionReason ?? "B004 mismatch"}";
    case ScanResolutionState.resolved:
      return track.localName ?? "resolved";
  }
}

class _TrackPainter extends CustomPainter {
  _TrackPainter({
    required this.samples,
    required this.now,
    required this.window,
  });

  final List<_TrackSample> samples;
  final DateTime now;
  final Duration window;

  @override
  void paint(Canvas canvas, Size size) {
    final Paint baselinePaint = Paint()
      ..color = const Color(0xFFE0E0E0)
      ..strokeWidth = 1;
    // Baseline at bottom
    canvas.drawLine(
      Offset(0, size.height - 1),
      Offset(size.width, size.height - 1),
      baselinePaint,
    );
    // Vertical gridlines every 10 seconds
    final double secWidth = size.width / window.inSeconds;
    final Paint grid = Paint()
      ..color = const Color(0xFFF0F0F0)
      ..strokeWidth = 1;
    for (int s = 10; s < window.inSeconds; s += 10) {
      final double x = size.width - s * secWidth;
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), grid);
    }

    // Map RSSI (-95..-25) to y coordinate.
    // -25 (strongest) → near top, -95 (weakest) → near bottom.
    double rssiY(int rssi) {
      final double clamped = rssi.clamp(-95, -25).toDouble();
      final double t = (clamped + 95) / 70.0; // 0..1, strong=1
      return size.height - 4 - t * (size.height - 6);
    }

    for (final _TrackSample s in samples) {
      final double dtSeconds = now.difference(s.at).inMilliseconds / 1000.0;
      if (dtSeconds < 0 || dtSeconds > window.inSeconds) continue;
      final double x = size.width - dtSeconds * secWidth;
      final double y = rssiY(s.rssi);
      final Color c;
      final double r;
      switch (s.kind) {
        case _TrackKind.detection:
          c = const Color(0xFF6750A4); // purple
          r = 3.5;
          break;
        case _TrackKind.rssiUpdate:
          c = const Color(0xFF4CAF50); // green
          r = 2;
          break;
        case _TrackKind.scanOnly:
          c = const Color(0xFF9E9E9E); // grey
          r = 1.6;
          break;
      }
      canvas.drawCircle(Offset(x, y), r, Paint()..color = c);
    }
  }

  @override
  bool shouldRepaint(covariant _TrackPainter oldDelegate) =>
      oldDelegate.samples != samples || oldDelegate.now != now;
}

class _SeenEntry {
  _SeenEntry({DateTime? lastSeen})
    : lastSeen = lastSeen ?? DateTime.fromMillisecondsSinceEpoch(0);

  String? detectedDisplayId;
  String? debugLocalName;
  DateTime lastSeen;
  int count = 0;
  int lastRssi = 0;
  int lastEnin = 0;
}

class _SelfAdvertiseInfo {
  int? formatVersion;
  String? serviceUuid;
  String? localName;
  DateTime? lastPayloadAt;
}

class _SmokeLog {
  File? _file;
  Future<void> _lastWrite = Future<void>.value();

  Future<void> reset() async {
    try {
      await _initialize();
    } on FileSystemException {
      // Diagnostics must not prevent BLE startup.
      _file = null;
    }
  }

  Future<void> _initialize() async {
    final String home =
        Platform.environment["HOME"] ?? Directory.systemTemp.path;
    final Directory dir = Directory("$home/Documents");
    if (!dir.existsSync()) {
      dir.createSync(recursive: true);
    }
    _file = File("${dir.path}/barnard-smoke.ndjson");
    await _file!.writeAsString("");
    await write(
      jsonEncode(<String, Object?>{
        "kind": "smoke_log",
        "timestamp": DateTime.now().toIso8601String(),
        "path": _file!.path,
      }),
    );
  }

  Future<void> write(String line) {
    final File? file = _file;
    if (file == null) return Future<void>.value();
    _lastWrite = _lastWrite.then((_) async {
      if (_file != file) return;
      try {
        await file.writeAsString("$line\n", mode: FileMode.append, flush: true);
      } on FileSystemException {
        _file = null;
      }
    });
    return _lastWrite;
  }
}

String _shortHex(Uint8List bytes) {
  if (bytes.length <= 8) return bytesToHex(bytes);
  final String prefix = bytesToHex(bytes.sublist(0, 3));
  final String suffix = bytesToHex(bytes.sublist(bytes.length - 3));
  return "$prefix…$suffix";
}
