import "dart:io";

import "package:test/test.dart";

void main() {
  group("iOS GATT watchdog source invariants", () {
    for (final _SwiftSource source in <_SwiftSource>[
      _SwiftSource(
        name: "Swift package",
        path: "../../swift/barnard/Sources/Barnard/BarnardEngine.swift",
      ),
      _SwiftSource(
        name: "Flutter iOS",
        path: "ios/barnard/Sources/barnard/BarnardBleController.swift",
      ),
      _SwiftSource(
        name: "React Native iOS",
        path: "../../react-native/barnard/ios/BarnardBleController.swift",
      ),
    ]) {
      test("${source.name} preserves a pending Advertise on synchronous retry", () {
        final String start = _sliceBetween(
          File(source.path).readAsStringSync(),
          "if isAdvertising {",
          "var ad: [String: Any]",
        );
        final String unavailable = _sliceBetween(
          start,
          "guard manager.state == .poweredOn else {",
          "return",
        );
        expect(unavailable, isNot(contains("shouldStartAdvertiseWhenReady = false")));
        expect(unavailable, contains("else if !shouldStartAdvertiseWhenReady"));
        expect(unavailable, contains('emitConstraint(code: "bluetooth_not_ready"'));
      });

      test("${source.name} ignores a stale disconnect after reset", () {
        final String text = File(source.path).readAsStringSync();
        final String disconnect = _sliceBetween(
          text,
          "didDisconnectPeripheral peripheral: CBPeripheral",
          "cancelConnectWatchdog()",
        );
        expect(disconnect, contains("activePeripheral === peripheral"));
        expect(disconnect, contains("activeDidConnect"));
        expect(disconnect, contains("peripheral.state == .disconnected"));
        expect(text, contains("activePeripheral = p\n      activeDidConnect = false"));
        expect(
          _sliceBetween(text, "didConnect peripheral:", "peripheral.discoverServices("),
          contains("activeDidConnect = true"),
        );
      });

      test("${source.name} releases a dropped peer before didConnect", () {
        final String text = File(source.path).readAsStringSync();
        final String disconnect = _sliceBetween(
          text,
          "didDisconnectPeripheral peripheral: CBPeripheral",
          "cancelConnectWatchdog()",
        );
        expect(text, contains("cancelledConnections.add(active)"));
        expect(text, contains("cancelledConnections.add(pinned)"));
        expect(disconnect, contains("cancelledConnections.contains(peripheral)"));
        expect(disconnect, contains("cancelledConnections.remove(peripheral)"));
        expect(disconnect, contains("activeDidConnect || !wasCancelled"));
      });

      test("${source.name} discards a B004 retry across discovery resets", () {
        final String retry = _sliceBetween(
          File(source.path).readAsStringSync(),
          'name: "gatt_b004_read_retry"',
          "peripheral.readValue(for: characteristic)",
        );
        expect(retry, contains("let generation = discoveryGeneration"));
        expect(retry, contains("generation == self.discoveryGeneration"));
        expect(retry, contains("self.activePeripheral === peripheral"));
        expect(retry, contains("self.connectWatchdog === watchdog"));
      });

      test("${source.name} keeps watchdog active until connection release", () {
        final String text = File(source.path).readAsStringSync();

        final String didConnect = _sliceBetween(
          text,
          "func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral)",
          "func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral",
        );
        expect(didConnect, isNot(contains("cancelConnectWatchdog()")));

        final String finishConnection = _sliceBetween(
          text,
          "private func finishConnection(_ peripheral: CBPeripheral)",
          source.finishConnectionEndMarker,
        );
        expect(finishConnection, isNot(contains("cancelConnectWatchdog()")));
        expect(finishConnection, contains("centralManager?.cancelPeripheralConnection(peripheral)"));
        expect(finishConnection, isNot(contains("peripheral.state != .disconnected")));

        final String didFailToConnect = _sliceBetween(
          text,
          "func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral",
          "func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral",
        );
        expect(didFailToConnect, contains("cancelConnectWatchdog()"));

        final String didDisconnect = _sliceBetween(
          text,
          "func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral",
          "// MARK: - CBPeripheralDelegate",
        );
        expect(didDisconnect, contains("cancelConnectWatchdog()"));
      });
    }
  });
}

String _sliceBetween(String text, String start, String end) {
  final int startIndex = text.indexOf(start);
  expect(startIndex, isNonNegative, reason: "missing start marker: $start");
  final int endIndex = text.indexOf(end, startIndex + start.length);
  expect(endIndex, isNonNegative, reason: "missing end marker: $end");
  return text.substring(startIndex, endIndex);
}

class _SwiftSource {
  const _SwiftSource({
    required this.name,
    required this.path,
  });

  final String name;
  final String path;

  String get finishConnectionEndMarker {
    if (name == "React Native iOS") {
      return "private func characteristicName";
    }
    return "// MARK: - Event Emission";
  }
}
