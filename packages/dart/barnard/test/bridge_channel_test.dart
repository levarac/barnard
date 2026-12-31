// Use of this source code is governed by a BSD-style license.

import "package:barnard/barnard.dart";
import "package:barnard/barnard_ble.dart";
import "package:flutter/services.dart";
import "package:flutter_test/flutter_test.dart";

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  setUp(() {
    messenger.setMockMethodCallHandler(const MethodChannel("barnard/methods"), (call) async {
      if (call.method == "getMyDisplayId") return "abcdef01";
      return null;
    });
    for (final name in ["barnard/events", "barnard/debugEvents"]) {
      messenger.setMockMethodCallHandler(MethodChannel(name), (_) async => null);
    }
  });

  test("BLE retains the configured number of detections", () async {
    final client = await BarnardBleClient.create(
      config: const BarnardConfig(rssi: RssiConfig(bufferMaxSamples: 1)),
    );
    addTearDown(client.dispose);
    for (final rssi in [-60, -70]) {
      final received = client.events.first;
      await messenger.handlePlatformMessage(
        "barnard/events",
        const StandardMethodCodec().encodeSuccessEnvelope({
          "type": "detection",
          "timestamp": "2026-04-20T10:00:00.000Z",
          "rpid": "01${"a" * 32}",
          "reporterRpid": "01${"b" * 32}",
          "enin": 2948599,
          "formatVersion": 1,
          "rssi": rssi,
        }),
        null,
      );
      await received;
    }
    expect(client.getRssiSamples().single.rssi, -70);
  });

  test("invalid BLE capacity fails at creation", () async {
    await expectLater(
      BarnardBleClient.create(
        config: const BarnardConfig(rssi: RssiConfig(bufferMaxSamples: -1)),
      ),
      throwsRangeError,
    );
  });

  test("a null permission response cannot grant permissions", () async {
    final client = await BarnardBleClient.create();
    addTearDown(client.dispose);
    expect((await client.getPermissionStatus()).allGranted, isFalse);
    expect((await client.requestPermissions()).allGranted, isFalse);
  });

  test("missing debug timestamps reach the stream as errors", () async {
    final client = await BarnardBleClient.create();
    addTearDown(client.dispose);
    final result = expectLater(client.debugEvents, emitsError(isA<FormatException>()));
    await messenger.handlePlatformMessage(
      "barnard/debugEvents",
      const StandardMethodCodec().encodeSuccessEnvelope({"name": "sample"}),
      null,
    );
    await result;
    expect(client.getDebugBuffer(), isEmpty);
  });

  test("proof retains the hash sent to native across an await", () async {
    final identity = await BarnardBleIdentity.create();
    final hash = Uint8List(32)..first = 1;
    String? sent;
    messenger.setMockMethodCallHandler(const MethodChannel("barnard/identity"), (call) async {
      sent = (call.arguments as Map)["eventIdHash"] as String;
      return {
        "rpi": "aa" * 16,
        "signingPublicKey": "bb" * 33,
        "r": "cc" * 32,
        "s": "dd" * 32,
        "v": 1,
      };
    });
    final pending = identity.proveRpidOwnership(
      eventCode: "event",
      enin: 1,
      eventIdHash: hash,
    );
    hash.first = 2;
    final proof = await pending;
    expect(proof.eventIdHash.first, 1);
    expect(bytesToHex(proof.eventIdHash), sent);
  });

  test("proof lengths are checked before invoking native signing", () async {
    final identity = await BarnardBleIdentity.create();
    for (final length in [31, 33]) {
      await expectLater(
        identity.proveRpidOwnership(
          eventCode: "event",
          enin: 1,
          eventIdHash: Uint8List(length),
        ),
        throwsArgumentError,
      );
    }
    await expectLater(
      identity.proveRpidOwnership(
        eventCode: "event",
        enin: 1,
        eventIdHash: Uint8List(32),
        challenge: Uint8List(65536),
      ),
      throwsArgumentError,
    );
  });
}
