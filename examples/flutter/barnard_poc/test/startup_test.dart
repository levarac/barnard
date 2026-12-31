import "dart:async";
import "dart:convert";
import "dart:io";

import "package:barnard_poc/main.dart";
import "package:flutter/services.dart";
import "package:flutter/widgets.dart";
import "package:flutter_test/flutter_test.dart";

class _Documents extends Fake implements Directory {
  @override
  String get path => "Documents";

  @override
  bool existsSync() => true;
}

class _LogFile extends Fake implements File {
  _LogFile(this.failureMode);
  final FileMode? failureMode;

  @override
  String get path => "Documents/barnard-smoke.ndjson";

  @override
  Future<File> writeAsString(
    String contents, {
    FileMode mode = FileMode.write,
    Encoding encoding = utf8,
    bool flush = false,
  }) async {
    if (mode == failureMode) throw const FileSystemException("unwritable");
    return this;
  }
}

final class _LogIO extends IOOverrides {
  _LogIO([this.failureMode]);
  final FileMode? failureMode;

  @override
  Directory createDirectory(String path) => _Documents();

  @override
  File createFile(String path) => _LogFile(failureMode);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final calls = <String>[];
  const methods = MethodChannel("barnard/methods");
  const events = MethodChannel("barnard/events");
  const debug = MethodChannel("barnard/debugEvents");
  late Completer<Map<String, Object?>> permission;

  setUp(() {
    IOOverrides.global = _LogIO();
    calls.clear();
    messenger.setMockMethodCallHandler(methods, (call) async {
      calls.add(call.method);
      switch (call.method) {
        case "getMyDisplayId":
          return "1234abcd";
        case "getPermissionStatus":
          return permission.future;
        default:
          return null;
      }
    });
    for (final channel in [events, debug]) {
      messenger.setMockMethodCallHandler(channel, (call) async => null);
    }
  });

  tearDown(() {
    IOOverrides.global = null;
    for (final channel in [methods, events, debug]) {
      messenger.setMockMethodCallHandler(channel, null);
    }
  });

  testWidgets("unmount during permission lookup disposes the client once", (tester) async {
    permission = Completer<Map<String, Object?>>();
    await tester.pumpWidget(const MyApp());
    expect(calls, contains("getPermissionStatus"));
    await tester.pumpWidget(const SizedBox.shrink());
    permission.complete({});
    // Closing the event streams alternates between the real and the test event loop.
    for (var i = 0; i < 10; i++) {
      await tester.pump();
      await tester.runAsync(() => Future<void>.delayed(Duration.zero));
    }
    expect(tester.takeException(), isNull);
    expect(calls.where((call) => call == "dispose"), hasLength(1));
  });

  for (final mode in [FileMode.write, FileMode.append]) {
    testWidgets("log failure in $mode still initializes BLE", (tester) async {
      permission = Completer<Map<String, Object?>>();
      IOOverrides.global = _LogIO(mode);
      await tester.pumpWidget(const MyApp());
      expect(tester.takeException(), isNull);
      expect(calls, contains("getPermissionStatus"));
      permission.complete({});
      await tester.pump();
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  for (final role in ["Scan", "Advertise"]) {
    testWidgets("starts $role when only that role is available", (tester) async {
      // The test font is wider than the real one and would overflow the menu.
      tester.platformDispatcher.textScaleFactorTestValue = 0.5;
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      permission = Completer<Map<String, Object?>>();
      permission.complete({
        "canScan": role == "Scan",
        "canAdvertise": role == "Advertise",
        "permissions": <String, Object?>{},
        "requiredPermissions": <String>[],
        "missingPermissions": <String>[],
      });
      await tester.pumpWidget(const MyApp());
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(barnardControlMenuButtonKey));
      await tester.pumpAndSettle();
      await tester.tap(find.text("Start $role only"));
      await tester.pumpAndSettle();
      expect(calls, contains("start$role"));
      expect(calls, isNot(contains("startAuto")));
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }
}
