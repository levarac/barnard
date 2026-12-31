// Use of this source code is governed by a BSD-style license.

import "package:barnard/barnard.dart";
import "package:barnard/mock_barnard.dart";
import "package:flutter_test/flutter_test.dart";

void main() {
  testWidgets("join and leave start fresh RSSI summaries", (tester) async {
    final mock = MockBarnard(
      simulatedPeerCount: 1,
      tickMs: 50,
      overrides: const MockBarnardOverrides(minPushIntervalMs: 60000),
    );
    final observations = <DetectionEvent>[];
    mock.events.listen((event) {
      if (event is DetectionEvent) observations.add(event);
    });
    try {
      await mock.startScan();
      await tester.pump(const Duration(milliseconds: 100));
      await mock.joinEvent("event");
      await tester.pump(const Duration(milliseconds: 100));
      await mock.leaveEvent();
      await tester.pump(const Duration(milliseconds: 100));
      expect(observations.map((e) => e.rssiSummary!.count), [1, 1, 1]);
    } finally {
      await mock.dispose();
    }
  });

  testWidgets("event bytes cannot mutate stored RSSI samples", (tester) async {
    final mock = MockBarnard(
      simulatedPeerCount: 1,
      tickMs: 50,
      config: const BarnardConfig(rssi: RssiConfig(bufferMaxSamples: 1)),
    );
    try {
      final next = mock.events.firstWhere((e) => e is DetectionEvent);
      await mock.startScan();
      await tester.pump(const Duration(milliseconds: 50));
      final event = await next as DetectionEvent;
      event.rpid.first = 99;
      expect(event.payloadRaw!.first, 1);
      event.payloadRaw!.first = 88;
      expect(mock.getRssiSamples().single.rpid.first, 1);
    } finally {
      await mock.dispose();
    }
  });

  test("mock capacity must be positive even without assertions", () {
    for (final capacity in [0, -1]) {
      expect(
        () => MockBarnard(
          overrides: MockBarnardOverrides(bufferMaxSamples: capacity),
        ),
        throwsRangeError,
      );
    }
  });
}
