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
}
