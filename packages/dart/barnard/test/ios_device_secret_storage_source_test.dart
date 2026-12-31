import "dart:io";

import "package:test/test.dart";

void main() {
  test("iOS plugin forwards one device secret store to both controllers", () {
    const String root = "ios/barnard/Sources/barnard";
    final String plugin = File("$root/BarnardPlugin.swift").readAsStringSync();
    final String controller = File(
      "$root/BarnardBleController.swift",
    ).readAsStringSync();

    expect(plugin, contains("BarnardPlugin(keyStorage: keyStorage)"));
    expect(plugin, contains("BarnardBleController(keyStorage: keyStorage)"));
    expect(plugin, contains("BarnardIdentityController(keyStorage: keyStorage)"));
    expect(controller, contains("BarnardRpidGenerator(keyStorage: keyStorage)"));
    for (final String name in <String>[
      "BarnardRpidGenerator",
      "BarnardIdentityController",
    ]) {
      final String source = File("$root/$name.swift").readAsStringSync();
      expect(source, contains('deviceSecretKey = "barnard.rpidSeed"'));
      expect(source, contains("storage: keyStorage"));
    }
  });
}
