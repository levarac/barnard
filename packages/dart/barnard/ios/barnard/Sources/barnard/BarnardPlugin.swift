import Flutter
import Foundation

public final class BarnardPlugin: NSObject, FlutterPlugin {
  private let controller: BarnardBleController
  private let identityController: BarnardIdentityController

  public override convenience init() {
    self.init(keyStorage: BarnardUserDefaultsKeyStorage())
  }

  private init(keyStorage: any BarnardCoreKeyStorage) {
    controller = BarnardBleController(keyStorage: keyStorage)
    identityController = BarnardIdentityController(keyStorage: keyStorage)
    super.init()
  }

  public static func register(with registrar: FlutterPluginRegistrar) {
    register(with: registrar, keyStorage: BarnardUserDefaultsKeyStorage())
  }

  /// Register once with the host's protected store for both sensing and signing.
  public static func register(
    with registrar: FlutterPluginRegistrar,
    keyStorage: any BarnardCoreKeyStorage
  ) {
    let instance = BarnardPlugin(keyStorage: keyStorage)

    let methods = FlutterMethodChannel(name: "barnard/methods", binaryMessenger: registrar.messenger())
    registrar.addMethodCallDelegate(instance, channel: methods)

    let events = FlutterEventChannel(name: "barnard/events", binaryMessenger: registrar.messenger())
    events.setStreamHandler(instance.controller.eventsStreamHandler)

    let debugEvents = FlutterEventChannel(name: "barnard/debugEvents", binaryMessenger: registrar.messenger())
    debugEvents.setStreamHandler(instance.controller.debugEventsStreamHandler)

    let identity = FlutterMethodChannel(name: "barnard/identity", binaryMessenger: registrar.messenger())
    registrar.addMethodCallDelegate(instance.identityController, channel: identity)
  }

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    controller.handle(call, result: result)
  }
}
