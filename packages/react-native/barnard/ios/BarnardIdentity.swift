import CryptoKit
import Foundation
import React

/// Barnard per-event device signing identity (barnard#65).
///
/// A **module separate from the sensing client** (`Barnard`) — its own RN
/// native module, not part of `Barnard`. It shares the same on-device
/// `DeviceSecret` storage (`UserDefaults` key `barnard.rpidSeed`) as
/// `BarnardRpidGenerator`, so the signing identity is rooted in the same
/// secret as the sensing client's TEK, but the private signing key it
/// derives never crosses the RN bridge — only the public key and
/// signatures do.
@objc(BarnardIdentity)
class BarnardIdentity: NSObject {
  @objc static func requiresMainQueueSetup() -> Bool { false }

  @objc(signingPublicKey:resolve:reject:)
  func signingPublicKey(_ eventCode: String, resolve: RCTPromiseResolveBlock, reject: RCTPromiseRejectBlock) {
    let keyPair = BarnardSigning.deriveSigningKeyPair(deviceSecret: getOrCreateDeviceSecret(), eventCode: eventCode)
    resolve(keyPair.publicKeyCompressed.hexString)
  }

  @objc(sign:bytesHex:resolve:reject:)
  func sign(
    _ eventCode: String,
    bytesHex: String,
    resolve: RCTPromiseResolveBlock,
    reject: RCTPromiseRejectBlock
  ) {
    guard isHex(bytesHex) else {
      reject("E_SIGN", "Invalid hexadecimal bytes", nil)
      return
    }
    let keyPair = BarnardSigning.deriveSigningKeyPair(deviceSecret: getOrCreateDeviceSecret(), eventCode: eventCode)
    let messageHash = Data(SHA256.hash(data: hexToBytes(bytesHex)))
    let sig = BarnardSigning.signRecoverable(privateKey: keyPair.privateKey, messageHash32: messageHash)
    resolve([
      "r": sig.r.hexString,
      "s": sig.s.hexString,
      "v": sig.v,
    ])
  }

  @objc(proveRpidOwnership:enin:eventIdHashHex:challengeHex:resolve:reject:)
  func proveRpidOwnership(
    _ eventCode: String,
    enin: NSNumber,
    eventIdHashHex: String,
    challengeHex: String?,
    resolve: RCTPromiseResolveBlock,
    reject: RCTPromiseRejectBlock
  ) {
    guard let interval = UInt64(exactly: enin.doubleValue), interval <= 9_007_199_254_740_991 else {
      reject("E_PROVE_RPID_OWNERSHIP", "ENIN must be a non-negative safe integer", nil)
      return
    }
    guard eventIdHashHex.utf8.count == 64, isHex(eventIdHashHex),
          (challengeHex?.utf8.count ?? 0) <= 2 * 0xffff,
          challengeHex.map(isHex) ?? true else {
      reject("E_PROVE_RPID_OWNERSHIP", "Invalid event ID hash or challenge", nil)
      return
    }
    let proof = BarnardSigning.proveRpidOwnership(
      deviceSecret: getOrCreateDeviceSecret(),
      eventCode: eventCode,
      eventIdHash: hexToBytes(eventIdHashHex),
      enin: interval,
      challenge: challengeHex.map { hexToBytes($0) }
    )
    resolve([
      "rpi": proof.rpi.hexString,
      "signingPublicKey": proof.signingPublicKey.hexString,
      "r": proof.sig.r.hexString,
      "s": proof.sig.s.hexString,
      "v": proof.sig.v,
    ])
  }

  @objc(proveKeyBinding:displayIdHex:resolve:reject:)
  func proveKeyBinding(
    _ eventCode: String,
    displayIdHex: String,
    resolve: RCTPromiseResolveBlock,
    reject: RCTPromiseRejectBlock
  ) {
    guard displayIdHex.utf8.count == 8, isHex(displayIdHex) else {
      reject("E_PROVE_KEY_BINDING", "Invalid hexadecimal display ID", nil)
      return
    }
    let eventCodeHash = BarnardCrypto.computeEventCodeHash(eventCode)
    let sig = BarnardSigning.signKeyBinding(
      deviceSecret: getOrCreateDeviceSecret(),
      eventCode: eventCode,
      eventCodeHash: eventCodeHash,
      displayId: hexToBytes(displayIdHex)
    )
    resolve([
      "r": sig.r.hexString,
      "s": sig.s.hexString,
      "v": sig.v,
    ])
  }

  private func isHex(_ hex: String) -> Bool {
    hex.utf8.count.isMultiple(of: 2) && hex.utf8.allSatisfy {
      (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
    }
  }

  private func hexToBytes(_ hex: String) -> Data {
    var bytes = Data()
    var index = hex.startIndex
    while index < hex.endIndex {
      let next = hex.index(index, offsetBy: 2)
      bytes.append(UInt8(hex[index..<next], radix: 16)!)
      index = next
    }
    return bytes
  }

  // Same storage key as BarnardRpidGenerator.getOrCreateDeviceSecret — see
  // that class for the rationale (shared DeviceSecret, never exposed).
  private func getOrCreateDeviceSecret() -> Data {
    BarnardDeviceSecretStore.loadOrCreate()
  }
}
