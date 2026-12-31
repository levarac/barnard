#!/usr/bin/env python3
"""Exercise a pinned B005 verifier executable offline with public test fixtures."""

import argparse
import hashlib
import json
import runpy
import subprocess
from pathlib import Path


def context(event, key, role):
    definition = bytes.fromhex("11" * 32)
    start, end = 1799994000, 1800006299
    binding = (b"barnard-b005-authorization-context:v1\0" + definition + bytes.fromhex(event)
               + start.to_bytes(8, "big") + end.to_bytes(8, "big") + b"\x01"
               + bytes.fromhex(key) + bytes([int(role == "delegate")]))
    return dict(eventIdHex=event, definitionSha256Hex=definition.hex(),
                definitionValidFromUnixSeconds=start, definitionValidUntilUnixSeconds=end,
                contextDigestHex=hashlib.sha256(binding).hexdigest(),
                signers=[dict(publicKeyHex=key, role=role)])


def cases():
    generator = runpy.run_path(str(Path(__file__).with_name("b005-envelope-v2-generator.py")))
    data = json.loads(generator["FIXTURE"].read_text())
    vectors = generator["parse_vectors"](generator["TARGET"])
    generator["validate_ecdsa_profile"]()
    event, authority = vectors["event_id"], vectors["authority_public_key"]
    direct = context(event, authority, "authority-direct")
    operation = "authority-v1"

    def authorized(envelope, enin, auth, window):
        request = dict(kind="BARNARD_B005_AUTHORITY_VERIFY_REQUEST_V1", signedEnvelopeHex=envelope,
                       verificationEnin=enin, authorizationContext=auth)
        signer = auth["signers"][0]
        receipt = dict(kind="BARNARD_B005_AUTHORITY_VERIFIED_V1", eventIdHex=event,
                       envelopeSha256Hex=hashlib.sha256(bytes.fromhex(envelope)).hexdigest(),
                       authorizationContextDigestHex=auth["contextDigestHex"],
                       signerPublicKeyHex=signer["publicKeyHex"], signerRole=signer["role"], **window)
        return operation, request, receipt

    window = dict(validFromEnin=int(vectors["v1_valid_from_enin"]),
                  validThroughEnin=int(vectors["v1_valid_through_enin"]),
                  relayExpiresAtEnin=int(vectors["v1_relay_expires_at_enin"]))
    delegate = vectors["v2_delegate_public_key"]
    for name, auth in (("v1", direct), ("v2", context(event, delegate, "delegate"))):
        envelope = vectors[name + "_envelope"]
        yield ("--verify-signed-envelope-stdin", dict(signedEnvelopeHex=envelope, currentEnin=6000000),
               dict(kind="BARNARD_B005_VERIFIED_V1", eventIdHex=event, joinMode=0, **window))
        yield authorized(envelope, 6000000, auth, window)

    _, request, _ = authorized(vectors["v2_envelope"], 6000000, context(event, delegate, "delegate"), window)
    for wrong in (direct, context(event, delegate, "authority-direct")):
        yield operation, dict(request, authorizationContext=wrong), "B005_AUTH_SIGNER_UNAUTHORIZED"
    invalid = dict(request["authorizationContext"], contextDigestHex="00" * 32)
    yield operation, dict(request, authorizationContext=invalid), "B005_AUTH_INVALID_CONTEXT"
    yield operation, dict(request, verificationEnin=window["relayExpiresAtEnin"]), "B005_AUTH_SIGNED_WINDOW_EXPIRED"

    for enin in range(6000000, 6000003):
        item = dict(data["v1"], display_name="Synthetic Schedule", valid_from_enin=enin,
                    valid_through_enin=enin + 6, relay_expires_at_enin=enin + 1)
        envelope = generator["build_envelope"](data, item)
        yield authorized(envelope.hex(), enin, direct, dict(validFromEnin=enin,
                         validThroughEnin=enin + 6, relayExpiresAtEnin=enin + 1))


def unique_object(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate receipt field")
    return dict(pairs)


def invoke(binary, operation, request, expected):
    result = subprocess.run([str(binary), operation], input=json.dumps(request),
                            text=True, capture_output=True, timeout=30)
    if isinstance(expected, str):
        if (result.returncode, result.stdout, result.stderr) != (1, "", expected + "\n"):
            raise ValueError(f"{operation} did not reject with {expected}")
        return
    if result.returncode or result.stderr or result.stdout.count("\n") != 1 or not result.stdout.endswith("\n"):
        raise ValueError(f"{operation} failed or emitted unexpected output")
    receipt = json.loads(result.stdout, object_pairs_hook=unique_object)
    if json.dumps(receipt, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError(f"{operation} receipt mismatch")


def check(binary, pin):
    binary = binary.resolve(strict=True)
    if hashlib.sha256(binary.read_bytes()).hexdigest() != pin:
        raise ValueError("binary SHA-256 mismatch")
    count = 0
    for operation, request, expected in cases():
        invoke(binary, operation, request, expected)
        count += 1
    if count != 11:
        raise ValueError("incomplete verifier cases")
    print(f"Verified {count} cases with SHA-256 {pin}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        check(args.binary, args.sha256)
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")
