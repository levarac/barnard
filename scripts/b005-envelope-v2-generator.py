#!/usr/bin/env python3
"""Regenerate and independently sanity-check the committed B005 v2 vectors."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import unicodedata
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "scripts/b005-envelope-v2-fixtures.json"
TARGET = ROOT / "test-vectors/b005-envelope-v2.txt"
SECP_VECTOR = ROOT / "test-vectors/secp256k1-ecdsa-v1.txt"


P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (55066263022277343669578718895168534326250603453777594175500187360389116729240,
     32670510020758816978083085130507043184471273380659243275938904335757337482424)
ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61),
       (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
RC = (1, 0x8082, 0x800000000000808A, 0x8000000080008000,
      0x808B, 0x80000001, 0x8000000080008081, 0x8000000000008009,
      0x8A, 0x88, 0x80008009, 0x8000000A, 0x8000808B, 0x800000000000008B,
      0x8000000000008089, 0x8000000000008003, 0x8000000000008002,
      0x8000000000000080, 0x800A, 0x800000008000000A, 0x8000000080008081,
      0x8000000000008080, 0x80000001, 0x8000000080008008)
MASK = (1 << 64) - 1


def rotl(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (64 - amount))) & MASK if amount else value


def keccak_f(a: list[int]) -> None:
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(a[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    padded.extend(b"\0" * ((rate - len(padded) % rate - 1) % rate))
    padded.append(0x80)
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:i * 8 + 8], "little")
        keccak_f(state)
    return b"".join(value.to_bytes(8, "little") for value in state)[:32]


def point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    if left[0] == right[0] and (left[1] + right[1]) % P == 0:
        return None
    if left == right:
        slope = (3 * left[0] * left[0]) * pow(2 * left[1], P - 2, P) % P
    else:
        slope = (right[1] - left[1]) * pow(right[0] - left[0], P - 2, P) % P
    x = (slope * slope - left[0] - right[0]) % P
    return x, (slope * (left[0] - x) - left[1]) % P


def point_mul(scalar, point=G):
    result = None
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def decompress_public_key(encoded: bytes):
    assert len(encoded) == 33 and encoded[0] in (2, 3)
    x = int.from_bytes(encoded[1:], "big")
    assert x < P
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if (y & 1) != (encoded[0] & 1):
        y = P - y
    assert (y * y - x * x * x - 7) % P == 0
    return x, y


def compress_public_key(point) -> bytes:
    return bytes([2 | (point[1] & 1)]) + point[0].to_bytes(32, "big")


def recover_public_key(digest: bytes, signature: bytes) -> bytes:
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    recovery_id = signature[64]
    assert 1 <= r < N and 1 <= s <= N // 2 and recovery_id in (0, 1)
    r_point = decompress_public_key(bytes([2 | recovery_id]) + r.to_bytes(32, "big"))
    recovered = point_mul(pow(r, N - 2, N), point_add(point_mul(s, r_point), point_mul((-int.from_bytes(digest, "big")) % N)))
    return compress_public_key(recovered)


def parse_vectors(path: Path) -> dict[str, str]:
    values = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            key, value = line.split("=", 1)
            values[key] = value
    return values


def build_envelope(common: dict, item: dict, certificate: bytes = b"") -> bytes:
    name = item["display_name"].encode()
    body = (
        b"\x01" + bytes.fromhex(common["registrar"] + common["anchor_operator"] + common["nonce"])
        + b"\x01" + bytes.fromhex(common["authority_public_key"])
        + b"\x00" + int(item["enin_seconds"]).to_bytes(2, "big")
        + int(item["valid_from_enin"]).to_bytes(4, "big")
        + int(item["valid_through_enin"]).to_bytes(4, "big")
        + int(item["relay_expires_at_enin"]).to_bytes(4, "big")
        + b"\x02" + bytes.fromhex(common["event_code_hash"])
        + bytes([len(name)]) + name + bytes([len(certificate)]) + certificate
    )
    digest = hashlib.sha256(common["domain_separation_tag"].encode() + body).digest()
    return body + sign_digest(item["test_scalar"], digest)


def sign_digest(scalar: int, digest: bytes, *, reject_first=False) -> bytes:
    """RFC 6979 for public test fixtures only. Input is already hashed."""
    if len(digest) != 32 or not 0 < scalar < N:
        raise ValueError("invalid test scalar or digest length")
    z = int.from_bytes(digest, "big") % N
    seed = scalar.to_bytes(32, "big") + z.to_bytes(32, "big")
    key, value = bytes(32), b"\x01" * 32
    for tag in (b"\x00", b"\x01"):
        key = hmac.digest(key, value + tag + seed, "sha256")
        value = hmac.digest(key, value, "sha256")
    while True:
        value = hmac.digest(key, value, "sha256")
        k = int.from_bytes(value, "big")
        if 0 < k < N and not reject_first:
            x, y = point_mul(k)
            r = x % N
            s = pow(k, -1, N) * (z + r * scalar) % N
            if r and s:
                if x >= N:
                    raise ValueError("unsupported recovery id")
                v = y & 1
                if s > N // 2:
                    s, v = N - s, v ^ 1
                return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])
        # RFC 6979 section 3.2.h continues from the current K and V.
        reject_first = False
        key = hmac.digest(key, value + b"\x00", "sha256")
        value = hmac.digest(key, value, "sha256")


def render_profile() -> str:
    validate_ecdsa_profile()
    values = parse_vectors(SECP_VECTOR)
    marker = "# Generated by scripts/b005-envelope-v2-generator.py --secp256k1"
    original = SECP_VECTOR.read_text().partition(marker)[0].rstrip()
    lines = [original, "", marker,
             "# retry forces rejection of candidate zero, then signs with candidate one."]
    for name, digest in (("order", N.to_bytes(32, "big")),
                         ("above_order", (N + 1).to_bytes(32, "big")),
                         ("retry", bytes.fromhex(values["message_hash"]))):
        sig = sign_digest(int(values["private_key_valid"], 16), digest, reject_first=name == "retry")
        lines.extend([f"{name}_hash={digest.hex()}", f"{name}_r={sig[:32].hex()}",
                      f"{name}_s={sig[32:64].hex()}", f"{name}_v={sig[64]}"])
    return "\n".join(lines) + "\n"


def validate_ecdsa_profile() -> None:
    values = parse_vectors(SECP_VECTOR)
    digest = bytes.fromhex(values["message_hash"])
    public_key = bytes.fromhex(values["public_key_compressed"])
    r = int(values["expected_r"], 16)
    s = int(values["expected_s"], 16)
    recovery_id = int(values["expected_v"])
    w = pow(s, N - 2, N)
    point = point_add(point_mul(r * w % N, decompress_public_key(public_key)), point_mul(int.from_bytes(digest, "big") * w % N))
    assert point is not None and point[0] % N == r
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([recovery_id])
    if sign_digest(int(values["private_key_valid"], 16), digest) != signature:
        raise AssertionError("ECDSA profile r, s or v mismatch")
    assert recover_public_key(digest, signature) == public_key


def kid(key: bytes) -> bytes:
    return hashlib.sha256(b"levarac:cose-kid:v1\0" + key).digest()[:8]


def certificate_digest(protected: bytes, payload: bytes) -> bytes:
    return hashlib.sha256(b"\x84\x6aSignature1\x58\x3d" + protected + b"\x40\x58\x58" + payload).digest()


def build_certificate(data: dict) -> bytes:
    item = data["v2"]
    protected = (bytes.fromhex("a301382e03782c") + b"application/vnd.levarac.delegation-cert+cbor"
                 + b"\x04\x48" + kid(bytes.fromhex(data["authority_public_key"])))
    payload = (bytes.fromhex("a60101025820" + data["event_id"] + "035821" + item["delegate_public_key"])
               + bytes.fromhex("0401051a") + item["enin_start"].to_bytes(4, "big")
               + b"\x06\x1a" + item["enin_end"].to_bytes(4, "big"))
    signature = sign_digest(data["v1"]["test_scalar"], certificate_digest(protected, payload))
    return b"\xd2\x84\x58\x3d" + protected + b"\xa0\x58\x58" + payload + b"\x58\x40" + signature[:64]


def parse_certificate(cert: bytes, keys, event_id: bytes, current: int):
    """Decode the fixed-width COSE profile used by the delegate fixture."""
    assert len(cert) == 222 and cert[:4] == bytes.fromhex("d284583d")
    assert cert[65:68] == bytes.fromhex("a05858") and cert[156:158] == b"\x58\x40"
    protected, payload = cert[4:65], cert[68:156]
    assert protected[:-8] == bytes.fromhex("a301382e03782c") + b"application/vnd.levarac.delegation-cert+cbor\x04\x48"
    matches = [key for key in keys if kid(key) == protected[-8:]]
    assert len(matches) == 1
    assert payload[:6] == bytes.fromhex("a60101025820") and payload[6:38] == event_id
    assert payload[38:41] == bytes.fromhex("035821")
    delegate = payload[41:74]
    decompress_public_key(delegate)
    assert payload[74:78] == bytes.fromhex("0401051a") and payload[82:84] == b"\x06\x1a"
    assert int.from_bytes(payload[78:82], "big") <= current <= int.from_bytes(payload[84:], "big"), "certificate window"
    return delegate, matches[0], certificate_digest(protected, payload)


def verify_container(container: bytes, current: int):
    """Check a conformance container offline, before comparing it to the fixture."""
    assert container[:1] == b"\x03", "format"
    assert 4 <= len(container) <= 512 and int.from_bytes(container[2:4], "big") == len(container) - 4, "length"
    assert container[1] <= 2, "hop"
    body, signature = container[4:-65], container[-65:]
    assert len(body) >= 134 and body[0] == 1
    count = body[73]
    assert 1 <= count <= 8
    end = 74 + 33 * count
    assert len(body) >= end + 27
    keys = [body[i:i+33] for i in range(74, end, 33)]
    assert keys == sorted(set(keys))
    for key in keys:
        decompress_public_key(key)
    fields = body[end:]
    assert fields[0] in (0, 1) and fields[1:3] != bytes(2) and fields[15] == 2
    size = fields[24]
    assert 1 <= size <= 64 and len(fields) >= 26 + size
    cert = fields[26 + size:]
    assert len(cert) == fields[25 + size]
    name = fields[25:25 + size].decode("utf-8")
    assert unicodedata.normalize("NFC", name) == name
    assert all(ord(c) > 31 and ord(c) != 127 for c in name)

    key_set = b"\xa3\x01\x01\x02" + bytes([0x80 | count]) + b"".join(b"\x58\x21" + k for k in keys) + b"\x03\x01"
    digest = hashlib.sha256(b"levarac:event-key-set-digest:v1\0" + key_set).digest()
    event_id = keccak256(keccak256(b"levarac:event:v1") + bytes(12) + body[1:21]
                         + bytes(12) + body[21:73] + digest)
    if cert:
        delegate, issuer, cert_digest = parse_certificate(cert, keys, event_id, current)
    if fields[0] == 0:
        assert hashlib.sha256(event_id.hex().encode()).digest()[:8] == fields[16:24]
    start, through, expires = (int.from_bytes(fields[i:i+4], "big") for i in (3, 7, 11))
    assert start <= current < expires <= through and expires - start <= 12, "signed window"

    if cert:
        assert any(recover_public_key(cert_digest, cert[-64:] + bytes([v])) == issuer for v in (0, 1))
    signer = recover_public_key(hashlib.sha256(b"barnard-b005-event-info:v1" + body).digest(), signature)
    assert signer in ([delegate] if cert else keys), "unexpected envelope signer"
    return event_id.hex(), signer.hex(), digest.hex()


def validate(common: dict, v1: bytes, v2: bytes):
    assert keccak256(b"") == bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    assert len(v1) == 256 and len(v2) == 438
    containers = []
    for hop, envelope, expected_key in ((0, v1, common["authority_public_key"]), (1, v2, common["delegate_public_key"])):
        container = bytes([3, hop]) + len(envelope).to_bytes(2, "big") + envelope
        assert verify_container(container, 6000000) == (common["event_id"], expected_key, common["event_key_set_digest"])
        containers.append(container)
    prefix = bytes.fromhex(common["negative_census_v2_prefix"])
    try:
        verify_container(prefix.ljust(340, b"\x00"), 6000000)
    except AssertionError as error:
        if str(error) != "format":
            raise
    else:
        raise AssertionError("accepted census payload")
    return containers


def render(data: dict) -> str:
    validate_ecdsa_profile()
    common = data
    key_set = "a3010102815821" + common["authority_public_key"] + "0301"
    digest = hashlib.sha256(b"levarac:event-key-set-digest:v1\0" + bytes.fromhex(key_set)).hexdigest()
    certificate = build_certificate(data)
    v1 = build_envelope(common, data["v1"])
    v2 = build_envelope(common, {**data["v1"], **data["v2"]}, certificate)
    c1, c2 = validate({**common, "event_key_set_digest": digest,
                       "delegate_public_key": data["v2"]["delegate_public_key"]}, v1, v2)
    return "\n".join([
        "# B005 v2 signed envelope conformance vectors (barnard issue 122, spec 134 relay)",
        "# Format: see test-vectors/README.md. Hex is lowercase, no 0x.", "#",
        "# Provenance: computed by an independent reference implementation (pure-Python",
        "# secp256k1 + RFC 6979 + low-S), not by the Swift native origin, so the two",
        "# platform implementations are not grading their own homework. That reference",
        "# was first validated against this repository's own committed",
        "# secp256k1-ecdsa-v1.txt vector, reproducing its expected_r, expected_s and",
        "# expected_v exactly. Same rationale as secp256k1-ecdsa-v1.txt itself.", "#",
        "# Every value below is independently recomputable: the key-set digest is a",
        "# SHA-256, the event id is a keccak-256 over a fixed 160-byte preimage, the",
        "# open code is lowercase hex of the event id, the COSE kid is a SHA-256 over a",
        "# domain-prefixed public key, and both signatures verify by public-key",
        "# recovery against keys carried in the envelope.",
        "# Shared fixture identity with levarac/parallax positive/event-definition-v1.json",
        "# and positive/delegation-cert-v1.json: the eventId below is byte-identical to theirs.", "",
        "# --- shared event identity (all recomputable offline) ---",
        "domain_separation_tag=" + data["domain_separation_tag"],
        "registrar=" + data["registrar"], "anchor_operator=" + data["anchor_operator"], "nonce=" + data["nonce"],
        "authority_public_key=" + data["authority_public_key"], "event_key_set_bytes=" + key_set,
        "event_key_set_digest=" + digest, "event_id=" + data["event_id"], "open_code_v1=" + data["event_id"],
        "event_code_hash=" + data["event_code_hash"], "cose_kid_domain=levarac:cose-kid:v1\\0", "cose_kid_authority=" + kid(bytes.fromhex(data["authority_public_key"])).hex(), "",
        "# --- vector 1: authority-direct mode (cert_length = 0), hop 0 ---",
        "v1_join_mode=0", "v1_enin_seconds=" + str(data["v1"]["enin_seconds"]),
        "v1_valid_from_enin=" + str(data["v1"]["valid_from_enin"]), "v1_valid_through_enin=" + str(data["v1"]["valid_through_enin"]),
        "v1_relay_expires_at_enin=" + str(data["v1"]["relay_expires_at_enin"]), "v1_display_name=" + data["v1"]["display_name"],
        "v1_display_name_bytes=" + str(len(data["v1"]["display_name"].encode())),
        "v1_signature_digest=" + hashlib.sha256(b"barnard-b005-event-info:v1" + v1[:-65]).hexdigest(),
        "v1_signature_r_s_v=" + v1[-65:].hex(), "v1_envelope=" + v1.hex(), "v1_envelope_length=" + str(len(v1)), "v1_container=" + c1.hex(), "v1_container_length=" + str(len(c1)), "",
        "# --- vector 2: delegate mode, cert byte-identical to the parallax bundle copy, hop 1 ---",
        "v2_delegation_cert=" + certificate.hex(), "v2_delegation_cert_length=" + str(len(certificate)),
        "v2_delegate_public_key=" + data["v2"]["delegate_public_key"], "v2_display_name=" + data["v2"]["display_name"],
        "v2_display_name_bytes=" + str(len(data["v2"]["display_name"].encode())),
        "v2_signature_digest=" + hashlib.sha256(b"barnard-b005-event-info:v1" + v2[:-65]).hexdigest(),
        "v2_signature_r_s_v=" + v2[-65:].hex(), "v2_envelope=" + v2.hex(), "v2_envelope_length=" + str(len(v2)), "v2_container=" + c2.hex(), "v2_container_length=" + str(len(c2)), "",
        "# --- negative: census v2 payload must not parse as a relay container ---",
        "# Census v2 (specs/123-128) begins 0x02; a relay container begins 0x03. Even if the",
        "# leading byte were accepted, the length field would not end at the value boundary.",
        "neg_census_v2_payload_length=340", "neg_census_v2_prefix=" + data["negative_census_v2_prefix"], "neg_census_v2_expected=reject_format_version", "",
    ])


def main() -> int:
    if not __debug__:
        raise SystemExit("Vector checks require Python assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--secp256k1", action="store_true", help="render the ECDSA profile instead")
    args = parser.parse_args()
    text = render_profile() if args.secp256k1 else render(json.loads(FIXTURE.read_text()))
    if args.check:
        return 0 if text.encode() == (SECP_VECTOR if args.secp256k1 else TARGET).read_bytes() else 1
    if args.output:
        args.output.write_text(text)
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
