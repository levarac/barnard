#!/usr/bin/env python3

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
MODULE_SPEC = importlib.util.spec_from_file_location(
    "b005_generator", ROOT / "scripts/b005-envelope-v2-generator.py"
)
GENERATOR = importlib.util.module_from_spec(MODULE_SPEC)
sys.modules[MODULE_SPEC.name] = GENERATOR
MODULE_SPEC.loader.exec_module(GENERATOR)


class B005EnvelopeVectorGeneratorTest(unittest.TestCase):
    def test_digest_and_retry_vectors(self):
        values = GENERATOR.parse_vectors(GENERATOR.SECP_VECTOR)
        for name, digest in (("order", GENERATOR.N), ("above_order", GENERATOR.N + 1),
                             ("retry", int(values["message_hash"], 16))):
            self.assertEqual(values[name + "_hash"], f"{digest:064x}")
        self.assertNotEqual(values["retry_r"], values["expected_r"])
        self.assertEqual(GENERATOR.render_profile(), GENERATOR.SECP_VECTOR.read_text())

    def test_regeneration_needs_no_signature_or_certificate_bytes(self):
        data = json.loads(GENERATOR.FIXTURE.read_text())
        for name in ("v1", "v2"):
            data[name].pop("signature", None)
        data["v2"].pop("delegation_cert", None)
        self.assertEqual(GENERATOR.render(data).encode(), GENERATOR.TARGET.read_bytes())

    def test_profile_checks_signing_input(self):
        values = GENERATOR.parse_vectors(GENERATOR.SECP_VECTOR)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.txt"
            path.write_text(GENERATOR.SECP_VECTOR.read_text().replace(
                values["private_key_valid"], f"{2:064x}", 1))
            with mock.patch.object(GENERATOR, "SECP_VECTOR", path):
                with self.assertRaisesRegex(AssertionError, "profile"):
                    GENERATOR.validate_ecdsa_profile()

    def test_invalid_fixture_fields_reject_before_recovery(self):
        for field, value in (("enin_seconds", 0), ("display_name", "\x00" * 58),
                             ("display_name", "e\u0301" + "x" * 55)):
            with self.subTest(field=field, value=value):
                data = json.loads(GENERATOR.FIXTURE.read_text())
                data["v1"][field] = value
                with self.assertRaises(AssertionError):
                    GENERATOR.render(data)

    def test_container_and_window_rejections(self):
        values = GENERATOR.parse_vectors(GENERATOR.TARGET)
        for name in ("v1", "v2"):
            container = bytes.fromhex(values[name + "_container"])
            for bad, enin, reason in (
                (b"\x02" + container[1:], 6000000, "format"),
                (container[:1] + b"\x03" + container[2:], 6000000, "hop"),
                (container[:-1], 6000000, "length"),
                (container, 5999989, "window"),
                (container, 6000002, "window"),
            ):
                with self.subTest(name=name, reason=reason):
                    with mock.patch.object(GENERATOR, "recover_public_key", side_effect=RuntimeError):
                        with self.assertRaisesRegex(AssertionError, reason):
                            GENERATOR.verify_container(bad, enin)

    def test_container_signatures_and_lease_edges(self):
        values = GENERATOR.parse_vectors(GENERATOR.TARGET)
        for name in ("v1", "v2"):
            container = bytes.fromhex(values[name + "_container"])
            for current in (5999990, 6000001):
                with self.subTest(name=name, current=current):
                    self.assertEqual(GENERATOR.verify_container(container, current)[0], values["event_id"])
            for offset in (-1, -65):
                mutated = bytearray(container)
                mutated[offset] ^= 1
                with self.subTest(name=name, offset=offset), self.assertRaises(AssertionError):
                    GENERATOR.verify_container(bytes(mutated), 6000000)

    def test_check_mode_reproduces_committed_vectors(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/b005-envelope-v2-generator.py"), "--check"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_signature_mutation_is_rejected(self):
        data = json.loads((ROOT / "scripts/b005-envelope-v2-fixtures.json").read_text())
        envelope = GENERATOR.build_envelope(data, data["v1"])
        delegate = GENERATOR.build_envelope(
            data, {**data["v1"], **data["v2"]}, GENERATOR.build_certificate(data)
        )
        common = {
            **data,
            "event_key_set_digest": "cba59e50c7666ef2468a14f2e53f04decfd078933cd245a9a2d77532eb23b700",
            "delegate_public_key": data["v2"]["delegate_public_key"],
        }
        GENERATOR.validate(common, envelope, delegate)
        mutated = envelope[:-1] + bytes([envelope[-1] ^ 1])
        with self.assertRaisesRegex(AssertionError, "unexpected envelope signer"):
            GENERATOR.validate(common, mutated, delegate)

    def test_profile_rejects_wrong_recovery_id(self):
        source = GENERATOR.SECP_VECTOR.read_text()
        expected_v = GENERATOR.parse_vectors(GENERATOR.SECP_VECTOR)["expected_v"]
        wrong_v = "1" if expected_v == "0" else "0"
        mutated = source.replace(
            f"expected_v={expected_v}",
            f"expected_v={wrong_v}",
            1,
        )
        self.assertNotEqual(source, mutated)

        with tempfile.TemporaryDirectory() as directory:
            vector = Path(directory) / "secp256k1-ecdsa-v1.txt"
            vector.write_text(mutated)
            with mock.patch.object(GENERATOR, "SECP_VECTOR", vector):
                with self.assertRaises(AssertionError):
                    GENERATOR.validate_ecdsa_profile()

    def test_workflow_path_filters_name_only_existing_inputs(self):
        workflow = (ROOT / ".github/workflows/b005-envelope-vectors.yml").read_text()
        pull_request, push = workflow.split("jobs:", 1)[0].split("  push:", 1)
        for path in (
            "scripts/b005-envelope-v2-generator.py",
            "scripts/b005-envelope-v2-fixtures.json",
            "scripts/tests/test_b005_envelope_v2_generator.py",
            "test-vectors/b005-envelope-v2.txt",
            ".github/workflows/b005-envelope-vectors.yml",
        ):
            for event, trigger in (("pull_request", pull_request), ("push", push)):
                with self.subTest(event=event, path=path):
                    self.assertIn(f'      - "{path}"', trigger.splitlines())
            self.assertTrue((ROOT / path).exists(), path)


if __name__ == "__main__":
    unittest.main()
