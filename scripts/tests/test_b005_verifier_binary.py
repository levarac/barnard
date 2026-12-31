import runpy
import subprocess
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "check-b005-verifier-binary.py"


class B005VerifierBinaryTest(unittest.TestCase):
    def test_wrong_pin_stops_before_execution(self):
        check = runpy.run_path(str(SCRIPT))["check"]
        with mock.patch("subprocess.run") as run:
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                check(SCRIPT, "00" * 32)
            run.assert_not_called()

    def test_receipt_requires_exact_fields_and_values(self):
        invoke = runpy.run_path(str(SCRIPT))["invoke"]
        expected = {"validFromEnin": 1}
        for output in ('{"validFromEnin":true}', '{"validFromEnin":2}',
                       '{"validFromEnin":1,"extra":1}', '{"validFromEnin":2,"validFromEnin":1}'):
            result = subprocess.CompletedProcess([], 0, output + "\n", "")
            with mock.patch("subprocess.run", return_value=result), self.assertRaises(ValueError):
                invoke(SCRIPT, "authority-v1", {}, expected)

    def test_rejection_requires_exact_status_and_output(self):
        invoke = runpy.run_path(str(SCRIPT))["invoke"]
        code = "B005_AUTH_INVALID_CONTEXT"
        for status, out, err in ((0, "", code), (1, "{}", code), (1, "", "OTHER")):
            result = subprocess.CompletedProcess([], status, out, err + "\n")
            with mock.patch("subprocess.run", return_value=result), self.assertRaises(ValueError):
                invoke(SCRIPT, "authority-v1", {}, code)

    def test_schedule_and_shipped_vectors(self):
        cases = list(runpy.run_path(str(SCRIPT))["cases"]())
        legacy = [case for case in cases if case[0] == "--verify-signed-envelope-stdin"]
        self.assertEqual(len(legacy), 2)
        success = [(request, receipt) for operation, request, receipt in cases
                   if operation == "authority-v1" and isinstance(receipt, dict)]
        self.assertEqual(len(success), 5)
        self.assertEqual({r["signerRole"] for _, r in success}, {"authority-direct", "delegate"})
        self.assertEqual(len({r["envelopeSha256Hex"] for _, r in success}), 5)
        for index, (request, receipt) in enumerate(success[-3:]):
            self.assertEqual(request["verificationEnin"], 6000000 + index)
            self.assertEqual(receipt["validFromEnin"], 6000000 + index)
            self.assertEqual(receipt["relayExpiresAtEnin"], 6000001 + index)
