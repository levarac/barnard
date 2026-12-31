import subprocess
import tempfile
import unittest
from pathlib import Path


LOOP = Path(__file__).resolve().parents[2] / "examples/android-native/device-lab/run_two_device_loop.sh"


class DeviceLab(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def executable(self, name, script):
        path = self.root / name
        path.write_text("#!/bin/bash\n" + script)
        path.chmod(0o700)
        return str(path)

    def loop(self, **options):
        config = {
            "ADB": self.executable("fail", "exit 1"),
            "GRADLEW": self.executable("fail", "exit 1"),
            "OUTPUT_DIR": str(self.root),
            "APP_APK": str(LOOP),
            "TEST_APK": str(LOOP),
            "ADV_SERIAL": "adv",
            "SCAN_SERIAL": "scan",
            **options,
        }
        return subprocess.run(["bash", LOOP], env=config, text=True, capture_output=True, timeout=12)

    def test_huge_timeout(self):
        result = self.loop(SCAN_TIMEOUT_SECONDS="9" * 60)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("SCAN_TIMEOUT_SECONDS must", result.stdout)
        self.assertNotIn("build app", result.stdout)

    def test_term_stops_after_cleanup(self):
        build = self.executable("build", 'kill -TERM "$PPID"')
        adb = self.executable("adb", 'echo "$*" >> "$OUTPUT_DIR/calls"\nexit 0')
        result = self.loop(GRADLEW=build, ADB=adb, TEST_APK="absent")
        self.assertEqual(result.returncode, 143, result.stdout)
        calls = (self.root / "calls").read_text()
        self.assertEqual(calls.count("force-stop"), 2)
        self.assertNotIn("reconnect", calls)
