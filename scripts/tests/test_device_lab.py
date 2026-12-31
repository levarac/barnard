import shutil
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

    def test_marker_arrives_after_instrumentation(self):
        adb = self.executable("adb", """
case "$*" in
  devices) printf 'adv device\\nscan device\\n' ;;
  "-s adv logcat -v"*) echo BARNARD_SELF_DISPLAY_ID=1234abcd; echo BARNARD_ADVERTISING=true ;;
  "-s adv shell am instrument"*) exec sleep 10 ;;
  "-s scan logcat -v"*)
    until [ -f "$OUTPUT_DIR/done" ]; do sleep 0.05; done
    sleep 0.25
    echo BARNARD_SCAN_FOUND=true ;;
  "-s scan shell am instrument"*) echo 'OK (1 test)'; touch "$OUTPUT_DIR/done" ;;
esac
""")
        result = self.loop(GRADLEW=self.executable("build", "exit 0"), ADB=adb)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("RESULT=PASS", result.stdout)

    def test_relative_app_dir_outside_example(self):
        scripts = self.root / "example/scripts"
        scripts.mkdir(parents=True)
        runner = scripts / "run.sh"
        shutil.copyfile(LOOP.parents[2] / "macos-lab-runner/scripts/run.sh", runner)
        binary = self.executable("runner", 'echo "$1"')
        target = scripts.parent / "local build/LabRunner.app/Contents/MacOS/BarnardLabRunner"
        target.parent.mkdir(parents=True)
        shutil.copy(binary, target)
        self.executable("example/scripts/bundle.sh",
                        'echo "$APP_DIR/LabRunner.app/Contents/MacOS/BarnardLabRunner"')
        for skip in ("0", "1"):
            result = subprocess.run(
                ["bash", runner, "--help"], cwd=self.root,
                env={"APP_DIR": "local build", "SKIP_BUILD": skip},
                text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.strip(), "--help")
