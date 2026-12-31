import runpy
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch


TOOLS = Path(__file__).resolve().parents[2] / "tools/barnard-scan"


def load(name):
    modules = {name: MagicMock() for name in (
        "bleak", "bleak.backends.device", "bleak.backends.scanner", "bleak.exc"
    )}
    with patch.dict(sys.modules, modules):
        return runpy.run_path(str(TOOLS / name))


class ScanTools(unittest.IsolatedAsyncioTestCase):
    def test_default_enin(self):
        enin = load("barnard_scan.py")["_enin_from_timestamp"]
        for seconds, expected in ((299, 0), (300, 1), (599, 1), (600, 2)):
            self.assertEqual(enin(datetime.fromtimestamp(seconds, timezone.utc)), expected)
