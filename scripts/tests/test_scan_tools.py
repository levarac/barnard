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

    async def probe(self, error, read_error=None):
        module = load("write_reject_test.py")
        client = module["BleakClient"].return_value.__aenter__.return_value
        client.read_gatt_char = AsyncMock(return_value=b"test", side_effect=read_error)
        client.write_gatt_char = AsyncMock(side_effect=error)
        return await module["_probe"](MagicMock(address="test"))

    async def test_failed_read_fails_probe(self):
        self.assertEqual(await self.probe(Exception("Write Not Permitted"), OSError()), 1)
