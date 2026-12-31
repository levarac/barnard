import runpy
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch


TOOLS = Path(__file__).resolve().parents[2] / "tools/barnard-scan"


class BleakError(Exception):
    pass


def load(name):
    modules = {name: MagicMock() for name in (
        "bleak", "bleak.backends.device", "bleak.backends.scanner", "bleak.exc"
    )}
    modules["bleak.exc"].BleakError = BleakError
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
        self.assertEqual(await self.probe(BleakError("Write Not Permitted"), OSError()), 1)

    async def test_requires_att_write_rejection(self):
        for error in (PermissionError("Operation not permitted"), OSError("0x03"),
                      BleakError("Read Not Permitted"), BleakError("0x0300")):
            self.assertEqual(await self.probe(error), 1)
        for message in ("Write Not Permitted", "CBATTErrorDomain Code=3", "ATT error 0x03"):
            self.assertEqual(await self.probe(BleakError(message)), 0)

    async def test_refused_display_id_needs_an_unjoined_peer(self):
        refused = BleakError("Read Not Permitted")
        for display_id, event_hash, expected in (
            (refused, b"", 0), (refused, b"12345678", 1), (refused, OSError(), 1),
            (BleakError("Unreachable"), b"", 1), (b"1234", b"12345678", 0),
        ):
            reads = [b"rpid", display_id, event_hash]
            self.assertEqual(await self.probe(BleakError("Write Not Permitted"), reads), expected)
