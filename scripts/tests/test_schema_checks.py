import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[1]
validates = runpy.run_path(str(SCRIPTS / "check-adoption-census-schema-contract.py"))["validates"]


class SchemaChecks(unittest.TestCase):
    def test_boolean_is_not_numeric(self):
        for schema in ({"const": 1}, {"enum": [1]}):
            self.assertFalse(validates(schema, True, SCRIPTS, {}))
            self.assertTrue(validates(schema, 1.0, SCRIPTS, {}))

    def test_integer_bounds_include_integral_floats(self):
        schema = {"type": "integer", "minimum": 1, "maximum": 2}
        self.assertTrue(validates(schema, 2.0, SCRIPTS, {}))
        for invalid in (True, 1.5, 0.0, 3.0):
            self.assertFalse(validates(schema, invalid, SCRIPTS, {}))

    def test_privacy_requires_schema_files(self):
        with tempfile.TemporaryDirectory() as directory:
            for root in (Path(directory), Path(directory) / "missing", Path(__file__)):
                result = subprocess.run(
                    [sys.executable, SCRIPTS / "check-schema-privacy-invariant.py",
                     "--schema-root", root], capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn(str(root), result.stderr)
