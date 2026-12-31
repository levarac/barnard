import runpy
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[1]
validates = runpy.run_path(str(SCRIPTS / "check-adoption-census-schema-contract.py"))["validates"]


class SchemaChecks(unittest.TestCase):
    def test_boolean_is_not_numeric(self):
        for schema in ({"const": 1}, {"enum": [1]}):
            self.assertFalse(validates(schema, True, SCRIPTS, {}))
            self.assertTrue(validates(schema, 1.0, SCRIPTS, {}))
