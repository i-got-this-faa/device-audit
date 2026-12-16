"""Signal coverage v1 schema shape checks."""
from pathlib import Path
import unittest

from test_contract_conformance import load_catalogue
from test_envelope_contracts import strict_loads

ROOT = Path(__file__).resolve().parents[2] / "packages/contracts"


class SignalCoverageContractTests(unittest.TestCase):
    def test_shared_vectors(self):
        _, validators = load_catalogue()
        vectors = strict_loads((ROOT / "fixtures/signal-coverage/v1-vectors.json").read_text())["vectors"]
        for vector in vectors:
            with self.subTest(name=vector["name"]):
                payload = vector["payload"]
                accepted = validators["device-audit.signal-coverage.v1"].is_valid(payload)
                self.assertEqual(accepted, vector["schema_valid"])
