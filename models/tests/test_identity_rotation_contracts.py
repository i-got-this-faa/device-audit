"""Identity rotation shape checks. The schema does not prove admission or possession."""
from pathlib import Path
import unittest

from test_contract_conformance import load_catalogue
from test_envelope_contracts import strict_loads

ROOT = Path(__file__).resolve().parents[2] / "packages/contracts"
VERSIONS = (
    "device-audit.signing-rotation.v1",
    "device-audit.network-rotation-start.v1",
    "device-audit.network-rotation.v1",
    "device-audit.network-rotation-challenge.v1",
    "device-audit.identity-rotation-receipt.v1",
)


class IdentityRotationContractTests(unittest.TestCase):
    def test_shared_vectors(self):
        _, validators = load_catalogue()
        vectors = strict_loads((ROOT / "fixtures/identity-rotation/v1-vectors.json").read_text())["vectors"]
        self.assertTrue(vectors)
        for vector in vectors:
            with self.subTest(name=vector["name"]):
                accepted = any(validators[version].is_valid(vector["payload"]) for version in VERSIONS)
                self.assertEqual(accepted, vector["schema_valid"])
