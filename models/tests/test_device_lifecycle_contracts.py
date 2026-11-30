"""Device lifecycle shape checks. The schema cannot prove authorization, that a
state matches its events, or that a key list has one open key."""
from pathlib import Path
import unittest

from test_contract_conformance import load_catalogue
from test_envelope_contracts import strict_loads

ROOT = Path(__file__).resolve().parents[2] / "packages/contracts"
VERSIONS = (
    "device-audit.device-lifecycle-request.v1",
    "device-audit.device-lifecycle-event.v1",
    "device-audit.device-lifecycle-history.v1",
)


class DeviceLifecycleContractTests(unittest.TestCase):
    def test_shared_vectors(self):
        _, validators = load_catalogue()
        vectors = strict_loads((ROOT / "fixtures/device-lifecycle/v1-vectors.json").read_text())["vectors"]
        self.assertTrue(vectors)
        for vector in vectors:
            with self.subTest(name=vector["name"]):
                accepted = any(validators[version].is_valid(vector["payload"]) for version in VERSIONS)
                self.assertEqual(accepted, vector["schema_valid"])
