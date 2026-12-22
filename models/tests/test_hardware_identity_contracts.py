"""Hardware identity v1 schema and nullable serial fixtures."""
import unittest

from test_contract_conformance import CONTRACTS, load_catalogue
from test_envelope_contracts import strict_loads


class HardwareIdentityContractTests(unittest.TestCase):
    def test_shared_vectors(self):
        _, validators = load_catalogue()
        validator = validators["device-audit.hardware-identity.v1"]
        folder = CONTRACTS / "fixtures/hardware-identity"
        vectors = strict_loads((folder / "v1-vectors.json").read_text())["vectors"]
        for vector in vectors:
            with self.subTest(name=vector["name"]):
                self.assertEqual(validator.is_valid(vector["payload"]), vector["schema_valid"])
        for name in ("valid", "invalid"):
            with self.subTest(name=name):
                self.assertEqual(validator.is_valid(strict_loads((folder / f"{name}.json").read_text())), name == "valid")
