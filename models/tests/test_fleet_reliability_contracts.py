"""Validate the shared synthetic fleet reliability vectors against the schema."""
import unittest

from test_contract_conformance import CONTRACTS, load_catalogue
from test_envelope_contracts import strict_loads


class FleetReliabilityContractTests(unittest.TestCase):
    def test_shared_vectors(self):
        _, validators = load_catalogue()
        vectors = strict_loads((CONTRACTS / "fixtures/fleet-reliability/v1-vectors.json").read_text())["vectors"]
        for vector in vectors:
            with self.subTest(name=vector["name"]):
                payload = vector["payload"]
                self.assertEqual(validators[payload["schema_version"]].is_valid(payload), vector["schema_valid"])
