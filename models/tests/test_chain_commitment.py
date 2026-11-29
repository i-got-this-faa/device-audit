"""Independent CHAIN07 vector reconstruction; no EVM execution."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ChainCommitmentTests(unittest.TestCase):
    def test_signed_manifest_to_domain_vectors(self):
        audit = json.loads((ROOT / 'packages/contracts/fixtures/audit/v1-vectors.json').read_text())
        vector = next(v for v in audit['vectors'] if v['name'] == 'signed_manifest')
        m = vector['payload']
        fields = [m[k] for k in ('schema_version', 'deployment_id', 'manifest_id', 'commitment_id', 'blinding_nonce', 'policy_version', 'controller_key_id', 'created_at', 'expires_at')]
        fields.append(str(len(m['evidence'])))
        for e in m['evidence']:
            fields.extend(str(e[k]) for k in ('reference_id', 'schema_version', 'sha256', 'size_bytes', 'expires_at'))
        signing = b'device-audit/signature/v1\0'
        for field in fields:
            raw = field.encode('utf-8')
            signing += len(raw).to_bytes(4, 'big') + raw
        self.assertEqual(signing.hex(), vector['canonical_hex'])
        manifest = hashlib.sha256(signing + bytes.fromhex(m['signature'])).digest()
        blinded = hashlib.sha256(b'device-audit/audit-commitment/v1\0' + bytes.fromhex(m['commitment_id'] + m['blinding_nonce']) + manifest).digest()
        rows = json.loads((ROOT / 'contracts/fixtures/commitment/v1-vectors.json').read_text())
        self.assertEqual({row["name"] for row in rows}, {"base", "sepolia", "other_registry"})
        self.assertEqual(len(rows), 3)
        digests = set()
        for row in rows:
            self.assertEqual(row['manifest_sha256'], manifest.hex())
            self.assertEqual(row['blinded_sha256'], blinded.hex())
            self.assertEqual(row['commitment_id'], m['commitment_id'])
            raw = b'device-audit/evm-commitment/v1\0' + row['chain_id'].to_bytes(32, 'big') + bytes.fromhex(row['registry_address'][2:] + row['commitment_id']) + blinded
            self.assertEqual(row['encoded_hex'], raw.hex())
            digest = hashlib.sha256(raw).hexdigest()
            self.assertEqual(row['chain_sha256'], digest)
            digests.add(digest)
        self.assertEqual(len(digests), len(rows))
