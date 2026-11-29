"""Regenerate public synthetic CHAIN07 vectors; no chain access."""
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[3]
audit = json.loads((root / 'packages/contracts/fixtures/audit/v1-vectors.json').read_text())
m = next(v for v in audit['vectors'] if v['name'] == 'signed_manifest')
p = m['payload']
manifest_digest = hashlib.sha256(bytes.fromhex(m['canonical_hex']) + bytes.fromhex(p['signature'])).digest()
blinded = hashlib.sha256(b'device-audit/audit-commitment/v1\0' + bytes.fromhex(p['commitment_id'] + p['blinding_nonce']) + manifest_digest).digest()
vectors = []
for name, chain, address in [('base', 8453, '11'*20), ('sepolia', 84532, '11'*20), ('other_registry', 8453, '22'*20)]:
    raw = b'device-audit/evm-commitment/v1\0' + chain.to_bytes(32, 'big') + bytes.fromhex(address + p['commitment_id']) + blinded
    vectors.append(dict(name=name, chain_id=chain, registry_address='0x'+address, commitment_id=p['commitment_id'], manifest_sha256=manifest_digest.hex(), blinded_sha256=blinded.hex(), encoded_hex=raw.hex(), chain_sha256=hashlib.sha256(raw).hexdigest()))
Path(__file__).with_name('v1-vectors.json').write_text(json.dumps(vectors, indent=2)+'\n')
