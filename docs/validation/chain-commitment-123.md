# CHAIN07 #123 commitment encoding evidence

29 November 2026, Linux development environment. This is a shared-contract
specification change, not a deployed registry/adapter capability.

The [normative specification](../../contracts/commitment-v1.md) defines canonical
bytes, the nested signed-manifest digest binding, registry call/event shape,
and Base native-to-CT09 receipt mapping. The
[published synthetic vectors](../../contracts/fixtures/commitment/v1-vectors.json)
cover Base Mainnet, Base Sepolia and a second registry with the same input.
Their different digests demonstrate domain separation for these fixtures.

Go adapter tests compare exact preimages/digests and reject another configured
chain/registry, overflow, wrong version, truncation, suffixes, textual hex and
noncanonical typed fields. Independent contract-layout fixtures reconstruct the
Solidity packed layout and distinguish ABI address padding. Python reconstructs
canonical manifest signing bytes, M, the blinded digest and chain preimages.
Existing chain-policy observation fixtures exercise the finality/revert table.

Reproduce with:

```sh
python3 contracts/fixtures/commitment/generate.py
go test -race ./packages/contracts ./contracts/...
make check PYTHON=/path/to/pinned-test-environment/bin/python
make cross-build
make model-check PYTHON=/path/to/pinned-test-environment/bin/python
make contract-check PYTHON=/path/to/pinned-test-environment/bin/python
```

Install `models/test-requirements.txt` in the test environment. The initial
system-Python run lacked NumPy and the RFC3339 validator: model-check had four
failures and one import error; contract-check stopped on the malformed timestamp
fixture. Those runs are not passing evidence.

No Solidity compiler/EVM execution, native receipt resolver, signer custody,
live RPC/finality/reorganization, fee measurement or deployment was exercised.
Browser/device/service runs do not apply to this specification-only change.
Independent human review of the format and receipt mapping is pending in the
PR, and remains required before dependent consumers merge. Registry and adapter
implementation must attach their own runtime failure-path evidence.

Completed checks:

- `go test ./packages/contracts ./contracts/...`: passed.
- `go test -race ./packages/contracts ./contracts/...`: passed.
- `make model-check` with pinned dependencies: passed, 105 tests.
- `make contract-check` with pinned dependencies: passed, 367 golden vectors,
  81 wire cases, 30 reader versions; its targeted Python suite passed 21 tests.
- `make cross-build`: passed for Windows amd64 and Darwin arm64 with Go 1.27.1.
- `make check PYTHON=/tmp/device-audit-123-venv/bin/python`: passed, including
  Go vet, the full Go race suite, all 105 Python tests, controller-fake scenarios
  and Go formatting. The original system-Python `make check` passed its Go
  checks but failed at the missing Python dependencies described above.
