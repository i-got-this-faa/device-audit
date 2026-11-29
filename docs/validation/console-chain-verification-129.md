# Console chain receipt and finality verification, WEB10 #129

Record for [issue #129](https://github.com/i-got-this-faa/device-audit/issues/129),
building on [CHAIN06 #127](chain-receipt-verification-127.md) and
[WEB09 #125](console-audit-lifecycle-125.md). Browser evidence only: the
verification route itself was exercised in #127 (PostgreSQL and local Anvil).

## Behavior

`/console/audit-manifests/{id}` (administrator only) has a "Chain receipt and
finality" panel. On load and on each "Verify now" press, `console.js` calls
`GET /console/api/audit-manifests/{id}/anchor/verification` and renders the
fresh report. Nothing is cached in the browser or taken from a stored
`anchor_state`. A "Checking…" state shows while the request runs, and a stale
response from an earlier press is ignored.

The panel shows the verdict and reason, off-chain evidence status, anchor state,
chain adapter, commitment ID, recomputed chain commitment, transaction
reference, local finality verification time, check time, scope and per-reference
results. It renders only the report fields above (via `textContent`), so no raw
evidence, device identifiers beyond reference IDs, or signer keys appear.

| Case | Label, state |
| --- | --- |
| `verified` | Finalized and verified (current) |
| `pending` | Pending finality (amber) |
| `reverted` | Reverted (red) |
| `wrong_digest` | Digest mismatch (red) |
| `wrong_chain` | Wrong chain or contract (red) |
| `evidence_missing` | Evidence missing (red) |
| `evidence_expired` | Evidence expired (red) |
| `evidence_invalid` | Evidence invalid (red) |
| `unverified` | Not verified (amber) |
| HTTP 401/403/404/503/other, network failure | Distinct messages; never shown as a verdict |

Every verdict states that verification covers integrity and finality only and
that endpoint truthfulness is `not_established`.

## Evidence

- `make browser-check` (`apps/web-console/tests/browser.mjs`, Chromium): the
  unmocked call against the test controller (no verifier mounted) shows "Manifest
  or verifier not found" and no verdict; nine mocked reports each render a
  distinct label and state; an aborted request shows "Verification unreachable";
  no horizontal overflow at 320 px.

## Not shown

- Verdicts are mocked in the browser test with realistic reports. A real
  finalized, reverted or pending receipt in a browser needs a controller wired to
  a chain node and was not exercised; the server side is covered by #127.
- No Base RPC, funded signer or independent node was used.
- Refresh re-reads the chain on every call; there is no rate limit.
- Viewers cannot reach the page or the API, so there is no public receipt view
  yet; the public-safe field set is the same one the report already carries.
