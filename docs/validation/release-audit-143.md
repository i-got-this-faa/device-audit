# Release dependency, license and secret audit, SEC12 #143

Record for [issue #143](https://github.com/i-got-this-faa/device-audit/issues/143).
The audit is `tools/release-audit/release_audit.py`, run by `make release-audit`
and the `Release audit` workflow. It is a fixture-class audit of the repository
at one commit. It is not a legal review of licenses, not a penetration test, and
not a claim that the dependencies are free of undiscovered vulnerabilities.

## Acceptance status

| Acceptance item | Status | Evidence and limit |
| --- | --- | --- |
| Pinned dependency, vulnerability, license and secret checks over controller, endpoint, model, frontend and contract release inputs, with reproducible reports | Met by the script and workflow; see [Results](#results) for what ran | [Inputs and checks](#inputs-and-checks). Scanner versions are pinned and verified before use. Lockfiles and `go.sum` pin the inputs. The live vulnerability databases are not pinned, so each report records the database timestamp. |
| Triage every finding with affected version and release-blocking disposition; checked-in test credentials identified as fixtures; no reusable deployment secret in artifacts or logs | Met | `tools/release-audit/triage.json`. Untriaged and release-blocking findings fail the audit. Stale non-vulnerability entries also fail. Resolved vulnerability entries are reported and gate again if the finding returns. Built binaries and every report are scanned for private-key blocks and declared fixture credentials. |

## Inputs and checks

| Input | Vulnerabilities | Licenses | Other |
| --- | --- | --- | --- |
| Controller, relay, backup tool, endpoint (Linux, Windows, macOS builds) | `govulncheck` v1.10.0 in binary mode on each built binary | Every linked module's license file is classified (`go list -deps`) | Binaries scanned for private-key blocks and fixture credentials |
| Models (Python) | `pip-audit` 2.9.0 on both pinned requirement files | PyPI metadata for each exact pin | Requirements must be exact `==` pins |
| Frontend | `npm audit` on `apps/web-console/package-lock.json` (test-only Playwright; the shipped console is embedded Go templates and static files) | Lockfile license fields | Embedded static and template files load no remote resource |
| Contracts | No third-party library or remapping exists | none to audit | `solc_version` is pinned exactly and no import leaves the repository |
| Whole repository | | | `gitleaks` v8.28.0 over history and the working tree, redacted |
| `networking/tailcat-lab` | not shipped | not shipped | Its direct requirements must equal the root module's |

Permitted licenses are MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC and 0BSD.
Anything else, or a missing license, is a finding that needs a triage entry.

The Go version in `go.mod` is part of the release input: the standard library is linked into every binary. Binary mode is used because the source mode of `govulncheck` cannot type-check
the Go 1.27 standard library with its current release.

## Reproduction

```sh
make release-audit-tools     # installs the pinned scanners
make release-audit           # writes release-audit-report/
make release-audit-test      # offline tests of the script
```

The report directory holds the raw tool output, `licenses-and-inputs.json` and
`summary.json` with the tool versions, the vulnerability database timestamp,
each finding and its disposition. Exit codes: 0 pass, 1 fail, 3 incomplete. A
check that could not run is listed as not run and is never counted as passed.

## Triage

Dispositions are `release_blocking`, `accepted`, `fixture` and `not_shipped`.
Every entry gives a reason; vulnerability entries also name the affected
version. All checked-in secret matches are fixtures:

| Match | Why it is not a deployment secret |
| --- | --- |
| Five `packages/contracts/fixtures/*/v1-vectors.json` files | Public verification keys and signatures from deterministic test seeds; no private-key, seed or password field |
| `packages/contracts/audit-v1.md` | Prose naming the audit-key fingerprint field |
| `networking/tailcat-lab/evidence/2026-10-16.md` | Public keys and the bootstrap address of one throwaway lab run, not a release input |

Other checked-in test credentials: the CI PostgreSQL service uses
`postgres:postgres` for a disposable container. Both it and the lab address are
declared fixture literals, and the audit fails if either appears in a binary or
report. Deployment secrets are supplied by the operator at run time
(`deploy-smoke.sh` already checks that `compose.yaml` and `.env.example` hold no
default).

## Results

30 November 2026, Linux amd64, Go 1.27.4, `govulncheck` v1.10.0, `gitleaks`
v8.28.0, `pip-audit` 2.9.0, in the [Release audit run for PR #304](https://github.com/i-got-this-faa/device-audit/actions/runs/46380631158). The workflow uploads the reports as an artifact.

| Check | Result |
| --- | --- |
| Go vulnerabilities (six binaries) | No finding after the fix below |
| npm vulnerabilities | None (one test-only package) |
| Python vulnerabilities | None (both requirement files) |
| Licenses | 57 linked Go modules, all MIT, BSD-2/3, Apache-2.0 or ISC; the npm and Python pins are permissive |
| Secrets | 7 fixture files, all triaged as fixtures; no deployment secret |
| Artifacts and reports | No private-key block and no declared fixture credential |
| Contracts, frontend, lab pins | Solidity compiler pinned, no third-party library, no remote resource, no pin drift |

### Findings from the first full run

The [audit of main at `53edf8b`](https://github.com/i-got-this-faa/device-audit/actions/runs/46378357645)
ran every check and reported 16 untriaged endpoint build findings. The Go
advisory database was stamped `2026-11-24T15:56:00Z`. The Windows amd64,
Linux amd64 and Darwin arm64 endpoint binaries matched all findings except
GO-2026-6604, which matched Windows only. Binary symbol matches identify
affected build inputs. Runtime reachability is outside this scan.

| Advisory | Affected | Fixed in | Disposition |
| --- | --- | --- | --- |
| GO-2026-6599, 6600, 6603, 6604, 6605, 6607, 6608, 6609, 6610, 6611, 6612, 6613, 6617 | Go standard library 1.27.1 (html/template, net/http, crypto/tls, net/textproto, `os` on Windows) | Go 1.27.2 | Fixed: `go.mod` requires Go 1.27.4 |
| GO-2026-6809 | Go standard library 1.27.1 (crypto/x509) | Go 1.27.3 | Fixed: Go 1.27.4 |
| GO-2026-6859 | Go standard library 1.27.1 (net/http) | Go 1.27.4 | Fixed: Go 1.27.4 |
| GO-2026-6865 | `github.com/klauspost/compress` v1.20.0 | v1.20.2 | Fixed: v1.20.2 |

PR #302 excluded the audit's generated reports from the working-tree secret
scan. [FIX06N](endpoint-release-blockers-66.md) reproduced the 16 findings with
Go 1.27.1 and the original dependencies. A separate scan with Go 1.27.4 and the
original compression pin failed on GO-2026-6865 alone. With both patched pins
the local audit exited 0 against the same Go advisory database timestamp. All
checks ran, with zero vulnerability findings and seven declared secret fixture
matches. [Triage](../../tools/release-audit/triage.json) records each affected
version and will block if the finding reappears.

The vulnerability databases are live, so a later run can report new advisories.
That is the intended behavior: the weekly run turns them into triage entries or
fixes.

## Not covered

- Transitive license obligations beyond the license file of each module, and any
  legal interpretation of them.
- Vulnerabilities not yet in the Go, npm or PyPI advisory databases, and
  reachability beyond binary symbol matching.
- Container images, the Nix inputs, GitHub Actions and the operating system.
- Windows installer artifacts (`packaging/windows`); the endpoint binary is
  covered.
