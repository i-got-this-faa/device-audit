# Device Audit

Scaffold for **System and Method for IT Operational Audit and Device Lifecycle
Management**, in a dedicated repository under `i-got-this-faa`.

The intended flow is device telemetry → bespoke health/failure prediction →
autonomous diagnostic workflows → federated local training and aggregation →
audit recommendations → lifecycle and sustainability analysis.

This repository is an engineering starting point. The original `patent.pdf`
was not available when it was created. Its [provenance and reference
inventory](docs/source/patent-map.md) are now verified against the supplied PDF.
[Requirements](docs/requirements.md) now link claims 1-10 to planned tasks,
acceptance gaps and retained exclusions. The [V1 platform matrix](docs/roadmap/release-scope.md)
for [#14](https://github.com/i-got-this-faa/device-audit/issues/14) selects one
Windows laptop configuration for qualification and explicitly excludes other
endpoint targets. Asset integration and independent observation have recorded
blocked dispositions; their later gate remains with
[#138](https://github.com/i-got-this-faa/device-audit/issues/138).
Source traceability does not establish implementation or patent conformance.

## Start locally

With Nix and flakes enabled, enter the combined development shell:

```sh
nix develop
make contract-check check cross-build demo
node --test tools/project-sync.test.mjs
```

For automatic activation, install and hook direnv with nix-direnv, then run
`direnv allow` in this checkout. The root `.envrc` loads the default profile.
See [dependency profiles](nix/README.md) for smaller task-specific shells and
the distinction between Nix-locked and pip-pinned Python test dependencies.

Install Go 1.27.5 and Python 3.12+. Go's toolchain auto-selection can download
the version in `go.mod`. Python dependencies are test-only; install them in a
virtual environment before running the checks:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r models/test-requirements.txt
make PYTHON=.venv/bin/python check cross-build
make demo
```

On Windows with PowerShell 7, Go, a GCC compiler for race tests and the pinned
Python test dependencies available, run the native equivalent:

```powershell
./tools/check-windows.ps1 -Python .venv/Scripts/python.exe
```

It runs vet/race/format/model checks, native builds and the fixture round trip,
Windows/macOS endpoint builds, and probe failure tests. The `windows-check` CI
job repeats it on a Windows runner. Real read-only sensor availability is
measured separately with the [Windows development probes](tools/probes/README.md).
That evidence does not qualify a production collector or Windows service.

Or use two terminals:

```sh
go run ./apps/controller
go run ./apps/endpoint-agent --device-id demo-device
curl http://127.0.0.1:8080/v1/devices/demo-device
```

The endpoint sends one **fixture**, not real system measurements. The controller
validates it, computes a SHA-256 digest of its normalized Go JSON representation,
and retains the latest sample for up to 1,000 devices in memory. Data disappears
on restart. The digest is not a signature or proof that a device is truthful.
Health remains `unknown`; no trained model or failure forecast is fabricated.

To exercise the PostgreSQL migration path, set a database URL:

```sh
DEVICE_AUDIT_DATABASE_URL='postgres://user@127.0.0.1:5432/device_audit?sslmode=disable' \
  go run ./apps/controller
```

The controller applies versioned migrations before listening and reports the
schema version from `/healthz`. This still stores samples in memory; see the
[database plan](infra/database/README.md).

The controller also hosts a console with GitHub sign-in when the database and
GitHub OAuth settings are configured. Active members of one GitHub team sign in
as administrators; every other account is denied and there is no public signup. The loopback
fixture API remains unauthenticated and must not be exposed by the public proxy.
See the [console plan](apps/web-console/README.md), the [API reference](docs/operations/api-reference.md) and
[GitHub sign-in decision](docs/decisions.md#console-sign-in-with-github-team-membership).
For the Next.js console, build with `make controller-dashboard`, set
`DEVICE_AUDIT_CONSOLE_UI_ORIGIN` to the app origin and open `/console`. The
controller image includes the Next standalone server.
No real IdP, browser matrix or production identity qualification is claimed.

With a deployment ID, administrator authentication and TLS certificate/key files,
the controller also enables [one-use bootstrap enrollment](infra/enrollment/README.md).
It issues expiring credentials and atomically binds separate signing and network
identities after verifying both proofs. Endpoint key provisioning and the
production mesh adapter remain separate work.

Run `make contract-check` for the shared Go/schema/Python fixture harness and its
machine-readable evidence report. See [contract conformance](packages/contracts/conformance-v1.md)
for the exact reader boundaries and Nix command.

Run `make replay-check` for the independent signed endpoint replay fake.
To target an already running development controller, use:

```sh
go run ./tools/fakes/endpoint-replay --controller http://127.0.0.1:8080 --profile scaffold --scenario all
```

The scaffold profile expects rejection, not successful signed ingestion.
The controller rejects signed telemetry envelopes with HTTP 400 and has no
diagnostic or federated routes, which return HTTP 404.
See the [replay guide](tools/fakes/README.md) for canonical fixture families,
configurable routes and expected responses, interrupted requests, and limits.
The contract-aware fake server used by CI is test-only. Neither fake replaces
real-device qualification or implements controller admission.

## Status and limits

This is a development repository. Nothing in it is qualified for production
release, and no document here claims that the code implements a patent or gives
legal coverage. The [requirement-to-evidence traceability](docs/requirements.md#requirement-to-evidence-traceability-doc07-146)
links each requirement to its tasks, its dated evidence records and what they do
not show. The [capability matrix](docs/requirements.md#measured-release-capability-matrix-cap01-58)
classifies each result as target hardware, hosted CI, local lab, fixture,
contract, cross-build or unsupported.

- **Fixtures.** The loopback demo, the in-memory fixture API, the controller
  fakes, the federated rounds, the console browser tests and the predictions
  used to exercise diagnostics run on synthetic or injected inputs. A passing
  fixture test shows the code path, not a measurement of any device.
- **Platforms.** Installs are allowed on x64 Windows 10 1809 (build 17763) and
  later, and on x64 Windows 11. One Windows 11 laptop configuration is selected
  for qualification. Other allowed Windows builds are unqualified. Linux, macOS,
  mobile and every other endpoint OS, other Windows architectures, and a second
  physical target are unsupported. The Windows and macOS builds only prove that
  the code compiles.
- **Model.** The only trained baseline predicts hard-disk failure from a 2013
  public dataset and fails its predeclared held-out gates, so health from live
  telemetry stays `unknown`. No calibrated remaining-life, economic or emissions
  figure is published.
- **Privacy.** Federated updates are checked for data minimization against
  fixtures. No privacy guarantee is claimed. On supported collectors the
  enrolled agent sends system and part serials separately over the private
  mesh for inventory. Only console administrators can read serials. Protect
  PostgreSQL, backups and the Linux runtime snapshot as private inventory.
  See [hardware identity](apps/endpoint-agent/README.md#private-hardware-identity).
- **Chain.** Audit commitments are opaque and are verified on a local test chain
  only. There is no Base deployment, no production signer and no release
  finality. A verified commitment shows the committed bytes are unchanged, not
  that an endpoint measured truthfully.
- **Patent and legal.** The [source map](docs/source/patent-map.md) traces printed
  claims to planned work. It establishes neither implementation, patent
  conformance nor legal coverage.

The [API reference](docs/operations/api-reference.md) documents every controller
route with its authentication, errors and version rules. `go test` runs every
route but `GET /auth/login` in-process and holds each row to the statuses it
answered; only the named examples also compare full response bodies.

## Repository

- `apps/controller`, `internal/controller`: working loopback ingestion skeleton.
- `apps/endpoint-agent`: working one-shot fixture sender; real read-only collectors are next.
- `tools/fakes/controllerfake`: deterministic signed-envelope controller fixture, not durable admission.
- `packages/contracts`: shared versioned telemetry, prediction, training, workflow, audit types.
- `packages/{telemetry,health,workflows,federated,lifecycle,audit}`: implementation interfaces.
- `models`: custom model/training interfaces and a tested weighted aggregation primitive.
- `networking`: Tailcat/WireGuard/DERP adapter boundary carried over from Shepherd's design.
- `infra/networking`: relay/bootstrap deployment requirements.
- `infra/database`: PostgreSQL connection, versioned migrations and console auth tables.
- `internal/controller/repository.go`, `bootstrap_repository.go`: signed identity/evidence persistence and atomic bootstrap admission. The unsigned fixture API remains in memory.
- `contracts`: smart-contract commitment requirements and selected Base Mainnet policy; deployment remains open.
- `apps/web-console`: Next.js console, Go auth/session routes, JSON read models and browser acceptance.

`--transport mesh` enables the [admitted Tailcat adapter](networking/mesh/README.md)
with persisted server identity, a pinned server/relay configuration, durable
admission lookup and a separate signed-evidence application endpoint. Bootstrap
and administrator HTTPS remain separate. The fixture demo accepts literal
loopback addresses only. Deployed identity and production qualification remain
open. A live fleet console, real collectors, predictions, diagnostics, federated
coordination, lifecycle reports and contract transactions are not implemented.
The GitHub sign-in path is tested against a fake GitHub; the live github.com
integration is not qualified by the test suite.
[Architecture](docs/architecture.md) explains the boundaries.

## Decisions and source

Go controller and endpoint, a custom prediction model (no Jev), federated
learning, smart contracts plus cryptographic verification, and the
Tailcat/WireGuard/DERP network are retained from the handoff. Python/PyTorch,
PostgreSQL, Windows-first support, and frontend choices have different levels of
certainty; see [decisions](docs/decisions.md).

[Shepherd](https://github.com/i-got-this-faa/shepherd) remains a separate product.
Its broad configuration/MDM/build-worker scope is not part of this scaffold.
[Network provenance](networking/README.md) records exactly what is reused.

CI installs the pinned test-only Python dependencies, then runs Go
validation/race tests, Python aggregation and telemetry schema tests,
Windows/macOS cross-compilation, and the binary round-trip demo.
