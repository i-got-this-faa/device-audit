GO ?= go
PYTHON ?= python3
BUN ?= bun

.PHONY: e2e-check security-boundary-gate restore-proof build test lint fmt check cross-build model-check telemetry-check contract-check replay-check demo tailcat-lab-check tailcat-lab-proof derp-lab-proof relay-fallback-proof recovery-proof fake-check database-check storage-crash-check collector-budget
build:
	mkdir -p bin
	$(GO) build -o bin/controller ./apps/controller
	$(GO) build -o bin/endpoint-agent ./apps/endpoint-agent
	$(GO) build -o bin/relay ./apps/relay
.PHONY: dashboard controller-dashboard dashboard-browser-check console-dev
dashboard:
	cd apps/web-console/dashboard && $(BUN) install --frozen-lockfile && $(BUN) run build
controller-dashboard: dashboard
	mkdir -p bin
	$(GO) build -o bin/controller ./apps/controller
console-dev:
	cd apps/web-console/dashboard && $(BUN) install --frozen-lockfile && $(BUN) run dev --hostname 127.0.0.1 --port 3001
dashboard-browser-check: browser-check
test:
	$(GO) test -race ./...
lint:
	$(GO) vet ./...
fmt:
	$(GO) fmt ./...
check: lint test model-check fake-check
	test -z "$$($(GO) fmt ./...)"
cross-build:
	mkdir -p bin
	GOOS=windows GOARCH=amd64 $(GO) build -o bin/endpoint-agent-windows.exe ./apps/endpoint-agent
	GOOS=darwin GOARCH=arm64 $(GO) build -o bin/endpoint-agent-darwin ./apps/endpoint-agent
.PHONY: release-publish release-publish-check release-publish-test release-approval release-approval-check release-approval-test release-approval-verdict release-evidence release-evidence-check release-evidence-test release-candidate release-candidate-test release-candidate-verify browser-check fleet-load server-requalify server-requalify-verify server-requalify-test
browser-check: dashboard
	test -n "$(BROWSER_PATH)" || { echo "BROWSER_PATH must name a Chromium executable" >&2; exit 1; }
	cd apps/web-console && $(BUN) install --ignore-scripts --no-save
	CONSOLE_BROWSER_TEST=1 DASHBOARD_BROWSER_TEST=1 DASHBOARD_BUN="$(BUN)" BROWSER_PATH="$(BROWSER_PATH)" bash apps/web-console/with-console-ui.sh $(GO) test -race -count=1 -v -run '^Test(Dashboard|Console)Browser$$' ./internal/controller/auth
model-check:
	PYTHONPATH=models/src $(PYTHON) -m unittest discover -s models/tests
telemetry-check:
	$(PYTHON) -m unittest discover -s models/tests -p 'test_telemetry_schema.py'
contract-check:
	$(PYTHON) tools/contract_conformance.py --go "$(GO)"
replay-check: build
	$(GO) build -o bin/endpoint-replay ./tools/fakes/endpoint-replay
	$(GO) test -race -count=1 ./tools/fakes/...
	$(PYTHON) tools/replay_smoke.py
fake-check:
	$(GO) run ./tools/fakes/controllerfake --scenario all
database-check:
	test -n "$(TEST_DATABASE_URL)" || { echo "TEST_DATABASE_URL is required for database-check" >&2; exit 1; }
	TEST_DATABASE_URL="$(TEST_DATABASE_URL)" $(GO) test -race -count=1 ./infra/database ./apps/controller ./apps/endpoint-agent ./internal/controller ./internal/controller/auth
# OPS03 #134: back up a seeded database and host, restore to a clean database and
# directories, and check every failure path. Needs pg_dump and pg_restore of the
# server's major version or newer on PATH or in DEVICE_AUDIT_PG_BIN_DIR.
restore-proof:
	test -n "$(TEST_DATABASE_URL)" || { echo "TEST_DATABASE_URL is required for restore-proof" >&2; exit 1; }
	TEST_DATABASE_URL="$(TEST_DATABASE_URL)" DEVICE_AUDIT_RESTORE_PROOF=1 $(GO) test -race -count=1 -v ./infra/backup
# FIX06SR #148: rerun the server console, chain and restore drills on the
# candidate commit and write one report; `server-requalify-verify` decides whether
# that report closes the gate (it refuses stale, pre-fix or incomplete evidence).
# Needs TEST_DATABASE_URL, BROWSER_PATH, forge, anvil, pg_dump and Docker.
server-requalify:
	$(PYTHON) tools/server-requalification/requalify.py run --out "$(or $(REPORT),server-requalification-report.json)" --python "$(PYTHON)"
server-requalify-verify:
	$(PYTHON) tools/server-requalification/requalify.py verify "$(or $(REPORT),server-requalification-report.json)"
server-requalify-test:
	$(PYTHON) -m unittest discover -s tools/server-requalification -p 'test_*.py'
# SEC12 #143: pinned vulnerability, license and secret audit of the release inputs.
# `release-audit-tools` installs the pinned scanners; the audit needs network
# access to the vulnerability databases and PyPI and exits 3 when a check did not run.
release-audit-test:
	$(PYTHON) -m unittest discover -s tools/release-audit -p 'test_*.py'
release-audit-tools:
	$(PYTHON) tools/release-audit/release_audit.py install
release-audit:
	$(PYTHON) tools/release-audit/release_audit.py run --out release-audit-report
# REL04 #149: assemble, stage and verify an unpublished release candidate. No target
# here tags, uploads or publishes. SIGNER_CERT/SIGNER_KEY name the release signer;
# without them `release-candidate` refuses (use REHEARSAL=1 for a throwaway key).
# `release-candidate-verify` needs the signer pin and commit from outside the download.
release-candidate-test:
	$(PYTHON) -m unittest discover -s tools/release-candidate -p 'test_*.py'
release-candidate:
	$(PYTHON) tools/release-candidate/release_candidate.py assemble --revision "$(REVISION)" --out "$(or $(CANDIDATE),release-candidate)" $(if $(REHEARSAL),--rehearsal,--signer-cert "$(SIGNER_CERT)" --signer-key "$(SIGNER_KEY)")
release-candidate-verify:
	$(PYTHON) tools/release-candidate/release_candidate.py verify "$(or $(CANDIDATE),release-candidate)" --signer-sha256 "$(SIGNER_SHA256)" --commit "$(REVISION)" --require-private
# REL03 #150: the six-gate evidence index and blocker register. Edit docs/roadmap/gates.json
# or blockers.json, then `release-evidence` regenerates both documents; `-check` fails when
# they are stale or a rule is broken. `python3 tools/release-evidence/release_evidence.py
# snapshot` refreshes docs/roadmap/tasks.json from GitHub (needs gh and network).
release-evidence:
	$(PYTHON) tools/release-evidence/release_evidence.py build
release-evidence-check:
	$(PYTHON) tools/release-evidence/release_evidence.py check
release-evidence-test:
	$(PYTHON) -m unittest discover -s tools/release-evidence -p 'test_*.py'
# REL01 #68: release approval record. `release-approval` regenerates the status document,
# `-check` fails on a stale or dishonest record, `-verdict` exits 0 only when the evidence
# permits approval and both developers have recorded it (REL02 #69 requires it).
release-approval:
	$(PYTHON) tools/release-approval/release_approval.py build
release-approval-check:
	$(PYTHON) tools/release-approval/release_approval.py check
release-approval-verdict:
	$(PYTHON) tools/release-approval/release_approval.py verdict
release-approval-test:
	$(PYTHON) -m unittest discover -s tools/release-approval -p 'test_*.py'
# REL02 #69: publish a verified candidate. `release-publish-check` is a dry run that evaluates every
# gate (REL01 approval, authorization, candidate verification, approved notes, tag) and changes
# nothing; `release-publish` adds --execute and is run only by the release owner after explicit
# authorization. Variables: CANDIDATE, AUTHORIZATION, NOTES, SIGNER_SHA256, REVISION, TAG, REPO.
release-publish-test:
	$(PYTHON) -m unittest discover -s tools/release-publish -p 'test_*.py'
release-publish-check:
	$(PYTHON) tools/release-publish/release_publish.py publish "$(CANDIDATE)" --authorization "$(AUTHORIZATION)" --notes "$(NOTES)" --signer-sha256 "$(SIGNER_SHA256)" --commit "$(REVISION)" --tag "$(TAG)" --repo "$(REPO)"
release-publish:
	$(PYTHON) tools/release-publish/release_publish.py publish "$(CANDIDATE)" --authorization "$(AUTHORIZATION)" --notes "$(NOTES)" --signer-sha256 "$(SIGNER_SHA256)" --commit "$(REVISION)" --tag "$(TAG)" --repo "$(REPO)" --execute
# OPS05 #144: reproducible fleet load scenarios. PROFILE=ci (seconds) or full (minutes).
fleet-load:
	tools/fleet-load.sh $(or $(PROFILE),ci) fleet-load-report.json
# OPS04 #63: clean-host disaster recovery drill: restore, recompute every
# required category, and run a controller on the restored state.
dr-drill:
	test -n "$(TEST_DATABASE_URL)" || { echo "TEST_DATABASE_URL is required for dr-drill" >&2; exit 1; }
	TEST_DATABASE_URL="$(TEST_DATABASE_URL)" DEVICE_AUDIT_RESTORE_PROOF=1 $(GO) test -race -count=1 -v -run 'TestDrill|TestDisasterRecoveryDrill' ./infra/backup ./internal/controller
# DOC06 #65: the tests behind each operator runbook step in docs/operations/runbooks.md.
# Needs TEST_DATABASE_URL and pg_dump/pg_restore (DEVICE_AUDIT_PG_BIN_DIR) like restore-proof.
runbook-check:
	test -n "$(TEST_DATABASE_URL)" || { echo "TEST_DATABASE_URL is required for runbook-check" >&2; exit 1; }
	TEST_DATABASE_URL="$(TEST_DATABASE_URL)" $(GO) test -race -count=1 ./internal/controller -run 'TestRevocationHTTP|TestDeviceRetirement|TestDeviceRemoval|TestRevokedDevice|TestIdentityRotation|TestAuditReceiptVerificationRouteRequiresAdminAndConfiguration'
	TEST_DATABASE_URL="$(TEST_DATABASE_URL)" $(GO) test -race -count=1 ./internal/controller/auth ./apps/web-console -run 'ConsoleExport|ExportQuery|MarshalExport'
	$(MAKE) restore-proof dr-drill
# SEC05 #62: release authorization boundary and evidence integrity probes. Needs
# a disposable PostgreSQL database; forge and anvil on PATH add the contract probes.
security-boundary-gate:
	test -n "$(TEST_DATABASE_URL)" || { echo "TEST_DATABASE_URL is required for security-boundary-gate" >&2; exit 1; }
	TEST_DATABASE_URL="$(TEST_DATABASE_URL)" GO="$(GO)" sh tools/security-boundary-gate.sh
storage-crash-check:
	TEST_POSTGRES_RESTART=1 $(GO) test -race -count=1 -v -run '^TestRepositoryPostgresCrashRecovery$$' ./internal/controller
demo: build
	$(PYTHON) tools/demo.py
# The independent lab retains its own pinned module and checks.
tailcat-lab-check:
	cd networking/tailcat-lab && $(GO) vet ./...
	cd networking/tailcat-lab && $(GO) test -race -count=1 -timeout=150s ./...
	cd networking/tailcat-lab && $(GO) mod verify
	cd networking/tailcat-lab && test -z "$$($(GO) fmt ./...)"
tailcat-lab-proof:
	GO=$(GO) networking/tailcat-lab/run-proof.sh
derp-lab-proof:
	GO=$(GO) sh infra/networking/run-derp-lab.sh
# NET05 #88: application mesh through the scoped relay with all UDP dropped.
relay-fallback-proof:
	GO=$(GO) sh infra/networking/run-relay-fallback.sh
# NET03 #54: relay restart, controller crash restart and a long partition with
# the service pipeline, direct and forced-DERP, against PostgreSQL. Minutes long.
RECOVERY_PARTITION ?= 90s
recovery-proof:
	test -n "$(TEST_DATABASE_URL)" || { echo "TEST_DATABASE_URL is required for recovery-proof" >&2; exit 1; }
	test "$$($(GO) env GOOS)" = linux || { echo "recovery-proof runs only on Linux" >&2; exit 1; }
	TEST_DATABASE_URL="$(TEST_DATABASE_URL)" DEVICE_AUDIT_RECOVERY_PROOF=1 DEVICE_AUDIT_RECOVERY_PARTITION=$(RECOVERY_PARTITION) $(GO) test -count=1 -v -timeout=40m -run '^TestRelayRestartAndPartitionRecovery$$' ./apps/endpoint-agent
# E2E01 #316: the real controller, relay, endpoint agent and backup binaries on
# a real PostgreSQL, through sign-in, enrollment, mesh evidence, revocation,
# restarts and backup/restore. Needs TEST_DATABASE_URL and pg_dump/pg_restore
# (DEVICE_AUDIT_PG_BIN_DIR). Process logs go to artifacts/e2e.
e2e-check:
	test -n "$(TEST_DATABASE_URL)" || { echo "TEST_DATABASE_URL is required for e2e-check" >&2; exit 1; }
	GO="$(GO)" TEST_DATABASE_URL="$(TEST_DATABASE_URL)" sh tools/e2e-check.sh
# Synthetic sampler cost at the two candidate cadences. This is not a Windows
# sensor or service-token measurement. Output files are not overwritten.
collector-budget:
	mkdir -p artifacts/collector-budget
	$(GO) run ./tools/probes/collectorbudget -output artifacts/collector-budget/harness-15s.json -interval 15s -samples 3 -repeats 2 -baseline 2s -iterations 200000
	$(GO) run ./tools/probes/collectorbudget -output artifacts/collector-budget/harness-60s.json -interval 60s -samples 3 -repeats 2 -baseline 2s -iterations 200000
