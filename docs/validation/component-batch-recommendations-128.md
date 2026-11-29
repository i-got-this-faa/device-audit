# Component batch recommendation validation, FLEET02 #128

This record covers the versioned batch recommendation contract and read-only
controller endpoint. It does not claim calibrated replacement economics or
automatic maintenance.

## Implemented boundary

- `component-batch-recommendations.v1` reports baseline and current windows,
  policy thresholds, failure rates and days, per-device UTC sample coverage,
  evidence citations, rationale, and uncertainty.
- `lifecycle.BuildComponentBatchSamplingCoverage` uses point-in-time inventory
  membership and durable `device_evidence` sample days to calculate the
  two-thirds coverage threshold for every inventoried device in a cohort.
- `lifecycle.RecommendComponentBatches` recommends operator-reviewed
  maintenance for sufficiently sampled shared failures; replacement also
  requires two failure days and two affected devices in each window, a
  non-decreasing rate, and sufficient coverage in both windows. Isolated,
  undersized, and under-sampled cases return `insufficient_evidence`.
- `POST /console/api/fleet/component-batch-recommendations` is administrator
  only and read-only. It returns evidence references without endpoint IDs or
  raw evidence, and has no diagnostic, remediation, or package deployment
  side-effect path.

## Executed checks

From the `issue-128` worktree on Linux amd64, Go 1.27.3, and Python 3.13.15:

- `make check`: pass; race tests, vet, all 105 model tests, and the fake
  controller scenarios passed.
- `CGO_ENABLED=0 make cross-build`: pass for Windows amd64 and macOS arm64.
- `make contract-check`: pass; 367 golden vectors, 81 wire cases, and 30
  reader versions.
- `make database-check` against a disposable PostgreSQL 17 container: pass
  under `-race` for the repository, controller, endpoint, and auth packages.
- `go test ./packages/contracts ./packages/lifecycle ./internal/controller`:
  pass.
- PostgreSQL 17 integration test
  `TestComponentCohortsHTTPIntegrationDeduplicationMetadataAndRestart`: pass
  under `-race`, including under-sampled and sufficiently sampled endpoint
  cases through the authenticated HTTP route.

The default Darwin cross-build needed `CGO_ENABLED=0` because the shell's GCC
does not support Darwin's `-arch` option. The test-only Python dependencies were
installed in a temporary virtual environment; no dependency files changed.
No Windows runtime or calibrated fleet threshold is established.
