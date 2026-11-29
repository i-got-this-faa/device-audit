# Operational health, metrics and alerts, OPS04 #135

Record for [issue #135](https://github.com/i-got-this-faa/device-audit/issues/135),
building on [OPS01 #56](deployment-56.md), [CHAIN05 #126](chain-receipts-126.md)
and the federated aggregation records. Local PostgreSQL 16 with injected
failures only. Guide: [health-metrics.md](../operations/health-metrics.md).

## Behavior

- New `OpsHealthService`: live dependency checks (database, relay, chain), a
  bounded Prometheus export behind a bearer token, an administrator JSON view and
  eight alerts with documented thresholds.
- `/healthz` no longer reports the database state recorded at startup. With the
  service configured it checks live and returns `503 degraded` on a failure.
- `/readyz` is `200` only when every configured dependency answers.
- Metrics carry no identifiers and use fixed label sets. Series that depend on
  the database are omitted, not zeroed, while it fails.

## Evidence

| Case | Test |
| --- | --- |
| Database, relay and chain failure each fire their alert, make `/readyz` 503 and `/healthz` degraded, and clear on recovery; the database case also shows `database=unavailable` and no database-derived series | `TestOpsHealthDependencyFailuresNeverReportReadyAndRecover` |
| Real failed repository calls fire `storage_errors`, which stays until a quiet window passes; a cancelled caller is not counted | same |
| Ingestion lag fires after 20 quiet minutes and clears on the next accepted sample | same |
| Metrics need the token, route absent without one, no device/manifest/transaction/round identifiers, bounded label sets, viewer refused on the administrator route | same |
| Pending and reverted anchors counted from stored observations; reverted fires; pending past two hours fires and clears when finalized | `TestOpsHealthReportsAnchorStatesAndAlertsThenRecovers` |
| A failed aggregation fires the round-failure alert and ages out of the 24-hour window | `TestOpsHealthCountsFailedAggregationsInTheWindow` |

## Not shown

- Failures are injected with test probes and a deadline-expired context. No real
  database outage, relay container stop or chain node outage was run, and the
  relay probe (a TCP connect) and chain probe (`eth_chainId`) were not exercised
  against a real relay or node here.
- A relay that accepts TCP but fails the DERP handshake still reads as up.
- Thresholds are provisional and not calibrated to a fleet. Ingestion lag is
  deployment-wide and cannot see a single silent device.
- No alert delivery, aggregation across controllers, or Prometheus and alert
  manager integration was run; the exposition format was only checked by the
  tests above, not by a scraper.
- `/healthz` now returns 503 while degraded. Compose does not use it as a
  container health check, but any external check that expects 200 will see the
  change.
