# Clean-host disaster recovery drill, OPS04 #63

Record for [issue #63](https://github.com/i-got-this-faa/device-audit/issues/63).
Fixture-class: one Linux host, a seeded PostgreSQL 16 database and signed fixture
endpoints. No physical endpoint, second host or Docker daemon was involved, and
no recovery time or recovery point objective is claimed.

## Acceptance status

| Item | Status | Evidence |
| --- | --- | --- |
| Restore a backup to a clean host and recover identity, counters, rounds, reports, evidence, receipts and denied devices | Met on the fixture | `TestDisasterRecoveryDrillRebuildsACleanHostThatRefusesReplayAndRetiredDevices` |
| Recovered controller refuses replay and retired devices | Met on the fixture | same test: exact retry returns the original receipt, a different payload at a consumed sequence is `replay`, a retired device is refused |
| Record restore time and data-loss bound | Met as measurement | report fields `restore_seconds`, `backup_age_seconds`, `source_rows_after_snapshot`; optional limits fail the drill |
| Fail when required state is absent | Met | `TestDrillFailsBeforeTouchingTheTargetWhenRequiredStateIsMissing` |

## Reproduction

```sh
TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/device_audit_test?sslmode=disable' \
DEVICE_AUDIT_PG_BIN_DIR=/usr/lib/postgresql/16/bin make dr-drill
```

## Not covered

- Physical Windows endpoints re-connecting to a recovered controller.
- A second host, the Docker Compose backup profile, PostgreSQL 17 locally.
- Production data volumes; the timings are fixture-sized.
- A formal RTO or RPO, passphrase escrow, backup rotation.
