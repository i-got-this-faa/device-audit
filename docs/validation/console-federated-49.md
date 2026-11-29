# WEB04 federated round inspection, 29 November 2026

Record for [issue #49](https://github.com/i-got-this-faa/device-audit/issues/49).

**Result:** the console shows stored federated rounds, participants, accepted
updates, aggregation, held-out evaluation and promotion as separate stages.
It reads the same durable records the coordinator writes. It does not compute
anything new, and it shows no weights.

## What the pages show

`GET /console/federated` lists rounds newest first, 25 per page, with a
keyset cursor. `GET /console/federated/{round}` shows one round. Both routes
require the viewer role.

| Stage | Source | States |
| --- | --- | --- |
| Round | `federated_rounds` record and transitions | open, closed, cancelled; who opened, cancelled or closed it (deadline closes say "Controller") |
| Participants | Round snapshot, acceptances and `AcceptedUpdates` | ineligible (with reason), listed, awaiting, update, aggregated, excluded, dropped |
| Aggregation | `Aggregation` | pending, not run, failed (no updates, too few participants, cancelled, other), succeeded with candidate digest, samples and weighting |
| Held-out evaluation | `ModelEvaluation` of the candidate version | none, pass, fail, blocked, with the metric table and reasons |
| Promotion | `ModelPromotion` of the candidate version | none, undecided, promoted, rejected, with regression checks |
| Candidate artifact | Admin role only | Administrators get the existing `GET /console/api/models/{version}/artifact` link; viewers see "Artifact access denied" |

A successful aggregation reads "Candidate aggregated" and says plainly that it
is not a promotion. The overall outcome is "Promoted" only when a promotion
record says so.

## Fail-closed behavior

- If the stored aggregation, evaluation or promotion fails its integrity check,
  or the evaluation or promotion names a different artifact or evaluation
  digest than the aggregation, the whole round is **denied** (502). The page
  then shows no participant, metric or decision.
- An unknown round returns 404.
- A query string on a round, or a list cursor the store did not issue, returns
  400.
- A store outage returns 503. A controller with no deployment configured also
  returns 503 and says the store is not configured, rather than showing an
  empty list.

## Tests

| Test | Shows |
| --- | --- |
| `TestConsoleFederatedRoundsShowEachStageSeparately` (PostgreSQL) | A real round with two updates, one admitted dropout and one ineligible device, aggregated, evaluated as failing and rejected; a too-few-participants failure; a cancelled round; paging and bad cursors; the same page after restart; tampered aggregation → denied |
| `TestFederatedRoundListPagesAndFailsClosed`, `TestFederatedRoundKeepsStagesSeparate`, `TestFederatedRoundFailedAndUnfinishedRounds`, `TestFederatedRoundFailsClosed`, `TestIsFederatedPath` | View states, rendering and escaping with a fake reader |
| `TestConsoleFederatedRoutesAuthorizeAndKeepArtifactsAdminOnly` | Anonymous redirect, return path allowlist, viewer versus admin artifact link, 400/404/502, session expiry |
| `TestConsoleBrowser` (Chromium) | Navigation, participant states, failed aggregation, failed evaluation, rejected promotion, denied evidence, 320px layout, admin artifact link |

Run on 29 November 2026, Linux amd64, Go 1.27.1, PostgreSQL 16, Chromium from
Playwright 1.64.1.

## Not done

- There is no JSON API for rounds. The console reads the repository on the
  server, as the prediction pages do. The issue does not ask for one.
- No real federated round exists to show: the browser suite uses a synthetic
  store and the PostgreSQL test uses a synthetic base model. Federated
  candidates still have no held-out report from a real partition (see FED10
  #115).
- Rounds are not filtered by status or date.
