# Release approval record and fail-closed checker, REL01 #68

Record for [issue #68](https://github.com/i-got-this-faa/device-audit/issues/68).
Inputs: `docs/roadmap/release-approval.json` and the
[REL03 evidence](../roadmap/release-evidence-index.md). Output: the generated
[status document](../roadmap/release-approval.md). Tool:
`tools/release-approval/release_approval.py`.

**Result: approval is not granted and cannot be.** Neither developer has signed
off, and the evidence blocks approval: 16 P0 blockers are open, no gate is closed
and every required evidence class is missing. This change adds the record and a
checker that refuses approval on that evidence. It does not review, close or
approve anything; the sign-off fields are blank for @CierCier and @jR4dh3y.

## Plan and acceptance mapping

| Step | Acceptance item | Done by |
| --- | --- | --- |
| 1. Record one blank sign-off per developer, with a statement, a date and the evidence commit reviewed | Both developers explicitly record approval | `release-approval.json` `approvals`; `check` requires both, distinct, at the reviewed commit |
| 2. Refuse approval while a P0 blocker, an open gate or an open non-release task remains | ...only with zero open P0 blockers; review the six gates and all nonpublication task closures | `blocking_reasons()`; `check` fails if a sign-off is recorded while any reason remains |
| 3. Name five evidence classes and the blockers and records that close each | Missing dataset/model metric, claimed-platform, selected-asset, chain or restore evidence fails approval | `evidence_classes`; an open blocker, an unknown blocker or a missing record file fails the class |
| 4. Require the evidence index and source decisions to be current and at one commit | Review the evidence index and source decisions | `blocking_reasons()` runs the REL03 `problems()` rules and compares the snapshot and evidence commits; classes cite the scope and decision records |
| 5. Give the record no deadline or staging field and reject unknown fields | Calendar deadlines and successful staging cannot authorize release | `APPROVAL_KEYS` and `RECORD_KEYS` are closed sets; a test shows such fields are rejected and cannot change the reasons |
| 6. Expose `verdict` for REL02 #69 | Approval gates publication | `make release-approval-verdict` exits 1 now; 0 only with all of the above and both sign-offs |

## Checks run

- `make release-approval-test`: 23 tests covering each refusal above and the committed record.
- `make release-approval-check` on the committed inputs: passes, approval blocked by 43 reasons.
- `make release-approval-verdict`: exits 1, listing every reason and both missing sign-offs.
- `make release-evidence-check` and `make release-evidence-test`: still pass.

## Joint review preparation, 5 December 2026

The evidence index is refreshed at `06f8a5adb8d6`, the merge of #342, which
restored the green `database` job. `make release-approval-verdict` still exits 1
with 34 reasons: 16 open P0 blockers, no closed gate and no sign-off.

The register changed only where a recorded fact changed:

- B-09: telemetry v2 now carries the optional `condition.v1` battery and
  per-drive SMART/NVMe block (#340), and the controller builds the
  `hdd-smart-7d.v1` window from it. The remaining gap is a real device reaching
  a model-backed health.
- B-03: #99 is traced to merged PR #194, #23 to #195 and #37 to #245. The
  closures of #23 and #37 are re-confirmed in the review.
- B-17: the 2 December LocalSystem decision supersedes the LocalService
  evidence, so no earlier run qualifies the installed candidate.

To record approval, both developers must review the six gates, the source
decisions, every nonpublication task closure and the five evidence classes,
then replace their blank sign-off in `release-approval.json` at this commit.
Any open entry keeps approval refused; calendar dates and staging results are
not inputs. The current reasons and per-class records are in the generated
[status](../roadmap/release-approval.md).

## Limits

- The mapping from blockers to the five evidence classes is this author's reading of the register; both developers must confirm it in the joint review.
- B-23 is exempt from the P0 count because it says only that approval and publication are still to come. If the developers read it as also covering the missing release signer, that part belongs to REL02 #69 and is checked there.
- The checker trusts the committed blocker status and gate status; it reruns no product test. A blocker closed without evidence is a review failure the tool cannot see.
- Nothing prevents a developer editing the sign-off while the evidence supports it; that edit is a reviewed commit, and `check` fails in CI if the evidence does not.
