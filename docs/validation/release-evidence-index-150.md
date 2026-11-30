# Six-gate evidence index and blocker register, REL03 #150

Record for [issue #150](https://github.com/i-got-this-faa/device-audit/issues/150).
Outputs: the [evidence index](../roadmap/release-evidence-index.md) and the
[blocker register](../roadmap/blocker-register.md). Tool:
`tools/release-evidence/release_evidence.py`.

**Result.** All six gates are indexed and none is closed. The register holds
24 open entries, 18 of them P0. Release approval ([#68](https://github.com/i-got-this-faa/device-audit/issues/68))
requires zero open P0 entries, so it stays blocked. This record adds no test run
of the product; it indexes the runs other records made.

## Definition of the six gates

The roadmap divides the fixed 12-week plan into six two-week target windows
(the issue milestones). A gate is one window's evidence. G2 to G5 have gate
records (INT02 #31, INT03 #41, INT04 #51, INT05 #60). G1 (foundations) and G6
(hardening and release) have none, and the index says so. If the owners meant a
different set of six, only `docs/roadmap/gates.json` needs to change.

## Plan and acceptance mapping

| Step | Acceptance item | Done by |
| --- | --- | --- |
| 1. Snapshot every roadmap issue with state, window, dependencies and the merged PRs that name it | Index every task closure | `snapshot` writes `docs/roadmap/tasks.json`; the index lists each task per gate with its PRs and matched records |
| 2. For each gate, list its records with command, revision and environment, thresholds and result, read from those records | ...to current candidate evidence with commands, versions, thresholds and results | `docs/roadmap/gates.json`, rendered into the index |
| 3. Join the DOC07 requirement table to task state, gate evidence and open blockers | Index every selected RQ | Requirements section of the index; `check` fails when an RQ has no gate evidence |
| 4. Compute dependency closure over all issues | Check dependency closure | `closure()`: missing dependencies, cycles, closed tasks with open dependencies; the open release chain is listed |
| 5. Enumerate missing evidence, failed metrics, unsupported claims and P0/conditional decisions as typed entries with evidence, owner and closing condition | ...enumerate ...; incomplete items remain blockers | `docs/roadmap/blockers.json`, rendered into the register |
| 6. Refuse a hidden or unexplained gap | Incomplete items remain blockers for joint review | `check`: an open task must appear in an open blocker, a gate that is not closed needs an open blocker, a closed task needs a PR or an explanation, every file cited must exist, generated files must be current |

## Checks run

- `make release-evidence-test`: 21 tests, covering each refusal above and the committed files.
- `make release-evidence-check` on the committed inputs: passes, 18 open P0 entries.
- Dependency closure over 157 issues: 0 missing dependencies, 0 cycles. The only open dependency chain is #150 then #68 then #69.

## Limits

- The index copies results from existing records; it reran none of them. Records
  carry their own revisions, so the index is not one candidate-wide run. That is
  itself a blocker input: there is no single rerun of every gate script at one
  commit.
- Task-to-record matching reads the first lines of validation records plus
  curated overrides in `gates.json`. A record listed for a task shows where to
  look, not that the task's acceptance is met. "none matched" means no record was found by that rule.
- Three closed tasks (#23, #37, #99) name no merged PR (register B-03). #93 was
  traced by hand to PR #209 and recorded as an override.
- Severity and ownership of register entries are this author's reading of the
  records and open issues. Both developers must review them in #68.
- `docs/` edits do not start the CI check job on their own; run
  `make release-evidence-check` after editing the JSON inputs.
- `tasks.json` is a snapshot at `95c3168`; refresh it before the joint review.
