#!/usr/bin/env python3
"""Release approval record and fail-closed checker (REL01 #68).

Inputs (committed):

* `docs/roadmap/release-approval.json`  the sign-off record, blank until both developers approve
* the REL03 evidence inputs under `docs/roadmap/` (tasks, gates, blockers)

Output, generated so it cannot drift: `docs/roadmap/release-approval.md`.

    python3 tools/release-approval/release_approval.py build     # write the status document
    python3 tools/release-approval/release_approval.py check     # record is well formed and honest; exit 0
    python3 tools/release-approval/release_approval.py verdict   # exit 0 only if release is approved

`check` never decides a release. It fails when the record or the status document
is malformed or stale, or when a sign-off is recorded while the evidence still
blocks approval. `verdict` is the gate REL02 #69 reads: it exits 0 only when
every reason below is absent AND both developers have recorded approval.

Approval is blocked while any of these hold:

* an open P0 entry in the blocker register (except the one entry in `approval_blockers`, which
  only says the approval and publication are still to come, and clears with them),
* a gate that is not closed,
* a roadmap task other than REL01/REL02 (epics excepted) that is open,
* a required evidence class (dataset/model metric, claimed platform, selected
  asset, chain, restore) with an open blocker or a missing record,
* an evidence index that is stale, inconsistent, or taken at another commit
  than the task snapshot.

Calendar dates, deadlines and staging results are not inputs: the record has no
field for them and rejects unknown fields. Standard library only.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / "docs" / "roadmap" / "release-approval.json"
STATUS = ROOT / "docs" / "roadmap" / "release-approval.md"

_spec = importlib.util.spec_from_file_location("release_evidence", ROOT / "tools" / "release-evidence" / "release_evidence.py")
ev = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ev)

CLASS_IDS = ["dataset_model_metric", "claimed_platform", "selected_asset", "chain", "restore"]
APPROVAL_KEYS = {"developer", "approved", "evidence_commit", "recorded_at", "statement"}
CLASS_KEYS = {"id", "title", "blockers", "records", "reading"}
RECORD_KEYS = {"required_developers", "approval_blockers", "evidence_classes", "approvals"}
RELEASE_TASKS = {68, 69}  # REL01 and REL02 are the approval and publication themselves
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}(T[\d:.]+Z)?$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")


def load():
    tasks, gates, blockers = ev.load()
    return tasks, gates, blockers, ev.read_json(RECORD)


def blocking_reasons(tasks, gates, blockers, record) -> list[str]:
    """Every reason approval is not allowed. Empty means the evidence permits approval."""
    why: list[str] = []
    by_id = {b["id"]: b for b in blockers}
    # A blocker that only records "approval and publication are still to come" would block its own
    # clearing, so the record names it and it is not counted; it may cover nothing but those tasks.
    exempt = set(record["approval_blockers"])
    for bid in sorted(exempt):
        b = by_id.get(bid)
        if b is None or not b["tasks"] or not set(b["tasks"]) <= RELEASE_TASKS | {150} or b["kind"] != "p0_decision":
            why.append(f"approval blocker {bid} must exist, be a p0_decision and cover only #68, #69 and #150")
    counted = [b for b in blockers if b["id"] not in exempt]
    for b in counted:
        if b["status"] == "open" and b["severity"] == "P0":
            why.append(f"open P0 blocker {b['id']}: {b['title']}")
    for g in gates["gates"]:
        if ev.computed_gate_status(g, counted) != "closed":
            why.append(f"gate {g['id']} ({g['window']}) is not closed")
    for t in tasks["tasks"]:
        if t["state"] != "closed" and not t["epic"] and t["number"] not in RELEASE_TASKS:
            why.append(f"task #{t['number']} is open: {t['title']}")
    for c in record["evidence_classes"]:
        for bid in c["blockers"]:
            if bid not in by_id:
                why.append(f"evidence class {c['id']} names unknown blocker {bid}")
            elif by_id[bid]["status"] != "closed":
                why.append(f"evidence class {c['id']} is missing: {bid} is open")
        for rec in c["records"]:
            if not (ROOT / rec).is_file():
                why.append(f"evidence class {c['id']} cites a record that does not exist: {rec}")
        if not c["records"]:
            why.append(f"evidence class {c['id']} cites no record")
    if tasks["main_commit"] != gates["candidate_commit"]:
        why.append(f"task snapshot {tasks['main_commit'][:12]} and evidence commit {gates['candidate_commit'][:12]} differ")
    why += [f"evidence index: {e}" for e in ev.problems(tasks, gates, blockers)]
    return why


def signoff_state(record) -> tuple[list[str], list[str]]:
    approved = [a["developer"] for a in record["approvals"] if a["approved"]]
    pending = [d for d in record["required_developers"] if d not in approved]
    return approved, pending


def record_problems(tasks, gates, blockers, record, reasons) -> list[str]:
    errs: list[str] = []
    if set(record) != RECORD_KEYS:
        errs.append(f"record keys must be exactly {sorted(RECORD_KEYS)}, found {sorted(record)}")
        return errs
    devs = record["required_developers"]
    if len(devs) != 2 or len(set(devs)) != 2:
        errs.append("exactly two distinct required developers are needed")
    if [c["id"] for c in record["evidence_classes"]] != CLASS_IDS:
        errs.append(f"evidence classes must be exactly {CLASS_IDS}")
    for c in record["evidence_classes"]:
        if set(c) != CLASS_KEYS:
            errs.append(f"evidence class {c.get('id')}: keys must be exactly {sorted(CLASS_KEYS)}")
    if [a.get("developer") for a in record["approvals"]] != devs:
        errs.append("approvals must list each required developer once, in order")
    for a in record["approvals"]:
        who = a.get("developer")
        if set(a) != APPROVAL_KEYS:
            errs.append(f"approval {who}: keys must be exactly {sorted(APPROVAL_KEYS)}; deadline, staging or other"
                        " grounds are not accepted")
            continue
        if not isinstance(a["approved"], bool):
            errs.append(f"approval {who}: approved must be true or false")
        elif a["approved"]:
            if a["evidence_commit"] != gates["candidate_commit"] or not COMMIT.match(a["evidence_commit"]):
                errs.append(f"approval {who}: evidence_commit must be the reviewed evidence commit {gates['candidate_commit']}")
            if not DATE.match(a["recorded_at"]):
                errs.append(f"approval {who}: recorded_at must be an ISO date")
            if not a["statement"].strip():
                errs.append(f"approval {who}: a statement naming what was reviewed is required")
            if reasons:
                errs.append(f"approval {who}: recorded while {len(reasons)} reason(s) block approval, first: {reasons[0]}")
        elif a["evidence_commit"] or a["recorded_at"] or a["statement"]:
            errs.append(f"approval {who}: fields must be blank until approved is true")
    return errs


def render(tasks, gates, blockers, record, reasons) -> str:
    approved, pending = signoff_state(record)
    open_p0 = [b for b in blockers if b["status"] == "open" and b["severity"] == "P0"]
    by_id = {b["id"]: b for b in blockers}
    decision = "APPROVABLE (sign-off still required)" if not reasons else "BLOCKED"
    out = [
        "# Release approval status", "",
        "<!-- Generated by tools/release-approval/release_approval.py from release-approval.json and the REL03 inputs. "
        "Edit the inputs, then run `make release-approval`. -->", "",
        f"REL01 [#68](https://github.com/{ev.REPO}/issues/68). Evidence commit `{gates['candidate_commit'][:12]}`. "
        "This document states whether the recorded evidence permits approval; it is not an approval. Only the two "
        "developers can approve, by editing `release-approval.json` with a statement of what each reviewed. Calendar "
        "deadlines and a successful staging run are not evidence and cannot change this result.", "",
        f"**Evidence verdict: {decision}.** {len(reasons)} reason(s) block approval; {len(open_p0)} open P0 blocker(s). "
        f"Sign-off: {len(approved)} of {len(record['required_developers'])} recorded.", "",
        "## Sign-off", "", "| Developer | Approved | Evidence commit | Recorded | Statement |", "| --- | --- | --- | --- | --- |",
    ]
    for a in record["approvals"]:
        out.append(f"| @{a['developer']} | {'yes' if a['approved'] else 'no'} | {a['evidence_commit'][:12] or '-'} | "
                   f"{a['recorded_at'] or '-'} | {a['statement'].strip() or '-'} |")
    out += ["", "## Required evidence classes", "", "| Class | Status | Open blockers | Records | What closes it |", "| --- | --- | --- | --- | --- |"]
    for c in record["evidence_classes"]:
        open_ids = [b for b in c["blockers"] if b not in by_id or by_id[b]["status"] != "closed"]
        recs = "; ".join(f"[{Path(r).name}]({os.path.relpath(ROOT / r, STATUS.parent).replace(os.sep, '/')})" for r in c["records"])
        out.append(f"| {c['title']} | {'missing' if open_ids else 'present'} | {', '.join(open_ids) or '-'} | {recs} | {c['reading']} |")
    out += ["", "## Reasons approval is blocked", ""]
    out += [f"- {r}" for r in reasons] or ["None."]
    out.append("")
    return "\n".join(out)


def build(write: bool) -> int:
    tasks, gates, blockers, record = load()
    reasons = blocking_reasons(tasks, gates, blockers, record)
    errs = record_problems(tasks, gates, blockers, record, reasons)
    if errs:
        print("refused:\n  " + "\n  ".join(errs), file=sys.stderr)
        return 1
    text = render(tasks, gates, blockers, record, reasons)
    if write:
        STATUS.write_text(text)
        print(f"wrote {STATUS.relative_to(ROOT)}")
        return 0
    if not STATUS.is_file() or STATUS.read_text() != text:
        print("stale status document, run `make release-approval`", file=sys.stderr)
        return 1
    print(f"ok: record consistent; approval is {'permitted by the evidence' if not reasons else 'blocked by ' + str(len(reasons)) + ' reason(s)'}.")
    return 0


def verdict() -> int:
    tasks, gates, blockers, record = load()
    reasons = blocking_reasons(tasks, gates, blockers, record)
    errs = record_problems(tasks, gates, blockers, record, reasons)
    _, pending = signoff_state(record)
    if errs or reasons or pending:
        print("release NOT approved:", file=sys.stderr)
        for line in errs + reasons + [f"no recorded approval from @{d}" for d in pending]:
            print(f"  - {line}", file=sys.stderr)
        return 1
    print("release approved by both developers on the current evidence")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["build", "check", "verdict"])
    args = parser.parse_args(argv)
    if args.command == "verdict":
        return verdict()
    return build(write=args.command == "build")


if __name__ == "__main__":
    sys.exit(main())
