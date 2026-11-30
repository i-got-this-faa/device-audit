"""Tests for the release approval record and checker (REL01 #68).

Synthetic inputs prove each refusal: approval is blocked by an open P0, an open
gate, an open task, a missing evidence class, or a stale or mismatched evidence
commit, and deadlines or staging results can neither be recorded nor change the
verdict. The committed record must stay blank while evidence blocks approval.
"""

import copy
import importlib.util
import io
import contextlib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("release_approval", HERE / "release_approval.py")
ra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ra)
ev = ra.ev

SHA = "a" * 40


def task(n, state="closed", epic=False):
    return {"number": n, "code": f"T{n}", "title": f"t{n}", "state": state, "window": "Weeks 1-2: A", "epic": epic,
            "dependencies": [], "pull_requests": [1]}


def ready():
    """Inputs under which the evidence permits approval and both sign-offs are recorded."""
    tasks = {"main_commit": SHA, "tasks": [task(1), task(68, "open"), task(69, "open"), task(5, "open", epic=True)]}
    evidence = [{"doc": "README.md", "rqs": list(ev.RQS), "revision": "r", "result": "x", "command": "c"}]
    gates = {"candidate_commit": SHA, "closed_without_pull_request": {}, "gates": [
        {"id": f"G{i}", "window": "w", "window_title": "Weeks 1-2: A", "record": "README.md",
         "recorded_status": "closed", "recorded_verdict": "closed", "summary": "s", "evidence": copy.deepcopy(evidence)}
        for i in range(1, 7)]}
    blockers = [{"id": f"B-{i}", "gate": "G1", "severity": "P0" if i % 2 else "P1", "kind": "missing_evidence",
                 "title": "t", "detail": "d", "evidence": ["README.md"], "owner": "o", "closes_when": "c",
                 "status": "closed", "rqs": ["RQ-01"], "tasks": []} for i in range(1, 7)]
    blockers.append({"id": "B-7", "gate": "G1", "severity": "P0", "kind": "p0_decision", "title": "t", "detail": "d",
                     "evidence": ["README.md"], "owner": "o", "closes_when": "c", "status": "open",
                     "rqs": ["RQ-01"], "tasks": [68, 69]})
    record = {"required_developers": ["a", "b"], "approval_blockers": ["B-7"], "approvals": [
        {"developer": d, "approved": True, "evidence_commit": SHA, "recorded_at": "2027-01-02",
         "statement": "reviewed the index, gates, decisions and closures"} for d in ("a", "b")],
        "evidence_classes": [{"id": c, "title": c, "blockers": [f"B-{i}"], "records": ["README.md"], "reading": "r"}
                             for i, c in enumerate(ra.CLASS_IDS, 1)]}
    return tasks, gates, blockers, record


class Rules(unittest.TestCase):
    def reasons(self, mutate=lambda *a: None):
        tasks, gates, blockers, record = ready()
        mutate(tasks, gates, blockers, record)
        return ra.blocking_reasons(tasks, gates, blockers, record), record_problems_of(tasks, gates, blockers, record)

    def has(self, text, mutate):
        reasons, _ = self.reasons(mutate)
        self.assertTrue(any(text in r for r in reasons), (text, reasons))

    def test_ready_inputs_are_approvable(self):
        reasons, errs = self.reasons()
        self.assertEqual((reasons, errs), ([], []))

    def test_approval_blocker_is_exempt_only_when_it_covers_release_tasks(self):
        self.has("approval blocker B-7", lambda t, g, b, r: b[-1].update(tasks=[68, 3]))
        self.has("approval blocker B-7", lambda t, g, b, r: b[-1].update(kind="missing_evidence"))
        self.has("approval blocker B-9", lambda t, g, b, r: r.update(approval_blockers=["B-9"]))

    def test_open_p0_blocks(self):
        self.has("open P0 blocker B-1", lambda t, g, b, r: b[0].update(status="open"))

    def test_open_p1_alone_does_not_block_but_gate_stays_open(self):
        reasons, _ = self.reasons(lambda t, g, b, r: b[1].update(status="open"))
        self.assertFalse(any("open P0" in x for x in reasons))

    def test_gate_not_closed_blocks(self):
        self.has("gate G2", lambda t, g, b, r: g["gates"][1].update(recorded_status="open"))

    def test_open_task_blocks_but_release_tasks_and_epics_do_not(self):
        self.has("task #7 is open", lambda t, g, b, r: t["tasks"].append(task(7, "open")))

    def test_missing_evidence_class_blocks(self):
        self.has("evidence class chain is missing", lambda t, g, b, r: b[3].update(status="open"))

    def test_unknown_blocker_in_class_blocks(self):
        self.has("unknown blocker", lambda t, g, b, r: r["evidence_classes"][0]["blockers"].append("B-99"))

    def test_missing_record_file_blocks(self):
        self.has("does not exist", lambda t, g, b, r: r["evidence_classes"][0]["records"].append("docs/nope.md"))

    def test_class_with_no_record_blocks(self):
        self.has("cites no record", lambda t, g, b, r: r["evidence_classes"][0].update(records=[]))

    def test_snapshot_commit_mismatch_blocks(self):
        self.has("differ", lambda t, g, b, r: t.update(main_commit="b" * 40))

    def test_inconsistent_evidence_index_blocks(self):
        self.has("evidence index:", lambda t, g, b, r: g["gates"].pop())

    def test_sign_off_with_open_p0_is_refused(self):
        _, errs = self.reasons(lambda t, g, b, r: b[0].update(status="open"))
        self.assertTrue(any("recorded while" in e for e in errs), errs)

    def test_stale_evidence_commit_in_sign_off(self):
        _, errs = self.reasons(lambda t, g, b, r: r["approvals"][0].update(evidence_commit="b" * 40))
        self.assertTrue(any("evidence_commit" in e for e in errs), errs)

    def test_sign_off_needs_statement_and_date(self):
        def m(t, g, b, r):
            r["approvals"][0].update(statement=" ", recorded_at="soon")
        _, errs = self.reasons(m)
        self.assertEqual(sum("approval a" in e for e in errs), 2, errs)

    def test_deadline_and_staging_fields_are_rejected(self):
        for field in ("deadline_passed", "staging_passed", "authorized_by_deadline"):
            _, errs = self.reasons(lambda t, g, b, r, f=field: r["approvals"][0].update({f: True}))
            self.assertTrue(any("not accepted" in e for e in errs), (field, errs))

    def test_deadline_and_staging_cannot_change_reasons(self):
        base, _ = self.reasons(lambda t, g, b, r: b[0].update(status="open"))
        extra, _ = self.reasons(lambda t, g, b, r: (b[0].update(status="open"),
                                                    r.update(deadline_passed=True, staging_passed=True)))
        self.assertEqual(base, extra)

    def test_blank_fields_required_until_approved(self):
        _, errs = self.reasons(lambda t, g, b, r: r["approvals"][0].update(approved=False))
        self.assertTrue(any("blank until approved" in e for e in errs), errs)

    def test_both_developers_required(self):
        _, errs = self.reasons(lambda t, g, b, r: r["approvals"].pop())
        self.assertTrue(any("each required developer" in e for e in errs), errs)

    def test_single_developer_cannot_cover_both(self):
        _, errs = self.reasons(lambda t, g, b, r: r.update(required_developers=["a", "a"]))
        self.assertTrue(any("two distinct" in e for e in errs), errs)

    def test_pending_lists_missing_approvals(self):
        tasks, gates, blockers, record = ready()
        record["approvals"][1].update(approved=False, evidence_commit="", recorded_at="", statement="")
        self.assertEqual(ra.signoff_state(record), (["a"], ["b"]))


def record_problems_of(tasks, gates, blockers, record):
    return ra.record_problems(tasks, gates, blockers, record, ra.blocking_reasons(tasks, gates, blockers, record))


class Committed(unittest.TestCase):
    def test_committed_record_is_current_and_consistent(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ra.main(["check"]), 0)

    def test_committed_verdict_is_not_approved_while_p0_open(self):
        tasks, gates, blockers, record = ra.load()
        if any(b["status"] == "open" and b["severity"] == "P0" for b in blockers):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(ra.verdict(), 1)
            self.assertEqual(ra.signoff_state(record)[0], [])  # nobody may sign off over an open P0


if __name__ == "__main__":
    unittest.main()
