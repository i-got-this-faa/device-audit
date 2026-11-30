"""Tests for the six-gate evidence index checker (REL03 #150).

They run `problems` on small synthetic inputs and on the committed files, so a
hidden open task, a broken dependency closure, an unexplained open gate or a
stale generated document fails here.
"""

import contextlib
import copy
import importlib.util
import io
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("release_evidence", HERE / "release_evidence.py")
re_ = importlib.util.module_from_spec(spec)
spec.loader.exec_module(re_)


def task(n, state="closed", deps=(), window="Weeks 1-2: A", prs=(1,), epic=False):
    return {"number": n, "code": f"T{n}", "title": f"t{n}", "state": state, "window": window, "epic": epic,
            "dependencies": list(deps), "pull_requests": list(prs)}


def good():
    tasks = {"main_commit": "a" * 40, "tasks": [task(1), task(2, deps=[1])]}
    evidence = [{"doc": "README.md", "rqs": list(re_.RQS), "revision": "r", "result": "x", "command": "c"}]
    gates = {"candidate_commit": "a" * 40, "closed_without_pull_request": {}, "gates": [
        {"id": f"G{i}", "window": "w", "window_title": "Weeks 1-2: A", "record": "README.md",
         "recorded_status": "open", "recorded_verdict": "open", "summary": "s", "evidence": copy.deepcopy(evidence)}
        for i in range(1, 7)]}
    blockers = [{"id": f"B-{i}", "gate": f"G{i}", "severity": "P0", "kind": "missing_evidence", "title": "t",
                 "detail": "d", "evidence": ["README.md"], "owner": "o", "closes_when": "c", "status": "open",
                 "rqs": ["RQ-01"], "tasks": []} for i in range(1, 7)]
    return tasks, gates, blockers


class Rules(unittest.TestCase):
    def errs(self, mutate=lambda *a: None):
        tasks, gates, blockers = good()
        mutate(tasks, gates, blockers)
        return re_.problems(tasks, gates, blockers)

    def has(self, text, mutate):
        self.assertTrue(any(text in e for e in self.errs(mutate)), self.errs(mutate))

    def test_good_inputs_pass(self):
        self.assertEqual(self.errs(), [])

    def test_missing_dependency(self):
        self.has("not in the snapshot", lambda t, g, b: t["tasks"][1]["dependencies"].append(99))

    def test_cycle(self):
        def m(t, g, b):
            t["tasks"][0]["dependencies"].append(2)
        self.has("dependency cycle", m)

    def test_closed_task_with_open_dependency(self):
        def m(t, g, b):
            t["tasks"][0]["state"] = "open"
            b[0]["tasks"] = [1]
        self.has("closed but depends on open #1", m)

    def test_open_task_must_be_a_blocker(self):
        self.has("is in no open blocker", lambda t, g, b: t["tasks"].append(task(3, state="open", prs=())))

    def test_open_task_covered_by_blocker(self):
        def m(t, g, b):
            t["tasks"].append(task(3, state="open", prs=()))
            b[0]["tasks"] = [3]
        self.assertEqual(self.errs(m), [])

    def test_epics_are_not_blockers(self):
        self.assertEqual(self.errs(lambda t, g, b: t["tasks"].append(task(3, state="open", prs=(), epic=True))), [])

    def test_gate_open_without_blocker(self):
        self.has("no open blocker", lambda t, g, b: b.pop(0))

    def test_closed_blocker_does_not_cover_gate(self):
        self.has("no open blocker", lambda t, g, b: b[0].update(status="closed"))

    def test_gate_closed_is_not_shown_while_blocker_open(self):
        tasks, gates, blockers = good()
        gates["gates"][0]["recorded_status"] = "closed"
        self.assertEqual(re_.computed_gate_status(gates["gates"][0], blockers), "open")
        blockers[0]["status"] = "closed"
        self.assertEqual(re_.computed_gate_status(gates["gates"][0], blockers), "closed")

    def test_exactly_six_gates(self):
        self.has("exactly six", lambda t, g, b: g["gates"].pop())

    def test_unknown_window(self):
        self.has("no task uses", lambda t, g, b: g["gates"][0].update(window_title="Weeks 99: X"))

    def test_requirement_without_evidence(self):
        def m(t, g, b):
            for gate in g["gates"]:
                for e in gate["evidence"]:
                    e["rqs"] = [r for r in e["rqs"] if r != "RQ-07"]
        self.has("RQ-07 has no gate evidence", m)

    def test_evidence_needs_command_or_procedure(self):
        self.has("no command or procedure", lambda t, g, b: g["gates"][0]["evidence"][0].pop("command"))

    def test_evidence_file_must_exist(self):
        self.has("does not exist", lambda t, g, b: g["gates"][0]["evidence"][0].update(doc="docs/nope.md"))

    def test_blocker_needs_evidence_and_known_gate(self):
        self.has("cites no evidence", lambda t, g, b: b[0].update(evidence=[]))
        self.has("unknown gate", lambda t, g, b: b[0].update(gate="G9"))
        self.has("invalid kind", lambda t, g, b: b[0].update(kind="vibes"))
        self.has("duplicate blocker", lambda t, g, b: b[1].update(id="B-1"))

    def test_closed_task_without_pr_needs_explanation(self):
        self.has("no merged pull request", lambda t, g, b: t["tasks"][0].update(pull_requests=[]))
        def m(t, g, b):
            t["tasks"][0]["pull_requests"] = []
            g["closed_without_pull_request"]["1"] = "why"
        self.assertEqual(self.errs(m), [])


class Committed(unittest.TestCase):
    def test_committed_files_pass_and_are_current(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = re_.main(["check"])
        self.assertEqual(code, 0, err.getvalue())

    def test_stale_generated_file_is_refused(self):
        original = re_.INDEX.read_text()
        try:
            re_.INDEX.write_text(original + "\nedited by hand\n")
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(re_.main(["check"]), 1)
            self.assertIn("stale", err.getvalue())
        finally:
            re_.INDEX.write_text(original)

    def test_committed_register_keeps_release_blocked(self):
        _, gates, blockers = re_.load()
        self.assertTrue(any(b["status"] == "open" and b["severity"] == "P0" for b in blockers))
        self.assertTrue(all(re_.computed_gate_status(g, blockers) != "closed" for g in gates["gates"]))

    def test_register_holds_every_failed_ml05_check(self):
        _, _, blockers = re_.load()
        text = " ".join(b["detail"] for b in blockers)
        for name in ("baseline_average_precision", "brier_skill", "observed_expected_low", "calibration_slope_low"):
            self.assertIn(name, text)


if __name__ == "__main__":
    unittest.main()
