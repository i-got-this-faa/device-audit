"""Tests for the requalification verifier (FIX06SR #148). No drill is run."""

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import requalify  # noqa: E402


def passing_report(commit: str) -> dict:
    return {
        "schema": requalify.SCHEMA,
        "candidate": {"commit": commit, "tree_clean": True},
        "definition_sha256": requalify.definition_sha256(),
        "steps": [{"id": step["id"], "status": "pass"} for step in requalify.STEPS],
        "blockers": [
            {"id": b["id"], "tests": [{"name": n, "status": "pass"} for g in b["tests"] for n in g["names"]]}
            for b in json.loads(requalify.BLOCKERS.read_text())["blockers"]
        ],
    }


SHALLOW = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=requalify.ROOT, capture_output=True, text=True).stdout.strip() == "true"


@unittest.skipIf(SHALLOW, "ancestry checks need full git history (fetch-depth: 0)")
class VerifyTests(unittest.TestCase):
    def setUp(self):
        # The real repository supplies the fix commits, so HEAD must contain them.
        self.head = requalify.git_commit()
        self.base = passing_report(self.head)

    def check(self, report, commit=None):
        return requalify.verify_report(report, commit or self.head)

    def test_complete_report_for_the_candidate_closes(self):
        self.assertEqual(self.check(self.base), ([], []))

    def test_report_for_another_commit_is_stale(self):
        report = copy.deepcopy(self.base)
        report["candidate"]["commit"] = "0" * 40
        refusals, _ = self.check(report)
        self.assertTrue(any("stale" in r for r in refusals), refusals)

    def test_pre_fix_evidence_cannot_close_a_blocker(self):
        # A commit before the fix: the first commit of the repository.
        first = requalify.sh(["git", "rev-list", "--max-parents=0", "HEAD"]).stdout.split()[0]
        report = copy.deepcopy(self.base)
        report["candidate"]["commit"] = first
        refusals, _ = requalify.verify_report(report, first)
        self.assertTrue(any("is not in the candidate" in r for r in refusals), refusals)

    def test_report_from_a_dirty_tree_is_refused(self):
        report = copy.deepcopy(self.base)
        report["candidate"]["tree_clean"] = False
        self.assertTrue(any("uncommitted" in r for r in self.check(report)[0]))

    def test_a_dropped_step_or_blocker_is_refused(self):
        report = copy.deepcopy(self.base)
        report["steps"].pop()
        self.assertTrue(any("missing from the report" in r for r in self.check(report)[0]))
        report = copy.deepcopy(self.base)
        report["blockers"].pop(0)
        self.assertTrue(any("no regression evidence" in r for r in self.check(report)[0]))

    def test_a_weaker_definition_is_refused(self):
        report = copy.deepcopy(self.base)
        report["definition_sha256"] = "0" * 64
        self.assertTrue(any("different step or blocker definition" in r for r in self.check(report)[0]))

    def test_failed_and_skipped_tests_are_not_passes(self):
        for status in ("fail", "skip", "missing"):
            report = copy.deepcopy(self.base)
            report["blockers"][0]["tests"][0]["status"] = status
            refusals, _ = self.check(report)
            self.assertTrue(any("not pass" in r for r in refusals), (status, refusals))
        report = copy.deepcopy(self.base)
        report["steps"][0]["status"] = "fail"
        self.assertTrue(any("failed" in r for r in self.check(report)[0]))

    def test_a_step_that_did_not_run_leaves_the_gate_open_not_closed(self):
        report = copy.deepcopy(self.base)
        report["steps"][-1] = {"id": report["steps"][-1]["id"], "status": "not_run", "reason": "the Docker daemon is unavailable"}
        refusals, open_items = self.check(report)
        self.assertEqual(refusals, [])
        self.assertEqual(len(open_items), 1)
        self.assertIn("Docker", open_items[0])

    def test_unknown_schema_is_refused(self):
        report = copy.deepcopy(self.base)
        report["schema"] = "other"
        self.assertTrue(self.check(report)[0])

    def test_every_blocker_fix_is_in_this_repository(self):
        for blocker in json.loads(requalify.BLOCKERS.read_text())["blockers"]:
            self.assertTrue(requalify.is_ancestor(blocker["fixed_in"], "HEAD"), blocker["id"])

    def test_blocker_tests_exist(self):
        for blocker in json.loads(requalify.BLOCKERS.read_text())["blockers"]:
            for group in blocker["tests"]:
                files = subprocess.run(["grep", "-rl", "--include=*_test.go", "-e", "func " + group["names"][0] + "(", str(requalify.ROOT / group["package"])],
                                       capture_output=True, text=True).stdout
                self.assertTrue(files, f"{blocker['id']}: {group['names'][0]} not found in {group['package']}")
                for name in group["names"]:
                    found = subprocess.run(["grep", "-rq", "--include=*_test.go", "-e", "func " + name + "(", str(requalify.ROOT / group["package"])]).returncode == 0
                    self.assertTrue(found, f"{blocker['id']}: {name} not found")


@unittest.skipIf(SHALLOW, "ancestry checks need full git history (fetch-depth: 0)")
class CliTests(unittest.TestCase):
    def test_verify_exit_codes(self):
        head = requalify.git_commit()
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.json"
            good.write_text(json.dumps(passing_report(head)))
            stale = Path(tmp) / "stale.json"
            report = passing_report(head)
            report["candidate"]["commit"] = "1" * 40
            stale.write_text(json.dumps(report))
            open_report = Path(tmp) / "open.json"
            report = passing_report(head)
            report["steps"][-1] = {"id": report["steps"][-1]["id"], "status": "not_run", "reason": "x"}
            open_report.write_text(json.dumps(report))
            self.assertEqual(requalify.main(["verify", str(good)]), 0)
            self.assertEqual(requalify.main(["verify", str(stale)]), 1)
            self.assertEqual(requalify.main(["verify", str(open_report)]), 3)
            self.assertEqual(requalify.main(["verify", str(Path(tmp) / "missing.json")]), 2)


if __name__ == "__main__":
    unittest.main()
