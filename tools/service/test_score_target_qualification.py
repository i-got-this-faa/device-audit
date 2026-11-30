"""Synthetic evidence exercises the scorer without claiming a physical run."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

from score_target_qualification import POLICY, SOURCES, TRIALS, read_json, score
from test_evaluation_policy import passing_report, resource_report


class TargetQualificationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.policy = read_json(POLICY)
        self.evaluation = passing_report(self.policy)
        self.resources = resource_report(self.policy, "endpoint_inference")
        model = self.evaluation["model"]["artifact_sha256"]
        self.resources["artifact_sha256"] = model
        self.sampling = {
            "schema": "device-audit.sampling-report.v1",
            "provenance": "endpoint_sensor",
            "host": {"goos": "windows", "goarch": "amd64", "core_count": 12,
                     "cpu_model": "AMD Ryzen 5 5600H with Radeon Graphics",
                     "os_version": "10.0.26200"},
            "started_at": "2026-11-01T00:00:00Z",
            "ended_at": "2026-11-03T00:00:00Z",
            "emits": 2880,
            "config": {
                "emit_interval": "1m0s",
                "budget": {"max_cpu_percent_one_core": 2, "max_rss_bytes": 64 << 20},
                "sources": [{"source": name, "interval": "1m0s"} for name in sorted(SOURCES)],
            },
            "budget": {"cpu_percent_one_core": 2, "os_peak_rss_bytes": 64 << 20,
                       "rss_peak_bytes": 60 << 20, "cpu_within_budget": True, "rss_within_budget": True},
            "sources": [{"source": name, "interval_ms": 60000, "reads": 2880,
                         "known_readings": 2880, "null_readings": 0} for name in sorted(SOURCES)],
        }
        self.bundle = {
            "schema": "tst06-evidence.v1",
            "target": "windows-11-home-single-language-25h2-x64-hp-victus",
            "package_commit": "1" * 40,
            "package_sha256": "2" * 64,
            "installed_executable_sha256": "3" * 64,
            "windows_build": "26200.9711",
            "model_sha256": model,
            "trials": {name: {"status": "pass", "evidence": "synthetic"} for name in TRIALS},
            "evaluation": "evaluation.json",
            "resources": "inference.json",
            "sampling": "sampling.json",
        }

    def run_score(self):
        for key in ("evaluation", "resources", "sampling"):
            if key in self.bundle:
                (self.directory / self.bundle[key]).write_text(json.dumps(getattr(self, key)))
        return score(self.bundle, self.policy, self.directory)

    def test_complete_bundle_requires_review(self):
        self.assertEqual(self.run_score()["status"], "ready_for_review")

    def test_each_unrun_trial_blocks(self):
        trials = copy.deepcopy(self.bundle["trials"])
        for trial in TRIALS:
            with self.subTest(trial=trial):
                self.bundle["trials"] = trials | {trial: {"status": "untested"}}
                self.assertEqual(self.run_score()["status"], "blocked")

    def test_missing_report_and_unreferenced_pass_block(self):
        self.bundle.pop("resources")
        self.bundle["trials"]["reboot_during_probe"].pop("evidence")
        result = self.run_score()
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["checks"]["resources"]["status"], "untested")
        self.assertEqual(result["checks"]["reboot_during_probe"]["status"], "untested")

    def test_recorded_failure_remains_visible_with_missing_evidence(self):
        self.bundle.pop("resources")
        self.bundle["trials"]["offline_result_and_ack_retry"]["status"] = "fail"
        self.assertEqual(self.run_score()["status"], "fail")

    def test_held_out_verdict_is_recomputed(self):
        self.evaluation["gate"] = {"status": "pass"}
        self.evaluation["metrics"]["brier_skill_vs_prevalence"] = {"point": 0, "lower": -1, "upper": 1}
        self.assertEqual(self.run_score()["checks"]["evaluation"]["status"], "fail")

    def test_resource_limits_and_model_identity(self):
        self.resources["latency_p95_ms"] += 1
        self.resources["artifact_sha256"] = "f" * 64
        checks = self.run_score()["checks"]
        self.assertEqual(checks["resources"]["status"], "fail")
        self.assertEqual(checks["resource_model_match"]["status"], "fail")

    def test_fixture_sampling_and_exceeded_budget_fail(self):
        self.sampling["provenance"] = "fixture"
        self.sampling["budget"]["os_peak_rss_bytes"] += 1
        self.sampling["sources"].pop()
        checks = self.run_score()["checks"]
        for name in ("sampling", "sampling_budget", "sampling_sources"):
            self.assertEqual(checks[name]["status"], "fail")

    def test_null_readings_need_accounted_reasons(self):
        source = self.sampling["sources"][0]
        source["known_readings"] = 0
        source["null_readings"] = 2880
        self.assertEqual(self.run_score()["checks"]["sampling_sources"]["status"], "fail")
        source["reasons"] = {"sensor_unavailable": 2880}
        checks = self.run_score()["checks"]
        self.assertEqual(checks["sampling_sources"]["status"], "pass")
        self.assertEqual(checks["sampling_sources"]["availability"][source["source"]]["known_readings"], 0)

    def test_virtual_resource_report_blocks(self):
        self.resources["host"]["physical"] = False
        self.assertEqual(self.run_score()["status"], "blocked")


if __name__ == "__main__":
    unittest.main()
