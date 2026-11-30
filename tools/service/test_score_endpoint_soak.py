from datetime import datetime, timedelta, timezone
import unittest

from score_endpoint_soak import MIB, SOURCES, score


class ScoreEndpointSoakTest(unittest.TestCase):
    def setUp(self):
        start = datetime(2026, 11, 30, tzinfo=timezone.utc)

        def at(seconds):
            return (start + timedelta(seconds=seconds)).isoformat()

        duration = 72 * 3600
        identity = {"windows_build": "fixture"}
        self.journal = [
            dict(type="start", schema="tst05-observer.v1", hours=72,
                 max_queue_bytes=64 * MIB, max_queue_records=4096, identity=identity),
            *[dict(type="sample", utc=at(second), state="Running", pid=1,
                   process_started_utc=at(-60), working_set_bytes=24 * MIB,
                   private_bytes=40 * MIB, peak_working_set_bytes=32 * MIB,
                   queue_bytes=1024 if second == 120 else 0,
                   queue_records=int(second == 120))
              for second in range(0, duration + 1, 10)],
            dict(type="end", identity=identity),
        ]
        self.sampling = dict(
            schema="device-audit.sampling-report.v1", provenance="endpoint_sensor",
            started_at=at(-30), ended_at=at(duration + 30), emits=4321,
            config=dict(emit_interval="1m0s",
                        budget=dict(max_cpu_percent_one_core=2, max_rss_bytes=64 * MIB),
                        sources=[dict(source=source, interval="1m0s") for source in SOURCES]),
            budget=dict(cpu_percent_one_core=0.5, os_peak_rss_bytes=32 * MIB,
                        rss_peak_bytes=31 * MIB, cpu_within_budget=True, rss_within_budget=True),
        )
        self.telemetry = [at(second) for second in range(30, duration, 60)]
        self.review = dict(
            scm_recoveries=0, delivery_retries=0, diagnostic_recoveries=0,
            unsigned_samples=0, spool_rejections=0, unexplained_losses=0,
            failure_categories=[], package_commit="fixture", controller_version="fixture",
            relay_version="fixture", model_version_and_digest="fixture",
            scm_and_service_log_review="fixture", ml05_resource_and_service_evidence="fixture",
            fed08_worker_and_staging_evidence="fixture", diagnostic_receipt_evidence="fixture",
            scored_inference_utc=[at(second) for second in range(1800, duration, 3600)],
            successful_diagnostics_utc=[at(second) for second in range(3600, duration, 86400)],
            budgeted_training_starts_utc=[at(second) for second in range(7200, duration, 86400)],
        )

    def evaluate(self):
        return score(self.journal, self.sampling, self.telemetry, self.review)

    def test_complete_windows_are_ready_only_for_evidence_review(self):
        result = self.evaluate()
        self.assertEqual(result["result"], "ready_for_evidence_review")
        self.assertEqual(result["checks"]["queue_bytes"]["observed"]["peak"], 1024)
        self.assertEqual(result["checks"]["max_sampling_gap_seconds"]["observed"], 60)

    def test_elapsed_time_cannot_hide_resource_or_recovery_regressions(self):
        del self.journal[50]
        self.journal[100]["pid"] = 2
        self.journal[101]["error"] = "queue_query"
        for row in self.journal[-91:-1]:
            row["private_bytes"] += 9 * MIB
        self.journal[-2]["queue_records"] = 1
        self.journal[-2]["queue_bytes"] = 1024
        del self.telemetry[40]
        self.review["delivery_retries"] = 1
        self.sampling["budget"]["os_peak_rss_bytes"] = 65 * MIB
        result = self.evaluate()
        self.assertEqual(result["result"], "limits_or_coverage_not_met")
        self.assertTrue(result["checks"]["duration_hours"]["within_limit"])
        for name in ("observer_gap_seconds", "observer_errors", "private_bytes_drift",
                     "observed_process_replacements", "queue_bytes", "max_sampling_gap_seconds",
                     "sampling_peak_rss_bytes", "delivery_retries"):
            self.assertFalse(result["checks"][name]["within_limit"], name)

    def test_rejects_terminal_backlog_even_below_configured_cap(self):
        self.journal[-2]["queue_records"] = 1
        self.journal[-2]["queue_bytes"] = 1024
        self.assertFalse(self.evaluate()["checks"]["queue_records"]["within_limit"])

    def test_missing_workloads_and_loosened_sampling_config_fail(self):
        self.review["scored_inference_utc"] = []
        self.review["successful_diagnostics_utc"] = []
        self.review["budgeted_training_starts_utc"][1] = "2026-11-30T03:00:00+00:00"
        self.sampling["config"]["budget"]["max_cpu_percent_one_core"] = 3
        checks = self.evaluate()["checks"]
        for name in ("scored_inference_utc", "successful_diagnostics_utc",
                     "budgeted_training_starts_utc", "sampling_configuration"):
            self.assertFalse(checks[name]["within_limit"], name)

    def test_unknown_recovery_count_preserves_measured_results(self):
        self.review["scm_recoveries"] = None
        result = self.evaluate()
        self.assertEqual(result["result"], "incomplete_evidence")
        self.assertTrue(result["checks"]["max_sampling_gap_seconds"]["within_limit"])
        self.assertIsNone(result["checks"]["scm_recoveries"]["observed"])

    def test_interrupted_journal_is_incomplete(self):
        self.journal.pop()
        with self.assertRaisesRegex(ValueError, "end marker"):
            self.evaluate()


if __name__ == "__main__":
    unittest.main()
