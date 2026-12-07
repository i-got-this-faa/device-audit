"""#355 NVMe evaluation policy, dataset provenance pins, and calibrated training pipeline tests."""
from __future__ import annotations

from datetime import date, timedelta
import hashlib
import json
from pathlib import Path
import unittest

from device_audit_models import baseline, evaluation, features, nvme_pipeline
from device_audit_models.held_out_metrics import ScoredWindow

ROOT = Path(__file__).resolve().parents[2]


class NVMePolicyAndPipelineTests(unittest.TestCase):
    def test_ml05_nvme_policy_validates_and_leaves_hdd_policy_immutable(self):
        hdd_policy = json.loads((ROOT / "models/evaluation/ml05-policy.json").read_text(encoding="utf-8"))
        self.assertEqual(
            evaluation.policy_sha256(hdd_policy),
            "9a5d1e1e490b81b701cd86fb739d80a3b4bdbe2330c489d38265ec40e84e3d48",
        )

        nvme_policy = json.loads(nvme_pipeline.DEFAULT_NVME_EVALUATION.read_text(encoding="utf-8"))
        evaluation.validate_policy(nvme_policy)
        self.assertEqual(nvme_policy["policy_version"], "ml05-nvme.v1")
        self.assertEqual(nvme_policy["feature_version"], features.NVME_FEATURE_VERSION)
        self.assertEqual(
            nvme_policy["resource_budgets"]["endpoint_inference"]["artifact_max_bytes"],
            16 * 1024 * 1024,
        )
        self.assertEqual(
            nvme_policy["resource_budgets"]["endpoint_inference"]["peak_working_set_max_bytes"],
            64 * 1024 * 1024,
        )
        self.assertEqual(
            nvme_policy["resource_budgets"]["endpoint_inference"]["latency_p95_max_ms"],
            200,
        )

        partition_policy = json.loads(nvme_pipeline.DEFAULT_NVME_POLICY.read_text(encoding="utf-8"))
        manifest_bytes = nvme_pipeline.DEFAULT_NVME_MANIFEST.read_bytes()
        self.assertEqual(evaluation.verify_pins(nvme_policy, partition_policy, manifest_bytes), [])

        manifest = json.loads(manifest_bytes)
        self.assertEqual(manifest["status"], "awaiting_labeled_dataset")
        for split in ("train", "validation", "test"):
            self.assertEqual(manifest["partitions"][split]["positive_event_count"], 0)

    def test_nvme_training_spec_loads_and_matches_frozen_features(self):
        spec, spec_bytes = baseline.load_spec(nvme_pipeline.DEFAULT_NVME_SPEC)
        self.assertEqual(spec["feature_version"], features.NVME_FEATURE_VERSION)
        self.assertEqual(spec["architecture"], baseline.ARCH_CALIBRATED)
        self.assertEqual(spec["features"], [name for name, _ in features.NVME_FEATURES])
        self.assertEqual(spec["calibration"]["method"], baseline.CALIBRATION_METHOD_PLATT_OOF)
        self.assertEqual(spec["calibration"]["folds"], 5)
        self.assertNotIn(b"\r", spec_bytes)

    def test_nvme_rule_score_orders_severity_and_handles_missing(self):
        self.assertIsNone(nvme_pipeline.nvme_rule_score([{}]))
        healthy = nvme_pipeline.nvme_rule_score([{
            "critical_warning_flags": 0,
            "percentage_used": 12,
            "available_spare_percent": 100,
            "media_errors": 0,
            "critical_temperature_minutes": 0,
        }])
        degraded = nvme_pipeline.nvme_rule_score([{
            "critical_warning_flags": 0,
            "percentage_used": 85,
            "available_spare_percent": 50,
            "media_errors": 0,
            "critical_temperature_minutes": 0,
        }])
        critical = nvme_pipeline.nvme_rule_score([{
            "critical_warning_flags": 0x04,
            "percentage_used": 95,
            "available_spare_percent": 5,
            "media_errors": 3,
            "critical_temperature_minutes": 10,
        }])
        self.assertEqual(healthy, 0)
        self.assertGreater(degraded, healthy)
        self.assertGreater(critical, degraded)

    def test_nvme_window_training_and_fail_closed_blocked_evaluation(self):
        spec, spec_bytes = baseline.load_spec(nvme_pipeline.DEFAULT_NVME_SPEC)
        spec_sha = baseline.sha256_bytes(spec_bytes)
        nvme_policy = json.loads(nvme_pipeline.DEFAULT_NVME_EVALUATION.read_text(encoding="utf-8"))

        anchor = date(2026, 12, 7)
        rows_for_fit = []
        for dev in range(60):
            pos = dev < 6
            h = hashlib.sha256(f"nvme-dev-{dev}".encode()).digest()
            daily = []
            for d in range(7):
                day = anchor - timedelta(days=6 - d)
                daily.append({
                    "date": day,
                    "percentage_used": (85 if pos else 10) + (h[0] % 10),
                    "available_spare_percent": max(1, (20 if pos else 98) - (h[1] % 5)),
                    "media_errors": (2 + d if pos else 0) + (h[2] % 2),
                    "unsafe_shutdowns": 5 + (h[3] % 4),
                    "power_on_hours": 1000 + 24 * d + (h[4] % 100),
                    "temperature_c": (68 if pos else 42) + (10 if d == 3 else 0) + (h[5] % 5),
                    "critical_warning_flags": 4 if (pos and d >= 5) else 0,
                    "warning_temperature_minutes": (20 + d if pos else 0),
                    "critical_temperature_minutes": (3 if pos else 0),
                    "error_log_entries": (10 + d if pos else 1),
                })
            vec = nvme_pipeline.nvme_vector(anchor, daily)
            self.assertEqual(vec["status"], "complete")
            rows_for_fit.append((f"nvme-{dev:03d}", 1 if pos else 0, vec))

        # Incomplete vector is excluded, not zero-filled.
        incomplete_vec = nvme_pipeline.nvme_vector(anchor, [])
        self.assertEqual(incomplete_vec["status"], "incomplete")
        rows_for_fit.append(("nvme-incomplete", 0, incomplete_vec))

        artifact_1 = nvme_pipeline.fit_nvme_collected(rows_for_fit, spec, spec_sha)
        artifact_2 = nvme_pipeline.fit_nvme_collected(rows_for_fit, spec, spec_sha)
        self.assertEqual(artifact_1, artifact_2)
        doc = baseline.load_artifact(artifact_1)
        self.assertEqual(doc["incomplete_excluded"], 1)
        self.assertEqual(doc["feature_version"], features.NVME_FEATURE_VERSION)
        self.assertEqual(len(doc["weights"]), len(features.NVME_FEATURES))

        # Evaluating without meeting minimum_evidence must fail closed as blocked.
        val_rows = [ScoredWindow("nvme-val-0", 0, 0, -3.0, 0)]
        test_rows = [ScoredWindow("nvme-test-0", 1, 3, 1.5, 500), ScoredWindow("nvme-test-1", 0, 0, -2.5, 0)]
        meta = {"version": doc["model_version"], "artifact_sha256": baseline.sha256_bytes(artifact_1)}
        digests = {"train": "a" * 64, "validation": "b" * 64, "test": "c" * 64}
        report = nvme_pipeline.evaluate_nvme_report(val_rows, test_rows, 0.1, meta, nvme_policy, partition_examples_sha256=digests)
        self.assertEqual(report["gate"]["status"], "blocked")
        self.assertEqual(report["partition_examples_sha256"], digests)
        self.assertTrue(any(r.startswith("insufficient:") for r in report["gate"]["blocking_reasons"]))

        # Positive rows in validation_rows must be rejected to enforce validation_negative_scores_only.
        with self.assertRaises(ValueError):
            nvme_pipeline.evaluate_nvme_report([ScoredWindow("nvme-val-pos", 1, 1, 1.0, 100)], test_rows, 0.1, meta, nvme_policy)

        # Evaluating with zero labeled data (matching awaiting_labeled_dataset) is also blocked.
        empty_report = nvme_pipeline.evaluate_nvme_report([], [], None, meta, nvme_policy)
        self.assertEqual(empty_report["gate"]["status"], "blocked")
        self.assertIn("labels_unavailable", empty_report["gate"]["blocking_reasons"])


if __name__ == "__main__":
    unittest.main()
