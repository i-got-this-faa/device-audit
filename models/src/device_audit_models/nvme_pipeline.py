"""Calibrated nvme-health-7d.v1 preprocessing, baseline rule, and evaluation helpers (#355).

All feature extraction delegates directly to the frozen CT03 reference
``device_audit_models.features.compute`` so training, controller, and endpoint
share one set of rules and one tolerance (``1e-12``). Training delegates to
``device_audit_models.baseline`` with train-only device-grouped out-of-fold
Platt calibration. Evaluation delegates gate checking to
``device_audit_models.evaluation.evaluate_report`` and fails closed with
``blocked`` whenever minimum labeled evidence is unmet.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import date, datetime, timezone
from pathlib import Path

from . import baseline, evaluation, features, training_features

MODELS_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_NVME_SPEC = MODELS_ROOT / "baseline" / "training-spec-nvme.json"
DEFAULT_NVME_POLICY = MODELS_ROOT / "datasets" / "nvme-health" / "policy.json"
DEFAULT_NVME_MANIFEST = MODELS_ROOT / "datasets" / "nvme-health" / "partitions.json"
DEFAULT_NVME_EVALUATION = MODELS_ROOT / "evaluation" / "ml05-nvme-policy.json"

NVME_COUNTERS = tuple(name for name, _ in features.NVME_COUNTERS)


def nvme_window(as_of: str | date | datetime, daily_rows: Iterable[Mapping[str, object]]) -> dict:
    """Build a strict ``device-audit.feature-window.v1`` for ``nvme-health-7d.v1``."""
    if isinstance(as_of, datetime):
        as_of_str = as_of.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    elif isinstance(as_of, date):
        as_of_str = f"{as_of.isoformat()}T23:59:59Z"
    else:
        as_of_str = as_of
    samples = []
    for row in daily_rows:
        observed_at = row.get("observed_at")
        if observed_at is None:
            day = row["date"]
            observed_at = f"{day.isoformat() if isinstance(day, date) else day}T00:00:00Z"
        sample: dict[str, object] = {"observed_at": observed_at}
        for counter in NVME_COUNTERS:
            sample[counter] = row.get(counter)
        samples.append(sample)
    return {
        "schema_version": features.WINDOW_SCHEMA,
        "feature_version": features.NVME_FEATURE_VERSION,
        "as_of": as_of_str,
        "samples": samples,
    }


def nvme_vector(as_of: str | date | datetime, daily_rows: Iterable[Mapping[str, object]]) -> dict:
    """Compute the frozen ``nvme-health-7d.v1`` feature vector for one drive window."""
    return features.compute(nvme_window(as_of, daily_rows))


def nvme_rule_score(samples: Iterable[Mapping[str, object]]) -> int | None:
    """Deterministic NVMe wear/warning baseline defined in ``ml05-nvme.v1``.

    Inspects the latest sample carrying at least one NVMe health counter and
    returns an integer severity score ordered from healthy (0) upward:
      - critical warning bits 0/2/3 (spare/reliability/read-only): +1000
      - other non-zero critical warning bits: +250
      - percentage_used >= 100: +500; >= 80: +100
      - available_spare_percent < 10: +400
      - media_errors > 0: +200 + min(media_errors, 100)
      - critical_temperature_minutes > 0: +150 + min(critical_temperature_minutes, 100)
    Returns ``None`` if no sample carries any of the tracked NVMe counters.
    """
    for sample in reversed(list(samples)):
        warn = sample.get("critical_warning_flags")
        used = sample.get("percentage_used")
        spare = sample.get("available_spare_percent")
        media = sample.get("media_errors")
        crit_temp = sample.get("critical_temperature_minutes")
        if all(v is None for v in (warn, used, spare, media, crit_temp)):
            continue
        score = 0
        if isinstance(warn, int) and warn > 0:
            if warn & 0x0D:
                score += 1000
            else:
                score += 250
        if isinstance(used, int):
            if used >= 100:
                score += 500
            elif used >= 80:
                score += 100
        if isinstance(spare, int) and spare < 10:
            score += 400
        if isinstance(media, int) and media > 0:
            score += 200 + min(media, 100)
        if isinstance(crit_temp, int) and crit_temp > 0:
            score += 150 + min(crit_temp, 100)
        return score
    return None


def fit_nvme_collected(rows: Iterable[tuple[str, int, dict]], spec: dict, spec_sha256: str) -> bytes:
    """Fit a calibrated ``nvme-health-7d.v1`` artifact from ``(device_key, label, vector)`` tuples.

    Only complete ``nvme-health-7d.v1`` vectors are accepted; incomplete vectors
    are counted and excluded rather than zero-filled.
    """
    if spec.get("feature_version") != features.NVME_FEATURE_VERSION:
        raise baseline.TrainingRefusal("spec must target nvme-health-7d.v1")
    width = len(features.NVME_FEATURES)
    collected = baseline.Collected(width=width)
    for device_key, label, vector in rows:
        if vector.get("feature_version") != features.NVME_FEATURE_VERSION:
            raise baseline.TrainingRefusal("expected nvme-health-7d.v1 feature vector")
        if label not in (0, 1):
            raise baseline.TrainingRefusal(f"invalid binary label {label!r}")
        try:
            values = training_features.model_input(vector)
        except training_features.IncompleteFeatures:
            collected.incomplete += 1
            continue
        collected.values.extend(values)
        collected.labels.append(label)
        collected.device_keys.append(device_key)
        if label:
            collected.positive += 1
        else:
            collected.negative += 1
    return baseline.fit_collected(collected, spec, spec_sha256)


def evaluate_nvme_report(validation_rows, test_rows, train_prevalence: float | None,
                         artifact_meta: dict | None, policy: dict,
                         partition_examples_sha256: Mapping[str, str] | None = None) -> dict:
    """Build an ``evaluation-report.v1`` for an NVMe candidate and run ML05-NVMe gates.

    ``validation_rows`` must contain validation negative windows only
    (``label == 0``), matching ``operating_point_uses=validation_negative_scores_only``.
    ``test_rows`` are iterables of ``held_out_metrics.ScoredWindow`` where ``smart``
    holds ``nvme_rule_score(window["samples"])``. When minimum evidence or both
    classes are unavailable, returns a report whose ``gate.status`` is ``blocked``.
    """
    from .held_out_metrics import Metrics, bootstrap, operating_point

    evaluation.validate_policy(policy)
    val = list(validation_rows)
    if any(row.label != 0 for row in val):
        raise ValueError("validation_rows must contain negative windows only (label == 0)")
    study, procedure = policy["study"], policy["procedure"]
    report = {
        "schema_version": evaluation.REPORT_VERSION,
        "policy_sha256": evaluation.policy_sha256(policy),
        "partition_manifest_sha256": study["partition_manifest_sha256"],
        "partition": procedure["evaluation_partition"],
        "horizon_hours": study["horizon_hours"],
        "bootstrap": procedure["bootstrap"],
        "model": artifact_meta,
        "test_evaluations_for_candidate": 1 if artifact_meta else 0,
        "label_status": "unavailable",
        "counts": {},
        "metrics": {},
    }
    if partition_examples_sha256 is not None:
        report["partition_examples_sha256"] = dict(partition_examples_sha256)
    test = list(test_rows)
    positives = sum(row.label for row in test)
    report["counts"] = {
        "test_positive_events": len({row.device for row in test if row.label}),
        "test_positive_windows": positives,
        "test_negative_windows": len(test) - positives,
        "test_devices": len({row.device for row in test}),
        "validation_negative_windows": len(val),
    }
    if positives and positives < len(test):
        report["label_status"] = "both_classes_present"
    if (report["label_status"] != "both_classes_present"
            or train_prevalence is None or not 0 < train_prevalence < 1
            or any(report["counts"][name] < minimum for name, minimum in policy["minimum_evidence"].items())):
        report["gate"] = evaluation.evaluate_report(policy, report)
        return report

    targets = {name: point["target_window_false_positive_rate"]
               for name, point in procedure["operating_points"].items()}
    logits = [row.logit for row in val]
    rule_scores = [row.smart for row in val]
    degraded = operating_point(logits, targets["degraded"])
    critical = operating_point(logits, targets["critical"])
    rule_cutoff = operating_point(rule_scores, targets["degraded"])
    report["operating_points"] = {
        "degraded_logit": degraded,
        "critical_logit": critical,
        "nvme_rule_degraded_score": rule_cutoff,
        "validation_false_positive_windows": {
            "degraded": sum(score >= degraded for score in logits),
            "critical": sum(score >= critical for score in logits),
            "nvme_rule_degraded": sum(
                score is not None and rule_cutoff is not None and score >= rule_cutoff for score in rule_scores
            ),
        },
    }
    report["train_positive_window_prevalence"] = train_prevalence
    metrics = Metrics(test, train_prevalence, degraded, critical, rule_cutoff, study["horizon_hours"] // 24)
    report["metrics"] = bootstrap(metrics, procedure["bootstrap"])
    report["gate"] = evaluation.evaluate_report(policy, report)
    return report
