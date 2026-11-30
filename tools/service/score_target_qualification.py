#!/usr/bin/env python3
"""Check the evidence bundle for the selected TST06 release target."""

import argparse
import json
from pathlib import Path
import re
import sys

from device_audit_models.evaluation import RESOURCE_LIMITS, check_resources, evaluate_report
from score_endpoint_soak import SOURCES, count, number, timestamp


POLICY = Path(__file__).resolve().parents[2] / "models/evaluation/ml05-policy.json"
TRIALS = (
    "physical_target_and_installed_release",
    "signed_telemetry_and_sensor_availability",
    "installed_localservice_inference",
    "inference_timeout_and_fresh_worker",
    "inference_cpu_memory_and_crash_recovery",
    "online_bounded_signed_diagnostics",
    "offline_result_and_ack_retry",
    "reboot_during_probe",
    "offline_cancellation",
)


def read_json(path):
    with path.open(encoding="utf-8-sig") as source:
        data = json.load(source)
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data


def score(bundle, policy, directory):
    checks = {}

    def check(name, condition):
        checks[name] = {"status": "pass" if condition else "fail"}

    if bundle.get("schema") != "tst06-evidence.v1":
        raise ValueError("unsupported evidence schema")
    if bundle.get("target") != "windows-11-home-single-language-25h2-x64-hp-victus":
        raise ValueError("target is outside the current release matrix")

    for name, pattern in (
        ("package_commit", r"[a-f0-9]{40}"),
        ("package_sha256", r"[a-f0-9]{64}"),
        ("installed_executable_sha256", r"[a-f0-9]{64}"),
        ("windows_build", r"26200\.\d+"),
        ("model_sha256", r"[a-f0-9]{64}"),
    ):
        value = bundle.get(name)
        checks[name] = {"status": "pass" if isinstance(value, str) and re.fullmatch(pattern, value)
                        else "blocked"}

    trials = bundle.get("trials", {})
    for name in TRIALS:
        trial = trials.get(name, {})
        status = trial.get("status", "untested")
        if status not in ("pass", "fail", "untested"):
            raise ValueError(f"invalid trial status for {name}")
        evidence = trial.get("evidence")
        if status == "pass" and (not isinstance(evidence, str) or not evidence.strip()):
            status = "untested"
        checks[name] = {"status": status}

    for name in ("sampling", "evaluation", "resources"):
        reference = bundle.get(name)
        if not reference:
            checks[name] = {"status": "untested"}
            continue
        report = read_json(directory / reference)
        if name == "sampling":
            checks.update(score_sampling(report, policy))
        elif name == "evaluation":
            checks[name] = evaluate_report(policy, report)
            check("evaluation_model_match", bundle.get("model_sha256") is not None
                  and bundle["model_sha256"] == (report.get("model") or {}).get("artifact_sha256"))
        elif report.get("budget") != "endpoint_inference":
            checks[name] = {"status": "blocked"}
        else:
            checks[name] = check_resources(policy, report)
            if checks[name]["status"] == "pass":
                for field, _, _ in RESOURCE_LIMITS["endpoint_inference"]:
                    number(report[field])
                check("resource_measurements", report["artifact_bytes"] > 0
                      and report["peak_working_set_bytes"] > 0)
            check("resource_model_match", bundle.get("model_sha256") is not None
                  and bundle["model_sha256"] == report.get("artifact_sha256"))

    statuses = {item["status"] for item in checks.values()}
    verdict = "fail" if "fail" in statuses else "blocked" if statuses - {"pass"} else "ready_for_review"
    return {"status": verdict, "checks": checks}


def score_sampling(report, policy):
    config = report["config"]
    host = report["host"]
    target = policy["resource_budgets"]["target"]
    budgets = config["budget"]
    measured = report["budget"]
    sources = report["sources"]
    cadence = policy["resource_budgets"]["endpoint_inference"]["concurrent_sampling_cadence_seconds"]
    availability = {}
    for row in sources:
        reasons = row.get("reasons", {})
        availability[row["source"]] = {
            "reads": count(row["reads"]),
            "known_readings": count(row["known_readings"]),
            "null_readings": count(row["null_readings"]),
            "reasons": {reason: count(total) for reason, total in reasons.items()},
        }
    cpu = number(measured["cpu_percent_one_core"])
    os_peak = count(measured["os_peak_rss_bytes"])
    peak = max(os_peak, count(measured["rss_peak_bytes"]))
    return {
        "sampling": {
            "status": "pass" if (
                report["schema"] == "device-audit.sampling-report.v1"
                and report["provenance"] == "endpoint_sensor"
                and host["goos"] == "windows" and host["goarch"] == "amd64"
                and host["core_count"] == target["logical_processors"]
                and host["cpu_model"] == target["cpu_model"]
                and re.fullmatch(r"10\.0\.26200(?:\.\d+)?", host["os_version"])
                and timestamp(report["started_at"]) < timestamp(report["ended_at"])
                and count(report["emits"]) > 0
            ) else "fail",
        },
        "sampling_sources": {
            "status": "pass" if (
                config["emit_interval"] == "1m0s"
                and len(sources) == len(SOURCES)
                and {source["source"] for source in sources} == SOURCES
                and len(config["sources"]) == len(SOURCES)
                and {row["source"] for row in config["sources"]} == SOURCES
                and all(row["interval"] == config["emit_interval"] for row in config["sources"])
                and all(row["interval_ms"] == cadence * 1000 for row in sources)
                and all(row["reads"] > 0 and row["known_readings"] + row["null_readings"] > 0
                        and sum(row["reasons"].values()) == row["null_readings"]
                        for row in availability.values())
            ) else "fail",
            "availability": availability,
        },
        "sampling_budget": {
            "status": "pass" if (
                cpu <= number(budgets["max_cpu_percent_one_core"]) <= 2
                and 0 < budgets["max_cpu_percent_one_core"]
                and 0 < os_peak <= peak <= count(budgets["max_rss_bytes"]) <= 64 * (1 << 20)
                and measured["cpu_within_budget"] is True and measured["rss_within_budget"] is True
            ) else "fail",
            "cpu_percent_one_core": cpu,
            "peak_rss_bytes": peak,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    try:
        result = score(read_json(args.bundle), read_json(POLICY), args.bundle.parent)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
        # Paths and report contents can contain private lab information.
        result = {"status": "blocked", "error": "missing or invalid evidence input"}
    print(json.dumps(result, indent=2))
    return {"ready_for_review": 0, "fail": 1, "blocked": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
