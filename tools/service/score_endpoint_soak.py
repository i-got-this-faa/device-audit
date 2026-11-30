#!/usr/bin/env python3
"""Compare private TST05 evidence with the predeclared soak limits."""

import argparse
from datetime import datetime, timedelta
import json
import math
from pathlib import Path
from statistics import median
import sys


MIB = 1 << 20
HOUR = timedelta(hours=1)
SOURCES = {"cpu", "memory", "disk", "network", "battery", "thermal", "gpu_engine", "gpu_vendor"}


def timestamp(value):
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError("timestamps must include a UTC offset")
    return result


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("expected a finite nonnegative number")
    return value


def count(value):
    if type(value) is not int:
        raise ValueError("expected an integer count")
    return number(value)


def ordered_times(values):
    times = [timestamp(value) for value in values]
    if any(after <= before for before, after in zip(times, times[1:])):
        raise ValueError("observation times must be strictly increasing")
    return times


def gaps(times):
    return [(after - before).total_seconds() for before, after in zip(times, times[1:])]


def score(journal, sampling, telemetry, review):
    checks = {}

    def check(name, observed, meets_limit):
        checks[name] = {"observed": observed, "within_limit": bool(meets_limit)}

    if len(journal) < 4:
        raise ValueError("observer journal has no complete window")
    start, *rows, end = journal
    if (start["type"], start["schema"], end["type"]) != ("start", "tst05-observer.v1", "end"):
        raise ValueError("observer journal is missing its start or end marker")
    if any(row["type"] != "sample" for row in rows):
        raise ValueError("unexpected journal row")
    times = ordered_times(row["utc"] for row in rows)
    first, last = times[0], times[-1]
    duration = last - first
    check("duration_hours", duration / HOUR, duration >= max(72, count(start["hours"])) * HOUR)
    check("observer_gap_seconds", max(gaps(times)), max(gaps(times)) <= 15)
    check("unchanged_boot_and_build", start["identity"] == end["identity"],
          start["identity"] == end["identity"])
    check("observer_errors", sum("error" in row for row in rows), all("error" not in row for row in rows))
    running = [(time, row) for time, row in zip(times, rows)
               if row.get("state") == "Running" and "error" not in row]
    check("non_running_or_unmeasured_polls", len(rows) - len(running), len(rows) == len(running))
    processes = [(count(row["pid"]), timestamp(row["process_started_utc"])) for _, row in running]
    replacements = sum(before != after for before, after in zip(processes, processes[1:]))
    check("observed_process_replacements", replacements, replacements == 0)
    for metric in ("working_set_bytes", "private_bytes"):
        initial = [count(row[metric]) for time, row in running if time - first <= HOUR / 4]
        final = [count(row[metric]) for time, row in running if last - time <= HOUR / 4]
        drift = None if not initial or not final else median(final) - median(initial)
        check(metric + "_drift", {"start_median": median(initial) if initial else None,
                                  "end_median": median(final) if final else None,
                                  "growth": drift},
              drift is not None and drift <= 8 * MIB)
    peaks = [count(row["peak_working_set_bytes"]) for _, row in running]
    check("observed_peak_working_set_bytes", max(peaks, default=None),
          peaks and max(peaks) <= 64 * MIB)
    for unit in ("bytes", "records"):
        metric = "queue_" + unit
        sizes = [count(row[metric]) for row in rows if "error" not in row]
        cap = count(start["max_" + metric])
        complete = len(sizes) == len(rows)
        check(metric, {"start": sizes[0] if complete else None,
                       "end": sizes[-1] if complete else None,
                       "peak": max(sizes, default=None), "cap": cap,
                       "growth": sizes[-1] - sizes[0] if complete else None},
              complete and 0 < cap and max(sizes) <= cap and sizes[-1] == 0)

    config = sampling["config"]
    sources = config["sources"]
    declared = config["budget"]
    check("sampling_report_covers_window", sampling["schema"],
          sampling["schema"] == "device-audit.sampling-report.v1"
          and sampling["provenance"] == "endpoint_sensor"
          and timestamp(sampling["started_at"]) <= first <= last <= timestamp(sampling["ended_at"])
          and (not processes or processes[0][1] <= timestamp(sampling["started_at"])))
    cadence = config["emit_interval"]
    check("sampling_configuration", cadence,
          cadence == "1m0s" and len(sources) == len(SOURCES)
          and {source["source"] for source in sources} == SOURCES
          and all(source["interval"] == cadence for source in sources)
          and 0 < number(declared["max_cpu_percent_one_core"]) <= 2
          and 0 < count(declared["max_rss_bytes"]) <= 64 * MIB)
    budget = sampling["budget"]
    cpu = number(budget["cpu_percent_one_core"])
    peak = max(count(budget["os_peak_rss_bytes"]), count(budget["rss_peak_bytes"]))
    check("sampling_cpu_percent_one_core", cpu, cpu <= 2 and budget["cpu_within_budget"] is True)
    check("sampling_peak_rss_bytes", peak,
          0 < budget["os_peak_rss_bytes"] and peak <= 64 * MIB and budget["rss_within_budget"] is True)

    accepted = ordered_times(telemetry)
    if any(time < first or time > last for time in accepted):
        raise ValueError("telemetry timestamp outside observer window")
    max_gap = max(gaps([first, *accepted, last]))
    check("accepted_telemetry", len(accepted), 0 < len(accepted) <= count(sampling["emits"]))
    check("max_sampling_gap_seconds", max_gap, max_gap <= 75)

    missing_counts = False
    for name in ("scm_recoveries", "delivery_retries", "diagnostic_recoveries",
                 "unsigned_samples", "spool_rejections", "unexplained_losses"):
        observed = review[name]
        if observed is None:
            missing_counts = True
        else:
            count(observed)
        check(name, observed, observed == 0)
    failures = review["failure_categories"]
    if not isinstance(failures, list) or not all(isinstance(item, str) and item for item in failures):
        raise ValueError("failure_categories must be an array of category names")
    check("failure_categories", failures, not failures)

    def workload(name, minimum, min_spacing, max_spacing):
        events = ordered_times(review[name])
        intervals = gaps(events)
        check(name, {"count": len(events), "min_interval_seconds": min(intervals, default=None),
                     "max_interval_seconds": max(intervals, default=None)},
              len(events) >= minimum and events[0] >= first and events[-1] <= last
              and events[0] - first <= timedelta(seconds=max_spacing)
              and last - events[-1] <= timedelta(seconds=max_spacing)
              and all(min_spacing <= gap <= max_spacing for gap in intervals))

    workload("scored_inference_utc", 30, 3600, 3900)
    workload("successful_diagnostics_utc", 3, 0, 26 * 3600)
    workload("budgeted_training_starts_utc", 3, 86400, 26 * 3600)
    for name in ("package_commit", "controller_version", "relay_version", "model_version_and_digest"):
        value = review[name]
        check(name, value, isinstance(value, str) and value.strip())
    for name in ("scm_and_service_log_review", "ml05_resource_and_service_evidence",
                 "fed08_worker_and_staging_evidence", "diagnostic_receipt_evidence"):
        check(name, review[name], isinstance(review[name], str) and review[name].strip())
    result = "limits_or_coverage_not_met"
    if missing_counts:
        result = "incomplete_evidence"
    elif all(check["within_limit"] for check in checks.values()):
        result = "ready_for_evidence_review"
    return {
        "result": result,
        "start_utc": first.isoformat(),
        "end_utc": last.isoformat(),
        "endpoint_build": start["identity"],
        "checks": checks,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("journal", "sampling", "telemetry", "review"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        with args.journal.open(encoding="utf-8") as journal:
            result = score([json.loads(line) for line in journal],
                           json.loads(args.sampling.read_text(encoding="utf-8")),
                           json.loads(args.telemetry.read_text(encoding="utf-8")),
                           json.loads(args.review.read_text(encoding="utf-8")))
    except (OSError, KeyError, ValueError, TypeError, AttributeError, OverflowError) as exc:
        print(f"Incomplete or invalid soak evidence: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return {"ready_for_evidence_review": 0, "limits_or_coverage_not_met": 1,
            "incomplete_evidence": 2}[result["result"]]


if __name__ == "__main__":
    sys.exit(main())
