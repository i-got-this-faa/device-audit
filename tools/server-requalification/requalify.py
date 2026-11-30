#!/usr/bin/env python3
"""Server console, chain and restore requalification (FIX06SR #148).

`run` executes the server-owned real-service, browser, chain and clean-host
restore drills plus the regression tests of every recorded server blocker, then
writes one JSON report that names the exact candidate commit and tool versions.

`verify` decides whether a report can close the server release gate. It refuses
a report for any commit other than the candidate, a report from a dirty tree,
a report made with a different step or blocker definition, a blocker whose fix
is not an ancestor of the candidate, and any step that failed or did not run.
A skipped test counts as not passing. Evidence recorded before a fix therefore
cannot close the gate, whatever it says.

    python3 tools/server-requalification/requalify.py run --out report.json
    python3 tools/server-requalification/requalify.py verify report.json

Exit codes: 0 gate closed, 1 refused (stale, tampered or failing evidence),
2 usage, 3 open (a required step did not run). Only the standard library is
used. A passing report is not a release approval: it covers the steps below on
one host and nothing else.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
BLOCKERS = HERE / "blockers.json"
SCHEMA = "device-audit.server-requalification.v1"

DB = ("TEST_DATABASE_URL",)

# Each step is a real service, browser, chain or restore drill. `needs` lists
# environment variables and executables; a missing one makes the step `not_run`
# with that reason, never a pass. Every step is required.
STEPS = [
    {"id": "check", "cmd": ["make", "check", "cross-build", "PYTHON={python}"], "needs": {"env": [], "bin": ["go", "make"]},
     "what": "vet, race tests, model tests, fixture scenarios, formatting, Windows and macOS builds"},
    {"id": "contract-check", "cmd": ["make", "contract-check", "PYTHON={python}"], "needs": {"env": [], "bin": ["go"]},
     "what": "shared Go, schema and Python contract fixtures"},
    {"id": "restore-proof", "cmd": ["make", "restore-proof"], "needs": {"env": list(DB), "bin": ["pg_dump", "pg_restore"]},
     "what": "consistent backup and clean-host restore, every failure path"},
    {"id": "dr-drill", "cmd": ["make", "dr-drill"], "needs": {"env": list(DB), "bin": ["pg_dump", "pg_restore"]},
     "what": "clean-host disaster recovery drill with replay and retired-device refusal"},
    {"id": "runbook-check", "cmd": ["make", "runbook-check"], "needs": {"env": list(DB), "bin": ["pg_dump", "pg_restore"]},
     "what": "the tests behind each operator runbook step"},
    {"id": "docs-check", "cmd": ["go", "test", "-count=1", "./docs"], "needs": {"env": [], "bin": ["go"]},
     "what": "guides name only make targets, scripts, routes and tests that exist"},
    {"id": "api-reference-check", "cmd": ["go", "test", "-race", "-count=1", "-run", "TestAPIReference", "./internal/controller"],
     "needs": {"env": list(DB), "bin": ["go"]}, "what": "API reference routes, examples and executed statuses against the handlers"},
    {"id": "security-boundary-gate", "cmd": ["make", "security-boundary-gate"], "needs": {"env": list(DB), "bin": ["forge", "anvil"]},
     "what": "authorization boundaries and evidence integrity, with contract and local chain probes"},
    {"id": "console-browser", "cmd": ["make", "browser-check", "BROWSER_PATH={browser}"], "needs": {"env": ["BROWSER_PATH"], "bin": ["go", "node"]},
     "what": "console in Chromium: sign-in, device, diagnostic, lifecycle, export and verification pages"},
    {"id": "chain-integration", "cmd": ["go", "test", "-race", "-tags=chain_integration", "-count=1", "-v", "./contracts/integration"],
     "needs": {"env": list(DB), "bin": ["go", "forge", "anvil"]}, "what": "anchoring, receipt tracking and receipt verification against a local Anvil chain"},
    {"id": "storage-crash", "cmd": ["make", "storage-crash-check"], "needs": {"env": list(DB), "bin": ["go"]},
     "what": "committed evidence survives a database crash"},
    {"id": "fleet-load", "cmd": ["make", "fleet-load", "PROFILE=ci"], "needs": {"env": list(DB), "bin": ["go"]},
     "what": "bounded overload behavior at the measured fleet size"},
    {"id": "deploy-smoke", "cmd": ["sh", "tools/deploy-smoke.sh"], "needs": {"env": [], "bin": ["docker", "openssl", "curl"]},
     "what": "Compose deployment of controller, PostgreSQL and relay, closed surfaces and failure paths"},
]

TEST_LINE = re.compile(r"^--- (PASS|FAIL|SKIP): (\S+)", re.M)


def sh(args, cwd=ROOT, env=None, check=True):
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, check=check)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def definition_sha256() -> str:
    """Digest of the step list and blocker file, so a report made against a
    weaker definition (a dropped step, a removed blocker) is refused."""
    material = json.dumps({"steps": STEPS, "blockers": sha256(BLOCKERS)}, sort_keys=True).encode()
    return hashlib.sha256(material).hexdigest()


def git_commit(root: Path = ROOT) -> str:
    return sh(["git", "rev-parse", "HEAD"], cwd=root).stdout.strip()


def tree_clean(root: Path = ROOT) -> bool:
    return sh(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root).stdout.strip() == ""


def is_ancestor(ancestor: str, descendant: str, root: Path = ROOT) -> bool:
    return subprocess.run(["git", "merge-base", "--is-ancestor", ancestor, descendant], cwd=root, capture_output=True).returncode == 0


def version(cmd) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        text = (out.stdout or out.stderr).strip().splitlines()
        versioned = [line for line in text if "ersion" in line]
        return (versioned or text or ["unknown"])[0]
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"


def tool_versions(browser: str | None) -> dict:
    return {
        "go": version(["go", "version"]),
        "python": version([sys.executable, "--version"]),
        "postgres_client": version(["pg_dump", "--version"]),
        "forge": version(["forge", "--version"]),
        "anvil": version(["anvil", "--version"]),
        "solc": os.environ.get("FOUNDRY_SOLC") and version([os.environ["FOUNDRY_SOLC"], "--version"]) or "unset",
        "node": version(["node", "--version"]),
        "chromium": version([browser, "--version"]) if browser else "unset",
        "docker": version(["docker", "--version"]),
    }


def missing_needs(step: dict) -> str | None:
    missing = [f"{name} is unset" for name in step["needs"]["env"] if not os.environ.get(name)]
    missing += [f"{name} is not on PATH" for name in step["needs"]["bin"] if shutil.which(name) is None]
    if step["id"] == "deploy-smoke" and not missing:
        probe = subprocess.run(["docker", "info"], capture_output=True, text=True)
        if probe.returncode != 0:
            missing.append("the Docker daemon is unavailable")
    return "; ".join(missing) or None


def count_tests(output: str) -> dict:
    counts = {"pass": 0, "fail": 0, "skip": 0}
    for status, _ in TEST_LINE.findall(output):
        counts[status.lower()] += 1
    return counts


def run_step(step: dict, out_dir: Path, python: str, browser: str) -> dict:
    result = {"id": step["id"], "what": step["what"], "command": " ".join(step["cmd"]).format(python=python, browser=browser)}
    reason = missing_needs(step)
    if reason:
        return {**result, "status": "not_run", "reason": reason}
    argv = [part.format(python=python, browser=browser) for part in step["cmd"]]
    started = time.time()
    proc = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True)
    log = out_dir / f"{step['id']}.log"
    log.write_text(proc.stdout + proc.stderr)
    counts = count_tests(proc.stdout + proc.stderr)
    status = "pass" if proc.returncode == 0 else "fail"
    if status == "pass" and counts["skip"]:
        status = "fail"
        result["reason"] = f"{counts['skip']} test(s) were skipped; a skipped test is not a pass"
    return {**result, "status": status, "exit_code": proc.returncode, "tests": counts, "seconds": round(time.time() - started, 1), "log": str(log)}


def run_blocker(blocker: dict, candidate: str) -> dict:
    entry = {"id": blocker["id"], "kind": blocker["kind"], "fixed_in": blocker["fixed_in"],
             "fix_in_candidate": is_ancestor(blocker["fixed_in"], candidate), "tests": []}
    for group in blocker["tests"]:
        pattern = "^(" + "|".join(group["names"]) + ")$"
        env = {**os.environ, **dict(item.split("=", 1) for item in group["env"])}
        if not env.get("TEST_DATABASE_URL"):
            entry["tests"] += [{"name": name, "status": "not_run", "reason": "TEST_DATABASE_URL is unset"} for name in group["names"]]
            continue
        proc = subprocess.run(["go", "test", "-race", "-count=1", "-v", "-run", pattern, group["package"]], cwd=ROOT, env=env, capture_output=True, text=True)
        seen = {name: status.lower() for status, name in TEST_LINE.findall(proc.stdout)}
        for name in group["names"]:
            status = seen.get(name, "missing")
            entry["tests"].append({"name": name, "package": group["package"], "status": "pass" if status == "pass" and proc.returncode == 0 else status})
    return entry


def cmd_run(args) -> int:
    if not tree_clean() and not args.allow_dirty:
        print("refusing to run: the working tree has uncommitted changes to tracked files; commit them or pass --allow-dirty (the report will not verify)", file=sys.stderr)
        return 2
    out = Path(args.out).resolve()
    out_dir = out.parent / (out.stem + "-logs")
    out_dir.mkdir(parents=True, exist_ok=True)
    candidate = git_commit()
    browser = os.environ.get("BROWSER_PATH", "")
    blockers = json.loads(BLOCKERS.read_text())["blockers"]
    only = set(args.only or [])
    steps = []
    for step in STEPS:
        if only and step["id"] not in only:
            steps.append({"id": step["id"], "what": step["what"], "status": "not_run", "reason": "not selected with --only"})
            continue
        print(f"== {step['id']}: {step['what']}", flush=True)
        steps.append(run_step(step, out_dir, args.python, browser))
        print(f"   {steps[-1]['status']}" + (f" ({steps[-1]['reason']})" if steps[-1].get("reason") else ""), flush=True)
    results = [run_blocker(b, candidate) for b in blockers]
    report = {
        "schema": SCHEMA,
        "candidate": {"commit": candidate, "tree_clean": tree_clean()},
        "definition_sha256": definition_sha256(),
        "tools": tool_versions(browser or None),
        "host": {"platform": sys.platform, "uname": " ".join(os.uname()[:3]) if hasattr(os, "uname") else "unknown"},
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "steps": steps,
        "blockers": results,
    }
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"report: {out}")
    return cmd_verify(argparse.Namespace(report=str(out), commit=None))


def verify_report(report: dict, expected_commit: str, root: Path = ROOT) -> tuple[list[str], list[str]]:
    """Return (refusals, open_items). Any refusal means the report is stale,
    tampered with or failing; open items are required steps that did not run."""
    refusals, open_items = [], []
    if report.get("schema") != SCHEMA:
        return [f"unknown report schema {report.get('schema')!r}"], []
    commit = report.get("candidate", {}).get("commit")
    if commit != expected_commit:
        refusals.append(f"stale: the report is for commit {str(commit)[:12]} but the candidate is {expected_commit[:12]}; rerun on the candidate")
    if not report.get("candidate", {}).get("tree_clean"):
        refusals.append("the report was made from a tree with uncommitted changes")
    if report.get("definition_sha256") != definition_sha256():
        refusals.append("the report was made with a different step or blocker definition")
    by_id = {step.get("id"): step for step in report.get("steps", [])}
    for step in STEPS:
        got = by_id.get(step["id"])
        if got is None:
            refusals.append(f"step {step['id']} is missing from the report")
        elif got.get("status") == "fail":
            refusals.append(f"step {step['id']} failed" + (f": {got['reason']}" if got.get("reason") else ""))
        elif got.get("status") == "not_run":
            open_items.append(f"step {step['id']} did not run: {got.get('reason', 'no reason recorded')}")
        elif got.get("status") != "pass":
            refusals.append(f"step {step['id']} has status {got.get('status')!r}")
    recorded = {entry.get("id"): entry for entry in report.get("blockers", [])}
    for blocker in json.loads(BLOCKERS.read_text())["blockers"]:
        entry = recorded.get(blocker["id"])
        if entry is None:
            refusals.append(f"blocker {blocker['id']} has no regression evidence in the report")
            continue
        if not is_ancestor(blocker["fixed_in"], expected_commit, root):
            refusals.append(f"blocker {blocker['id']}: the fix {blocker['fixed_in'][:12]} is not in the candidate, so no evidence can close it")
        if commit and not is_ancestor(blocker["fixed_in"], commit, root):
            refusals.append(f"blocker {blocker['id']}: the report's commit predates the fix {blocker['fixed_in'][:12]} (pre-fix evidence)")
        wanted = [name for group in blocker["tests"] for name in group["names"]]
        got = {t.get("name"): t.get("status") for t in entry.get("tests", [])}
        for name in wanted:
            status = got.get(name, "missing")
            if status == "not_run":
                open_items.append(f"blocker {blocker['id']}: {name} did not run")
            elif status != "pass":
                refusals.append(f"blocker {blocker['id']}: {name} is {status}, not pass")
    return refusals, open_items


def cmd_verify(args) -> int:
    try:
        report = json.loads(Path(args.report).read_text())
    except (OSError, json.JSONDecodeError) as err:
        print(f"cannot read report: {err}", file=sys.stderr)
        return 2
    expected = args.commit or git_commit()
    refusals, open_items = verify_report(report, expected)
    commit = report.get("candidate", {}).get("commit", "?")
    print(f"candidate {expected[:12]}; report for {str(commit)[:12]}")
    for line in refusals:
        print(f"REFUSED: {line}")
    for line in open_items:
        print(f"OPEN: {line}")
    if refusals:
        print("gate: refused")
        return 1
    if open_items:
        print("gate: open")
        return 3
    print("gate: closed for the steps in this report")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run the drills and write a report")
    run.add_argument("--out", default="server-requalification-report.json")
    run.add_argument("--python", default=os.environ.get("PYTHON", sys.executable))
    run.add_argument("--only", nargs="*", help="run only these step ids (the report will be open)")
    run.add_argument("--allow-dirty", action="store_true")
    verify = sub.add_parser("verify", help="decide whether a report closes the gate for the candidate")
    verify.add_argument("report")
    verify.add_argument("--commit", help="candidate commit; default HEAD")
    args = parser.parse_args(argv)
    return {"run": cmd_run, "verify": cmd_verify}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
