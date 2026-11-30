#!/usr/bin/env python3
"""Six-gate evidence index and blocker register (REL03 #150).

Inputs (all committed, so `check` runs offline and in CI):

* `docs/roadmap/tasks.json`    snapshot of the roadmap issues (`snapshot`)
* `docs/roadmap/gates.json`    the six target-window gates and their evidence
* `docs/roadmap/blockers.json` the unresolved blocker register
* `docs/requirements.md`       the requirement-to-evidence table (DOC07 #146)

Outputs, generated so they cannot drift from the inputs:

* `docs/roadmap/release-evidence-index.md`
* `docs/roadmap/blocker-register.md`

    python3 tools/release-evidence/release_evidence.py snapshot   # needs gh and network
    python3 tools/release-evidence/release_evidence.py build
    python3 tools/release-evidence/release_evidence.py check

`check` exits 0 only when the generated files are current and every rule below
holds; otherwise 1. It never decides a release: it refuses an index that hides
an open task, a failed dependency closure, a gate whose recorded verdict is open
without a blocker, a closed blocker without evidence, or a requirement with no
gate evidence. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROADMAP = ROOT / "docs" / "roadmap"
TASKS = ROADMAP / "tasks.json"
GATES = ROADMAP / "gates.json"
BLOCKERS = ROADMAP / "blockers.json"
INDEX = ROADMAP / "release-evidence-index.md"
REGISTER = ROADMAP / "blocker-register.md"
REQUIREMENTS = ROOT / "docs" / "requirements.md"
REPO = "i-got-this-faa/device-audit"
URL = f"https://github.com/{REPO}"

RQS = [f"RQ-{n:02d}" for n in range(1, 12)]
KINDS = {"missing_evidence", "failed_metric", "unsupported_claim", "p0_decision", "conditional_decision",
         "open_dependency"}
SEVERITIES = {"P0", "P1"}
GATE_STATUSES = {"open", "closed", "no_record"}
WINDOW = re.compile(r"^(Weeks [\d-]+: [^\n·]+)", re.M)


class Problem(Exception):
    pass


def read_json(path: Path):
    return json.loads(path.read_text())


def write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=False, ensure_ascii=False) + "\n")


def gh_pages(path: str) -> list:
    out, page = [], 1
    while True:
        text = subprocess.run(["gh", "api", f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}"],
                              check=True, capture_output=True, text=True).stdout
        batch = json.loads(text)
        out += batch
        if len(batch) < 100:
            return out
        page += 1


def snapshot() -> None:
    issues = [i for i in gh_pages(f"repos/{REPO}/issues?state=all") if "pull_request" not in i]
    pulls = [p for p in gh_pages(f"repos/{REPO}/pulls?state=closed") if p.get("merged_at")]
    by_issue: dict[int, list[int]] = {}
    for p in pulls:
        text = f"{p.get('title') or ''}\n{p.get('body') or ''}"
        refs = re.findall(r"(?:closes|fixes|resolves|refs?)\s+#(\d+)", text, re.I) + re.findall(r"\(#(\d+)\)", p["title"] or "")
        for ref in set(map(int, refs)):
            if ref != p["number"]:
                by_issue.setdefault(ref, []).append(p["number"])
    tasks = []
    for i in sorted(issues, key=lambda i: i["number"]):
        body = i.get("body") or ""
        marker = re.search(r"device-audit-roadmap:(\S+) -->", body)
        window = WINDOW.search(body)
        deps_text = body.split("## Dependencies")[1].split("\n## ")[0] if "## Dependencies" in body else ""
        tasks.append({
            "number": i["number"], "code": marker[1] if marker else "", "title": i["title"], "state": i["state"],
            "window": window[1].strip() if window else "", "epic": i["title"].startswith("[Epic]"),
            "dependencies": [int(n) for n in re.findall(r"^- #(\d+)", deps_text, re.M)],
            "pull_requests": sorted(by_issue.get(i["number"], [])),
        })
    head = subprocess.run(["git", "rev-parse", "origin/main"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    write_json(TASKS, {"repository": REPO, "main_commit": head, "tasks": tasks})
    print(f"wrote {TASKS.relative_to(ROOT)}: {len(tasks)} issues at {head[:12]}")


def load():
    tasks, gates = read_json(TASKS), read_json(GATES)
    for t in tasks["tasks"]:  # merged PRs the snapshot's text match could not find
        extra = gates.get("pull_request_overrides", {}).get(str(t["number"]), [])
        t["pull_requests"] = sorted(set(t["pull_requests"]) | set(extra))
    return tasks, gates, read_json(BLOCKERS)


def traceability_rows() -> dict[str, dict]:
    """RQ -> task issue numbers and evidence record paths from the DOC07 table."""
    text = REQUIREMENTS.read_text()
    start = text.index("## Requirement-to-evidence traceability, DOC07 #146")
    section = text[start:]
    end = section.find("\n## ", 10)
    section = section[:end] if end > 0 else section
    rows = {}
    for line in section.splitlines():
        m = re.match(r"^\| (RQ-\d+) \|", line)
        if not m:
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        rows[m[1]] = {
            "tasks": sorted({int(n) for n in re.findall(r"/issues/(\d+)\)", cells[1])}),
            "records": re.findall(r"\]\((validation/[A-Za-z0-9_.-]+\.md)(?:#[^)]*)?\)", cells[2]),
        }
    return rows


_HEADS: dict[str, str] | None = None


def doc_heads() -> dict[str, str]:
    """Path -> opening lines of each validation or operations record, read once."""
    global _HEADS
    if _HEADS is None:
        _HEADS = {}
        for path in sorted((ROOT / "docs").rglob("*.md")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith(("docs/validation/", "docs/operations/")) or path.stem.endswith(tuple("0123456789")):
                _HEADS[rel] = "\n".join(path.read_text().splitlines()[:12])
    return _HEADS


def evidence_docs(number: int, overrides: dict) -> list[str]:
    """Records that name the task in their opening lines or by file suffix."""
    found = set(overrides.get(str(number), []))
    pattern = re.compile(rf"(?<![\w/#]){'#'}{number}(?!\d)|issues/{number}(?!\d)")
    for rel, head in doc_heads().items():
        if rel.startswith("docs/roadmap/"):
            continue
        if Path(rel).stem.endswith(f"-{number}") or (rel.startswith(("docs/validation/", "docs/operations/"))
                                                    and pattern.search(head)):
            found.add(rel)
    return sorted(found)


def closure(tasks: dict) -> dict:
    """Dependency closure over the roadmap issues."""
    by = {t["number"]: t for t in tasks["tasks"]}
    missing, open_deps, cycles = [], [], []
    for t in tasks["tasks"]:
        for d in t["dependencies"]:
            if d not in by:
                missing.append((t["number"], d))
            elif by[d]["state"] != "closed":
                open_deps.append((t["number"], d, t["state"]))

    state: dict[int, int] = {}  # 1 visiting, 2 done

    def visit(n: int) -> bool:
        """True when n lies on or reaches a cycle."""
        if state.get(n) == 1:
            return True
        if state.get(n) == 2:
            return False
        state[n] = 1
        hit = any(visit(d) for d in by[n]["dependencies"] if d in by)
        state[n] = 2
        return hit
    for n in by:
        if state.get(n) is None and visit(n):
            cycles.append(n)
    return {"missing": missing, "open_dependencies": open_deps, "cycles": cycles}


def link(n: int) -> str:
    return f"[#{n}]({URL}/issues/{n})"


def pr(n: int) -> str:
    return f"[#{n}]({URL}/pull/{n})"


def doc_link(path: str, from_dir: str = "docs/roadmap") -> str:
    rel = Path("../..") / path if from_dir == "docs/roadmap" else Path(path)
    parts = path.split("#", 1)
    target = Path("..") / parts[0].removeprefix("docs/") if parts[0].startswith("docs/") else Path("../..") / parts[0]
    label = parts[0].removeprefix("docs/")
    return f"[{label}]({target.as_posix()}{'#' + parts[1] if len(parts) > 1 else ''})"


def computed_gate_status(gate: dict, blockers: list) -> str:
    if gate["recorded_status"] == "closed" and not any(b["gate"] == gate["id"] and b["status"] == "open" for b in blockers):
        return "closed"
    return "no record" if gate["recorded_status"] == "no_record" else "open"


def render_index(tasks, gates, blockers) -> str:
    by = {t["number"]: t for t in tasks["tasks"]}
    overrides = gates.get("evidence_overrides", {})
    trace = traceability_rows()
    cl = closure(tasks)
    out = [
        "# Six-gate release evidence index",
        "",
        "<!-- Generated by tools/release-evidence/release_evidence.py from gates.json, tasks.json, blockers.json and",
        "     docs/requirements.md. Edit those, then run `make release-evidence`. -->",
        "",
        f"REL03 [#150]({URL}/issues/150). Evidence inspected at main "
        f"[`{gates['candidate_commit'][:12]}`]({URL}/commit/{gates['candidate_commit']}); the roadmap snapshot is from "
        f"[`{tasks['main_commit'][:12]}`]({URL}/commit/{tasks['main_commit']}). Anything merged later is not covered.",
        "",
        "**No gate is a release approval.** Each gate below shows its recorded verdict and the open blockers that keep it "
        "open. A gate is `closed` here only when its record says closed and the [register](blocker-register.md) holds no "
        "open entry for it. Calendar dates, a passing staging check or a green unit run cannot close a gate. "
        "[Release approval (REL01 #68)]("f"{URL}/issues/68) requires zero open P0 entries.",
        "",
        "## Summary",
        "",
        "| Gate | Window | Record | Recorded verdict | Status here | Open blockers (P0 / P1) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for g in gates["gates"]:
        open_b = [b for b in blockers if b["gate"] == g["id"] and b["status"] == "open"]
        p0 = sum(b["severity"] == "P0" for b in open_b)
        record = doc_link(g["record"]) if g.get("record") else "none"
        out.append(f"| {g['id']} | {g['window']} | {record} | {g['recorded_verdict']} | "
                   f"**{computed_gate_status(g, blockers)}** | {p0} / {len(open_b) - p0} |")
    out += ["", f"Open blockers in total: {sum(b['status'] == 'open' for b in blockers)}, "
            f"of which P0: {sum(b['status'] == 'open' and b['severity'] == 'P0' for b in blockers)}.", ""]

    for g in gates["gates"]:
        out += [f"## {g['id']}. {g['window']}", "", g["summary"], "",
                f"Gate record: {doc_link(g['record']) if g.get('record') else 'none exists; see the blocker register'}. "
                f"Recorded verdict: **{g['recorded_verdict']}**. Status here: **{computed_gate_status(g, blockers)}**.", "",
                "### Evidence", "",
                "| Evidence | Requirements | Command or procedure | Revision and environment | Thresholds | Result |",
                "| --- | --- | --- | --- | --- | --- |"]
        for e in g["evidence"]:
            out.append("| " + " | ".join([
                f"{doc_link(e['doc'])}" if e.get("doc") else e["label"],
                ", ".join(e["rqs"]),
                f"`{e['command']}`" if e.get("command") else e.get("procedure", "-"),
                e["revision"], e.get("thresholds", "-"), e["result"]]) + " |")
        window_tasks = [t for t in tasks["tasks"] if t["window"] == g["window_title"] and not t["epic"]]
        out += ["", "### Task closures", "",
                "| Task | Title | State | Merged PRs | Evidence records | Dependencies |", "| --- | --- | --- | --- | --- | --- |"]
        for t in window_tasks:
            docs = evidence_docs(t["number"], overrides)
            deps = ", ".join(f"{link(d)}{'' if by.get(d, {}).get('state') == 'closed' else ' (open)'}" for d in t["dependencies"]) or "-"
            out.append(f"| {link(t['number'])} {t['code']} | {t['title']} | {t['state']} | "
                       f"{', '.join(pr(n) for n in t['pull_requests']) or '**none found**'} | "
                       f"{'; '.join(doc_link(d) for d in docs) or '**none matched**'} | {deps} |")
        out.append("")

    out += ["## Requirements", "",
            "Each row joins the [traceability table](../requirements.md#requirement-to-evidence-traceability-doc07-146) "
            "to current task state and to the gate evidence above. A requirement with open blockers is not met.", "",
            "| Requirement | Tasks (state) | Gate evidence | Open blockers |", "| --- | --- | --- | --- |"]
    for rq in RQS:
        row = trace.get(rq, {"tasks": [], "records": []})
        tasks_cell = ", ".join(f"{link(n)} ({by[n]['state'] if n in by else 'unknown'})" for n in row["tasks"]) or "-"
        gate_ev = sorted({g["id"] for g in gates["gates"] for e in g["evidence"] if rq in e["rqs"]})
        bl = [b["id"] for b in blockers if b["status"] == "open" and rq in b.get("rqs", [])]
        out.append(f"| {rq} | {tasks_cell} | {', '.join(gate_ev) or '**none**'} | {', '.join(bl) or 'none recorded'} |")

    out += ["", "## Dependency closure", "",
            "Computed over every roadmap issue in the snapshot: each listed dependency must exist and be closed before "
            "its dependent can close.", "",
            f"- Issues checked: {len(tasks['tasks'])}. Missing dependencies: {len(cl['missing'])}. "
            f"Dependency cycles: {len(cl['cycles'])}.",
            "- Open dependencies of open tasks (these are the unfinished release chain):"]
    chain = [(a, d) for a, d, st in cl["open_dependencies"]]
    out += [f"  - {link(a)} {by[a]['title']} waits on {link(d)} {by[d]['title']}" for a, d in chain] or ["  - none"]
    out += [""]
    return "\n".join(out)


def render_register(tasks, gates, blockers) -> str:
    out = ["# Unresolved blocker register", "",
           "<!-- Generated by tools/release-evidence/release_evidence.py from blockers.json. Edit that file, then run "
           "`make release-evidence`. -->", "",
           "REL03 [#150](" + URL + "/issues/150). Every missing evidence item, failed metric, unsupported claim and "
           "unresolved P0 or conditional decision known at the "
           f"[evidence commit](release-evidence-index.md) is listed. An incomplete item stays here as a blocker for the "
           "joint review in [#68](" + URL + "/issues/68); an entry closes only with evidence, never with a date or a "
           "passing staging run. The register is only as complete as the records it was built from: it cannot list a "
           "failure nobody measured.", "",
           "Severity: **P0** blocks release approval. **P1** must be disclosed in the release notes but is not "
           "approval-blocking by itself.", ""]
    for status, heading in (("open", "Open"), ("closed", "Closed")):
        rows = [b for b in blockers if b["status"] == status]
        out += [f"## {heading} ({len(rows)})", ""]
        if not rows:
            out += ["None.", ""]
            continue
        out += ["| ID | Gate | Severity | Kind | Blocker | Evidence | Decision owner | Closes when |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        for b in rows:
            out.append(f"| {b['id']} | {b['gate']} | {b['severity']} | {b['kind'].replace('_', ' ')} | "
                       f"**{b['title']}** {b['detail']} | {'; '.join(doc_link(e) for e in b['evidence'])} | "
                       f"{b['owner']} | {b['closes_when']} |")
        out.append("")
    return "\n".join(out)


def problems(tasks, gates, blockers) -> list[str]:
    errs: list[str] = []
    by = {t["number"]: t for t in tasks["tasks"]}
    cl = closure(tasks)
    errs += [f"#{a} depends on #{d}, which is not in the snapshot" for a, d in cl["missing"]]
    errs += [f"#{n} is part of a dependency cycle" for n in cl["cycles"]]
    for t in tasks["tasks"]:
        if t["state"] == "closed":
            for d in t["dependencies"]:
                if d in by and by[d]["state"] != "closed":
                    errs.append(f"#{t['number']} is closed but depends on open #{d}")
    ids = [g["id"] for g in gates["gates"]]
    if len(ids) != 6 or len(set(ids)) != 6:
        errs.append("gates.json must define exactly six distinct gates")
    windows = {t["window"] for t in tasks["tasks"] if t["window"]}
    for g in gates["gates"]:
        if g["window_title"] not in windows:
            errs.append(f"{g['id']} names window {g['window_title']!r}, which no task uses")
        if g["recorded_status"] not in GATE_STATUSES:
            errs.append(f"{g['id']} has an unknown recorded_status")
        if g.get("record") and not (ROOT / g["record"]).is_file():
            errs.append(f"{g['id']} record {g['record']} does not exist")
        if not g["evidence"]:
            errs.append(f"{g['id']} lists no evidence")
        for e in g["evidence"]:
            for key in ("rqs", "revision", "result"):
                if not e.get(key):
                    errs.append(f"{g['id']} evidence {e.get('doc') or e.get('label')} lacks {key}")
            if not (e.get("command") or e.get("procedure")):
                errs.append(f"{g['id']} evidence {e.get('doc') or e.get('label')} names no command or procedure")
            if e.get("doc") and not (ROOT / e["doc"].split("#")[0]).is_file():
                errs.append(f"{g['id']} evidence {e['doc']} does not exist")
            for rq in e.get("rqs", []):
                if rq not in RQS:
                    errs.append(f"{g['id']} evidence names unknown {rq}")
        if g["recorded_status"] != "closed" and not any(b["gate"] == g["id"] and b["status"] == "open" for b in blockers):
            errs.append(f"{g['id']} is not closed but has no open blocker")
    for number, paths in gates.get("evidence_overrides", {}).items():
        for path in paths:
            if not (ROOT / path.split("#")[0]).is_file():
                errs.append(f"evidence override for #{number} names missing file {path}")
    for rq in RQS:
        if not any(rq in e["rqs"] for g in gates["gates"] for e in g["evidence"]):
            errs.append(f"{rq} has no gate evidence")
    seen = set()
    for b in blockers:
        if b["id"] in seen:
            errs.append(f"duplicate blocker {b['id']}")
        seen.add(b["id"])
        if b["gate"] not in ids:
            errs.append(f"{b['id']} names unknown gate {b['gate']}")
        if b["kind"] not in KINDS or b["severity"] not in SEVERITIES or b["status"] not in {"open", "closed"}:
            errs.append(f"{b['id']} has an invalid kind, severity or status")
        for key in ("title", "detail", "owner", "closes_when"):
            if not b.get(key):
                errs.append(f"{b['id']} lacks {key}")
        if not b["evidence"]:
            errs.append(f"{b['id']} cites no evidence")
        for e in b["evidence"]:
            if not (ROOT / e.split("#")[0]).is_file():
                errs.append(f"{b['id']} evidence {e} does not exist")
        for rq in b.get("rqs", []):
            if rq not in RQS:
                errs.append(f"{b['id']} names unknown {rq}")
    # Every open task outside the release chain's own bookkeeping must be a blocker.
    covered = {n for b in blockers if b["status"] == "open" for n in b.get("tasks", [])}
    for t in tasks["tasks"]:
        if t["state"] == "open" and not t["epic"] and t["number"] not in covered:
            errs.append(f"open task #{t['number']} {t['title']!r} is in no open blocker's tasks")
    for t in tasks["tasks"]:
        if t["state"] == "closed" and not t["epic"] and not t["pull_requests"] \
                and str(t["number"]) not in gates.get("closed_without_pull_request", {}):
            errs.append(f"closed task #{t['number']} has no merged pull request and no explanation in "
                        "gates.json closed_without_pull_request")
    return errs


def build(write: bool) -> int:
    tasks, gates, blockers = load()
    errs = problems(tasks, gates, blockers)
    if errs:
        print("refused:\n  " + "\n  ".join(errs), file=sys.stderr)
        return 1
    rendered = {INDEX: render_index(tasks, gates, blockers), REGISTER: render_register(tasks, gates, blockers)}
    stale = [p for p, text in rendered.items() if not p.is_file() or p.read_text() != text]
    if write:
        for p, text in rendered.items():
            p.write_text(text)
        print("wrote " + ", ".join(p.relative_to(ROOT).as_posix() for p in rendered))
        return 0
    if stale:
        print("stale generated file(s), run `make release-evidence`: "
              + ", ".join(p.relative_to(ROOT).as_posix() for p in stale), file=sys.stderr)
        return 1
    open_p0 = sum(b["status"] == "open" and b["severity"] == "P0" for b in blockers)
    print(f"ok: index and register current; {open_p0} open P0 blockers. Release approval stays blocked while any remain.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["snapshot", "build", "check"])
    args = parser.parse_args(argv)
    if args.command == "snapshot":
        snapshot()
        return 0
    return build(write=args.command == "build")


if __name__ == "__main__":
    sys.exit(main())
