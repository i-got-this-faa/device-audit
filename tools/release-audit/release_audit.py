#!/usr/bin/env python3
"""Release dependency, license and secret audit (SEC12 #143).

Runs pinned checks over the release inputs of the controller, endpoint, relay,
backup tool, model code, frontend and contracts, writes raw reports plus a
normalized findings list, and compares every finding with the checked-in
triage file. A finding with no triage entry, a release-blocking disposition,
a check that could not run, or a stale triage entry fails the audit.

    python3 tools/release-audit/release_audit.py install
    python3 tools/release-audit/release_audit.py run --out release-audit-report

Only the standard library is used. Exit codes: 0 pass, 1 fail, 3 incomplete
(a check did not run; never reported as a pass).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TRIAGE = ROOT / "tools" / "release-audit" / "triage.json"

# Tool pins. govulncheck and gitleaks are Go modules, so the pin is checked
# against the module version recorded in the installed binary.
PINS = {
    "govulncheck": ("golang.org/x/vuln", "v1.10.0"),
    "gitleaks": ("github.com/zricethezav/gitleaks/v8", "v8.28.0"),
    "pip-audit": ("pip-audit", "2.9.0"),
}

# Release binaries: name, package, GOOS. Everything shipped to a device or a
# host is one of these. tools/ and the fakes are test inputs, not releases.
BINARIES = [
    ("controller-linux", "./apps/controller", "linux"),
    ("relay-linux", "./apps/relay", "linux"),
    ("backup-linux", "./infra/backup/cmd/device-audit-backup", "linux"),
    ("endpoint-linux", "./apps/endpoint-agent", "linux"),
    ("endpoint-windows", "./apps/endpoint-agent", "windows"),
    ("endpoint-darwin", "./apps/endpoint-agent", "darwin"),
]

# Python requirement files that feed a release or a gate.
PYTHON_REQUIREMENTS = ["models/evaluation/requirements.txt", "models/test-requirements.txt"]

ALLOWED_LICENSES = {"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "0BSD"}
DISPOSITIONS = {"release_blocking", "accepted", "fixture", "not_shipped"}
PEM_PRIVATE = re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")


class AuditError(Exception):
    """A check could not run. The audit is then incomplete, never passed."""


class Finding(dict):
    """A normalized finding: id, kind, input, package, version and detail."""


def run(cmd, *, cwd=ROOT, env=None, check=True, timeout=1800):
    merged = dict(os.environ)
    merged.update(env or {})
    proc = subprocess.run(cmd, cwd=cwd, env=merged, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise AuditError(f"{' '.join(map(str, cmd))} exited {proc.returncode}: {proc.stderr.strip()[-400:]}")
    return proc


def tool_path(name):
    path = shutil.which(name)
    if path is None:
        gobin = Path(os.environ.get("GOBIN") or Path(run(["go", "env", "GOPATH"]).stdout.strip()) / "bin") / name
        if gobin.exists():
            path = str(gobin)
    if path is None:
        raise AuditError(f"{name} is not installed; run `release_audit.py install`")
    return path


def installed_version(name):
    """Version recorded in the installed tool, or None when unreadable."""
    module, _ = PINS[name]
    if name == "pip-audit":
        proc = run(["pip-audit", "--version"], check=False)
        match = re.search(r"(\d+\.\d+\.\d+)", proc.stdout + proc.stderr)
        return match.group(1) if match else None
    proc = run(["go", "version", "-m", tool_path(name)], check=False)
    match = re.search(r"^\s*mod\s+" + re.escape(module) + r"\s+(\S+)", proc.stdout, re.M)
    return match.group(1) if match else None


def require_pinned(name):
    got = installed_version(name)
    want = PINS[name][1]
    if got != want:
        raise AuditError(f"{name} is {got}, the audit pins {want}")
    return got


# ---------------------------------------------------------------- licenses


def classify_license(text):
    """Return an SPDX identifier for a license text, or 'UNKNOWN'."""
    flat = " ".join(text.split())
    low = flat.lower()
    if "apache license" in low and "version 2.0" in low:
        return "Apache-2.0"
    if "mozilla public license" in low:
        return "MPL-2.0"
    if "gnu affero" in low:
        return "AGPL"
    if "gnu lesser general public" in low:
        return "LGPL"
    if "gnu general public license" in low:
        return "GPL"
    if "permission is hereby granted, free of charge" in low:
        return "MIT"
    if "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee" in low:
        return "ISC"
    if "permission to use, copy, modify, and distribute this software for any purpose with or without fee" in low:
        return "ISC"
    if "redistribution and use in source and binary forms" in low:
        return "BSD-3-Clause" if "neither the name" in low or "may be used to endorse" in low else "BSD-2-Clause"
    if "redistribution and use in source and binary forms" not in low and "zero-clause" in low:
        return "0BSD"
    return "UNKNOWN"


LICENSE_FILE = re.compile(r"(?i)^(licen[sc]e|copying|unlicense)(\.(md|txt))?$")


def module_license(directory):
    names = sorted(n for n in os.listdir(directory) if LICENSE_FILE.match(n) and (Path(directory) / n).is_file())
    if not names:
        return "NONE", []
    kinds = sorted({classify_license((Path(directory) / n).read_text(errors="replace")) for n in names})
    return "+".join(kinds), names


def go_modules(package, goos):
    """Modules (other than the main one) linked into a release package."""
    proc = run(["go", "list", "-deps", "-json", package], env={"GOOS": goos, "GOARCH": "amd64" if goos != "darwin" else "arm64"})
    decoder, text, i, found = json.JSONDecoder(), proc.stdout, 0, {}
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        obj, i = decoder.raw_decode(text, i)
        module = obj.get("Module")
        if module and not obj.get("Standard") and not module.get("Main"):
            found[module["Path"]] = module
    return found


def audit_go_licenses():
    modules, shipped = {}, {}
    for name, package, goos in BINARIES:
        for path, module in go_modules(package, goos).items():
            modules[(path, module["Version"])] = module
            shipped.setdefault((path, module["Version"]), []).append(name)
    rows, findings = [], []
    for (path, version), module in sorted(modules.items()):
        spdx, files = module_license(module["Dir"])
        rows.append({"module": path, "version": version, "license": spdx, "files": files, "binaries": sorted(shipped[(path, version)])})
        if spdx not in ALLOWED_LICENSES:
            findings.append(Finding(id=f"license:go:{path}", kind="license", input="go", package=path, version=version,
                                    detail=f"license {spdx} is not on the permissive allowlist"))
    return {"modules": rows}, findings


def audit_npm_licenses(directory):
    lock = json.loads((directory / "package-lock.json").read_text())
    rows, findings = [], []
    for key, entry in sorted(lock.get("packages", {}).items()):
        if not key:
            continue
        name, version = key.split("node_modules/")[-1], entry.get("version", "")
        spdx = entry.get("license", "NONE")
        rows.append({"package": name, "version": version, "license": spdx, "dev": bool(entry.get("dev"))})
        if spdx not in ALLOWED_LICENSES:
            findings.append(Finding(id=f"license:npm:{name}", kind="license", input="frontend", package=name, version=version,
                                    detail=f"license {spdx} is not on the permissive allowlist"))
    return {"packages": rows}, findings


def parse_requirements(path):
    pins = []
    for line in path.read_text().splitlines():
        line = line.split("#")[0].strip()
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)", line)
        if match:
            pins.append((match.group(1), match.group(2)))
        elif line and not line.startswith("-r "):
            raise AuditError(f"{path}: {line!r} is not an exact == pin")
    return pins


def pypi_license(name, version, fetch=None):
    fetch = fetch or (lambda url: urllib.request.urlopen(url, timeout=30).read())
    try:
        info = json.loads(fetch(f"https://pypi.org/pypi/{name}/{version}/json"))["info"]
    except (urllib.error.URLError, OSError, ValueError, KeyError) as error:
        raise AuditError(f"license lookup for {name}=={version} failed: {error}") from error
    text = " ".join(filter(None, [info.get("license_expression"), info.get("license"), *info.get("classifiers", [])]))
    for spdx in ("BSD-3-Clause", "BSD-2-Clause", "Apache-2.0", "MIT", "ISC", "MPL-2.0"):
        if spdx.lower() in text.lower():
            return spdx
    if re.search(r"BSD", text) and "OSI Approved" in text:
        return "BSD-3-Clause"
    if "MIT License" in text:
        return "MIT"
    if "Apache Software License" in text:
        return "Apache-2.0"
    return "UNKNOWN"


def audit_python_licenses(fetch=None):
    rows, findings, seen = [], [], set()
    for requirement in PYTHON_REQUIREMENTS:
        for name, version in parse_requirements(ROOT / requirement):
            if (name, version) in seen:
                continue
            seen.add((name, version))
            spdx = pypi_license(name, version, fetch)
            rows.append({"package": name, "version": version, "license": spdx, "requirements": requirement})
            if spdx not in ALLOWED_LICENSES:
                findings.append(Finding(id=f"license:python:{name}", kind="license", input="models", package=name, version=version,
                                        detail=f"license {spdx} is not on the permissive allowlist"))
    return {"packages": rows}, findings


# ----------------------------------------------------------- vulnerabilities


def parse_govulncheck(text, binary):
    """Normalize govulncheck -format json output. Returns findings, osv ids and db time."""
    decoder, i, messages = json.JSONDecoder(), 0, []
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        obj, i = decoder.raw_decode(text, i)
        messages.append(obj)
    osv = {m["osv"]["id"]: m["osv"] for m in messages if "osv" in m}
    db_time = next((m["config"].get("db_last_modified") for m in messages if "config" in m), None)
    found = {}
    for m in messages:
        finding = m.get("finding")
        if not finding or not finding.get("trace"):
            continue
        frame = finding["trace"][0]
        if "function" not in frame and "package" not in frame:
            continue  # module-level only: required but no vulnerable symbol linked
        key = (finding["osv"], frame.get("module", ""))
        summary = osv.get(finding["osv"], {}).get("summary", "")
        found[key] = Finding(id=f"vuln:go:{finding['osv']}:{frame.get('module', '')}", kind="vulnerability", input="go",
                             package=frame.get("module", ""), version=frame.get("version", ""),
                             detail=f"{summary} (fixed in {finding.get('fixed_version') or 'no fix'}; linked into {binary})")
    return list(found.values()), db_time


def merge_findings(findings):
    merged = {}
    for f in findings:
        if f["id"] in merged:
            merged[f["id"]]["detail"] += "; " + f["detail"].split("linked into ")[-1].rstrip(")")
        else:
            merged[f["id"]] = f
    return list(merged.values())


def build_binaries(directory):
    paths = {}
    for name, package, goos in BINARIES:
        target = directory / (name + (".exe" if goos == "windows" else ""))
        run(["go", "build", "-trimpath", "-o", str(target), package],
            env={"GOOS": goos, "GOARCH": "arm64" if goos == "darwin" else "amd64", "CGO_ENABLED": "0"})
        paths[name] = target
    return paths


def audit_go_vulnerabilities(binaries, out):
    scanner = tool_path("govulncheck")
    findings, raw, db_time = [], {}, None
    for name, path in binaries.items():
        # In JSON mode govulncheck exits 0 whether or not it found anything, so
        # any other status is a scan that did not happen.
        proc = run([scanner, "-mode=binary", "-format", "json", str(path)], check=False)
        if proc.returncode != 0:
            raise AuditError(f"govulncheck on {name} exited {proc.returncode}: {proc.stderr.strip()[-300:]}")
        parsed, stamp = parse_govulncheck(proc.stdout, name)
        if not stamp:
            raise AuditError(f"govulncheck on {name} reported no vulnerability database timestamp")
        db_time = db_time or stamp
        findings += parsed
        raw[name] = proc.stdout
        (out / f"govulncheck-{name}.json").write_text(proc.stdout)
    return {"vulnerability_db_last_modified": db_time}, merge_findings(findings)


def parse_npm_audit(text):
    data = json.loads(text)
    if "error" in data or "vulnerabilities" not in data:
        raise AuditError(f"npm audit did not produce a report: {str(data.get('error'))[:200]}")
    findings = []
    for name, entry in sorted(data.get("vulnerabilities", {}).items()):
        advisories = [v for v in entry.get("via", []) if isinstance(v, dict)]
        for advisory in advisories or [{"source": "indirect", "title": "affected through a dependency"}]:
            ident = advisory.get("url", "").rsplit("/", 1)[-1] or str(advisory.get("source"))
            findings.append(Finding(id=f"vuln:npm:{ident}:{name}", kind="vulnerability", input="frontend", package=name,
                                    version=entry.get("range", ""), detail=f"{advisory.get('title', '')} (severity {entry.get('severity')})"))
    return findings


def audit_npm_vulnerabilities(directory):
    proc = run(["npm", "audit", "--package-lock-only", "--json"], cwd=directory, check=False)
    if not proc.stdout.strip():
        raise AuditError(f"npm audit produced no report: {proc.stderr.strip()[-300:]}")
    return proc.stdout, parse_npm_audit(proc.stdout)


def parse_pip_audit(text, requirement):
    data = json.loads(text)
    findings = []
    for dep in data.get("dependencies", []):
        for vuln in dep.get("vulns", []):
            fixes = ", ".join(vuln.get("fix_versions", [])) or "no fix"
            findings.append(Finding(id=f"vuln:python:{vuln['id']}:{dep['name']}", kind="vulnerability", input="models",
                                    package=dep["name"], version=dep.get("version", ""),
                                    detail=f"{vuln.get('description', '')[:160]} (fixed in {fixes}; {requirement})"))
    return findings


def audit_python_vulnerabilities(out):
    require_pinned("pip-audit")
    findings = []
    for requirement in PYTHON_REQUIREMENTS:
        proc = run(["pip-audit", "--no-deps", "--disable-pip", "-r", requirement, "-f", "json"], check=False)
        if not proc.stdout.strip():
            raise AuditError(f"pip-audit on {requirement}: {proc.stderr.strip()[-300:]}")
        (out / f"pip-audit-{Path(requirement).parent.name}-{Path(requirement).stem}.json").write_text(proc.stdout)
        findings += parse_pip_audit(proc.stdout, requirement)
    return merge_findings(findings)


# ------------------------------------------------------------------- secrets


def audit_secrets(out):
    scanner = tool_path("gitleaks")
    # The report directory holds scanner output, not repository content. Scanning
    # it would report the advisories' own example strings.
    config = out / "gitleaks-config.toml"
    try:
        relative = out.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        relative = None
    allow = ""
    if relative:
        allow = "[[allowlists]]\ndescription = 'audit report directory'\npaths = ['^" + re.escape(relative) + "/']\n"
    config.write_text("[extend]\nuseDefault = true\n" + allow)
    findings = {}
    for mode, args in (("git", ["git", "."]), ("dir", ["dir", "."])):
        report = out / f"gitleaks-{mode}.json"
        proc = run([scanner, *args, "--no-banner", "--redact", "-f", "json", "-r", str(report), "-c", str(config)], check=False)
        if proc.returncode not in (0, 1):
            raise AuditError(f"gitleaks {mode}: {proc.stderr.strip()[-300:]}")
        for leak in json.loads(report.read_text() or "[]"):
            key = f"secret:{leak['RuleID']}:{leak['File']}"
            entry = findings.setdefault(key, Finding(id=key, kind="secret", input="repository", package=leak["File"], version="",
                                                      detail=f"{leak['RuleID']}, first at line {leak['StartLine']}", count=0))
            entry["count"] += 1
        # The reports are redacted by gitleaks, but never ship a raw match.
        for leak in json.loads(report.read_text() or "[]"):
            for field in ("Secret", "Match"):
                if "REDACTED" not in leak.get(field, "REDACTED"):
                    raise AuditError(f"gitleaks {mode} report holds an unredacted {field}")
    for entry in findings.values():
        entry["detail"] += f", {entry.pop('count')} match(es)"
    return sorted(findings.values(), key=lambda f: f["id"])


def audit_artifacts(binaries, out, literals):
    """No private key block or declared fixture credential in a built artifact or report."""
    findings = []
    targets = {name: path for name, path in binaries.items()}
    for report in sorted(out.glob("*.json")):
        targets[f"report:{report.name}"] = report
    for name, path in sorted(targets.items()):
        data = Path(path).read_bytes()
        if PEM_PRIVATE.search(data):
            findings.append(Finding(id=f"artifact:private-key-block:{name}", kind="artifact", input="artifacts", package=name,
                                    version="", detail="contains a PEM private key block"))
        for literal in literals:
            if literal.encode() in data:
                findings.append(Finding(id=f"artifact:fixture-literal:{name}", kind="artifact", input="artifacts", package=name,
                                        version="", detail="contains a declared fixture credential"))
    return findings


# ----------------------------------------------------------------- contracts


def audit_contracts():
    """The contract inputs are one Solidity compiler and no third-party library."""
    config = (ROOT / "contracts" / "foundry.toml").read_text()
    findings, facts = [], {}
    match = re.search(r'^solc_version\s*=\s*"(\d+\.\d+\.\d+)"', config, re.M)
    facts["solc_version"] = match.group(1) if match else None
    if not match:
        findings.append(Finding(id="contracts:solc-not-pinned", kind="contract-input", input="contracts", package="solc", version="",
                                detail="foundry.toml does not pin an exact solc_version"))
    for forbidden in ("lib", "node_modules", "dependencies"):
        if (ROOT / "contracts" / forbidden).exists():
            findings.append(Finding(id=f"contracts:vendored-{forbidden}", kind="contract-input", input="contracts", package=forbidden,
                                    version="", detail=f"contracts/{forbidden} exists; third-party sources are not audited"))
    if (ROOT / ".gitmodules").exists() or re.search(r"^\s*remappings|^\[dependencies\]", config, re.M):
        findings.append(Finding(id="contracts:external-sources", kind="contract-input", input="contracts", package="remappings",
                                version="", detail="foundry.toml or .gitmodules names external sources"))
    imports = set()
    for source in sorted((ROOT / "contracts").glob("**/*.sol")):
        if any(part in ("out", "cache") for part in source.relative_to(ROOT / "contracts").parts):
            continue
        for target in re.findall(r'^\s*import\s+(?:[^"\']*from\s+)?["\']([^"\']+)["\']', source.read_text(), re.M):
            if not target.startswith("."):
                imports.add(f"{source.relative_to(ROOT)}: {target}")
    for item in sorted(imports):
        findings.append(Finding(id=f"contracts:non-relative-import:{item.split(': ')[0]}", kind="contract-input", input="contracts",
                                package=item.split(": ")[1], version="", detail=f"imports {item.split(': ')[1]}, which is not in this repository"))
    return facts, findings


def audit_frontend_inputs():
    """The embedded console loads no remote script, stylesheet, font or import."""
    findings = []
    remote = re.compile(r"""(?:src|href)\s*=\s*["']\s*(?:https?:)?//|@import|url\(\s*["']?(?:https?:)?//""", re.I)
    for tree in ("static", "templates"):
        for path in sorted((ROOT / "apps" / "web-console" / tree).rglob("*")):
            if path.is_file() and remote.search(path.read_text(errors="replace")):
                findings.append(Finding(id=f"frontend:remote-resource:{path.relative_to(ROOT)}", kind="frontend-input", input="frontend",
                                        package=str(path.relative_to(ROOT)), version="", detail="references a remote resource"))
    return findings


def audit_lab_pins():
    """networking/tailcat-lab is not shipped. Its direct requirements must not drift from the audited versions."""
    def versions(path):
        found = {}
        for line in (path / "go.mod").read_text().splitlines():
            match = re.match(r"\s*([\w./~-]+\.[\w./~-]+)\s+(v\S+)", line)
            if match and "// indirect" not in line:
                found[match.group(1)] = match.group(2)
        return found

    root, lab = versions(ROOT), versions(ROOT / "networking" / "tailcat-lab")
    return [Finding(id=f"lab-drift:{module}", kind="pin-drift", input="go", package=module, version=version,
                    detail=f"tailcat-lab pins {version}, the audited root module pins {root.get(module)}")
            for module, version in sorted(lab.items()) if module in root and root[module] != version]


# -------------------------------------------------------------------- triage


def load_triage(path=TRIAGE):
    data = json.loads(Path(path).read_text())
    entries = {}
    for entry in data.get("entries", []):
        for field in ("id", "disposition", "reason"):
            if not entry.get(field):
                raise AuditError(f"triage entry {entry!r} lacks {field}")
        if entry["disposition"] not in DISPOSITIONS:
            raise AuditError(f"triage entry {entry['id']} has disposition {entry['disposition']!r}")
        if entry["id"] in entries:
            raise AuditError(f"triage entry {entry['id']} appears twice")
        if entry["id"].startswith("vuln:") and not entry.get("affected"):
            raise AuditError(f"triage entry {entry['id']} must name the affected version")
        entries[entry["id"]] = entry
    return data, entries


OWNERS = [("secret:", "secrets"), ("license:go:", "go-licenses"), ("license:npm:", "npm-licenses"), ("license:python:", "python-licenses"),
          ("contracts:", "contracts"), ("frontend:", "frontend"), ("lab-drift:", "lab-pins"), ("artifact:", "artifacts")]


def owner(ident):
    """The check that can produce a finding with this id."""
    return next((check for prefix, check in OWNERS if ident.startswith(prefix)), None)


def evaluate(findings, entries, ran):
    """Return the verdict and the lists the summary reports."""
    untriaged = [f for f in findings if f["id"] not in entries]
    blocking = [f for f in findings if entries.get(f["id"], {}).get("disposition") == "release_blocking"]
    present = {f["id"] for f in findings}
    stale = sorted(i for i in entries if i not in present and not i.startswith("vuln:") and owner(i) in ran)
    stale_vuln = sorted(i for i in entries if i.startswith("vuln:") and i not in present)
    return {"untriaged": untriaged, "release_blocking": blocking, "stale": stale, "stale_vulnerability_entries": stale_vuln}


COLLECTORS = ["go-licenses", "npm-licenses", "python-licenses", "go-vulnerabilities", "npm-vulnerabilities", "python-vulnerabilities",
              "secrets", "artifacts", "contracts", "frontend", "lab-pins"]


def run_audit(out, only=None, offline=False):
    out.mkdir(parents=True, exist_ok=True)
    wanted = [c for c in COLLECTORS if only is None or c in only]
    data, entries = load_triage()
    findings, reports, not_run, ran = [], {}, [], []
    scratch = Path(tempfile.mkdtemp(prefix="release-audit-"))
    binaries = {}
    versions = {}

    def attempt(name, fn):
        try:
            result = fn()
        except AuditError as error:
            not_run.append({"check": name, "reason": str(error)})
            print(f"NOT RUN {name}: {error}", file=sys.stderr)
            return None
        ran.append(name)
        return result

    try:
        for tool in ("govulncheck", "gitleaks"):
            versions[tool] = installed_version(tool) if shutil.which(tool) or os.path.exists(os.path.expanduser("~/go/bin/" + tool)) else None
        try:
            versions["pip-audit"] = installed_version("pip-audit")
        except (AuditError, FileNotFoundError):
            versions["pip-audit"] = None
        versions["go"] = run(["go", "version"]).stdout.strip()
        versions["node"] = (run(["node", "--version"], check=False).stdout.strip() or None) if shutil.which("node") else None
        needs_binaries = {"go-vulnerabilities", "artifacts"} & set(wanted)
        if needs_binaries:
            binaries = attempt("build", lambda: build_binaries(scratch)) or {}
        steps = {
            "go-licenses": lambda: audit_go_licenses(),
            "npm-licenses": lambda: audit_npm_licenses(ROOT / "apps" / "web-console"),
            "python-licenses": lambda: audit_python_licenses(),
            "contracts": lambda: audit_contracts(),
            "frontend": lambda: ({}, audit_frontend_inputs()),
            "lab-pins": lambda: ({}, audit_lab_pins()),
        }
        for name in wanted:
            if name in steps and not (offline and name == "python-licenses"):
                result = attempt(name, steps[name])
                if result:
                    reports[name], items = result
                    findings += items
        if "go-vulnerabilities" in wanted and binaries:
            def go_vuln():
                require_pinned("govulncheck")
                return audit_go_vulnerabilities(binaries, out)
            result = attempt("go-vulnerabilities", go_vuln)
            if result:
                reports["go-vulnerabilities"], items = result
                findings += items
        if "npm-vulnerabilities" in wanted:
            result = attempt("npm-vulnerabilities", lambda: audit_npm_vulnerabilities(ROOT / "apps" / "web-console"))
            if result:
                (out / "npm-audit.json").write_text(result[0])
                findings += result[1]
        if "python-vulnerabilities" in wanted:
            result = attempt("python-vulnerabilities", lambda: audit_python_vulnerabilities(out))
            if result is not None:
                findings += result
        if "secrets" in wanted:
            def secrets():
                require_pinned("gitleaks")
                return audit_secrets(out)
            result = attempt("secrets", secrets)
            if result is not None:
                findings += result
        if reports:
            (out / "licenses-and-inputs.json").write_text(json.dumps(reports, indent=2, sort_keys=True) + "\n")
        if "artifacts" in wanted and binaries:
            literals = [e["literal"] for e in data.get("fixture_literals", [])]
            result = attempt("artifacts", lambda: audit_artifacts(binaries, out, literals))
            if result is not None:
                findings += result
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    findings = sorted(findings, key=lambda f: f["id"])
    verdict = evaluate(findings, entries, ran)
    status = "pass"
    if verdict["untriaged"] or verdict["release_blocking"] or verdict["stale"]:
        status = "fail"
    elif not_run:
        status = "incomplete"
    summary = {
        "status": status,
        "tools": versions,
        "checks_run": ran,
        "checks_not_run": not_run,
        "findings": [{**f, "disposition": entries.get(f["id"], {}).get("disposition", "untriaged")} for f in findings],
        "untriaged": [f["id"] for f in verdict["untriaged"]],
        "release_blocking": [f["id"] for f in verdict["release_blocking"]],
        "stale_triage_entries": verdict["stale"],
        "stale_vulnerability_entries": verdict["stale_vulnerability_entries"],
        "reports": {k: v for k, v in reports.items() if k == "go-vulnerabilities"},
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print_summary(summary)
    return {"pass": 0, "fail": 1, "incomplete": 3}[status]


def print_summary(summary):
    print(f"release audit: {summary['status']}")
    print(f"  checks run: {', '.join(summary['checks_run']) or 'none'}")
    for item in summary["checks_not_run"]:
        print(f"  not run: {item['check']}: {item['reason']}")
    for finding in summary["findings"]:
        print(f"  {finding['disposition']:>16}  {finding['id']}  {finding['version']}")
        if finding["disposition"] in ("untriaged", "release_blocking") and finding["kind"] == "vulnerability":
            print(f"                      {finding['detail']}")
    for name in ("untriaged", "release_blocking", "stale_triage_entries"):
        for ident in summary[name]:
            print(f"  {name.upper()}: {ident}")
    for ident in summary["stale_vulnerability_entries"]:
        print(f"  note: vulnerability triage entry no longer matches a finding: {ident}")


def install():
    for name, (module, version) in PINS.items():
        if name == "pip-audit":
            run([sys.executable, "-m", "pip", "install", "--quiet", f"pip-audit=={version}"])
        else:
            run(["go", "install", f"{module}/cmd/{name}@{version}" if name == "govulncheck" else f"{module}@{version}"],
                env={"GOTOOLCHAIN": "local"})
        print(f"installed {name} {version}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("install", help="install the pinned scanners")
    runner = sub.add_parser("run", help="run the audit")
    runner.add_argument("--out", default="release-audit-report", type=Path)
    runner.add_argument("--only", help="comma-separated checks: " + ", ".join(COLLECTORS))
    runner.add_argument("--offline", action="store_true", help="skip checks that need PyPI")
    args = parser.parse_args(argv)
    if args.command == "install":
        return install()
    only = set(args.only.split(",")) if args.only else None
    if only and not only <= set(COLLECTORS):
        parser.error(f"unknown check {sorted(only - set(COLLECTORS))}")
    return run_audit(args.out, only, offline=args.offline)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AuditError as error:
        print(f"release audit: {error}", file=sys.stderr)
        sys.exit(3)
