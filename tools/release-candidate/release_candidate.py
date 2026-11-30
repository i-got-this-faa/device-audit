#!/usr/bin/env python3
"""Assemble and verify a release candidate without publishing it (REL04 #149).

`assemble` builds the controller, relay, endpoint package, model and contract
artifacts from one exact Git commit, hashes them, signs the candidate manifest
with the release signer and drafts the release notes and install instructions.
`stage` copies a candidate into a private directory. `verify` downloads (copies)
a candidate into an empty directory and checks it from there, using only a signer
pin and commit that the operator supplies from outside the download.

    python3 tools/release-candidate/release_candidate.py assemble \
        --revision <commit> --out candidate --signer-cert release.crt --signer-key release.key
    python3 tools/release-candidate/release_candidate.py stage candidate --to staging
    python3 tools/release-candidate/release_candidate.py verify staging \
        --signer-sha256 <pin> --commit <commit>

This tool publishes nothing. It never creates a tag, release, upload or network
connection, and `verify` refuses a candidate whose commit carries a release tag.
A candidate that verifies has intact, signed bytes. It is not a release approval,
and the manifest lists every open gate it knows about.

Exit codes for `verify`: 0 verified, 1 refused, 2 usage. Standard library only,
plus `git`, `go` and `openssl` on PATH.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "device-audit.release-candidate.v1"
MANIFEST = "candidate-manifest.json"
SIGNATURE = "candidate-manifest.p7s"
SIGNER_CERT = "signer.crt"
INSTALL = "INSTALL.md"
NOTES = "RELEASE-NOTES.draft.md"
FIXED_FILES = {MANIFEST, SIGNATURE, SIGNER_CERT, INSTALL, NOTES}
COMMIT = re.compile(r"^[0-9a-f]{40}$")
PIN = re.compile(r"^[0-9a-f]{64}$")
RELEASE_TAG = re.compile(r"^(v\d|release|rc)", re.I)
SAFE_PATH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$")

WIRE_PATHS = ["packages/contracts"]
CHAIN_PATHS = ["contracts/src", "contracts/foundry.toml", "contracts/encoding", "contracts/fixtures",
               "contracts/policy", "contracts/release-policy.json", "contracts/release-policy.md",
               "contracts/release-policy.schema.json", "contracts/commitment-v1.md"]
MODEL_PATHS = ["models/baseline/training-spec.json", "models/evaluation/ml05-policy.json",
               "models/evaluation/promotion-policy.json", "models/evaluation/results"]
ENDPOINT_FILES = ("device-audit-windows-amd64.zip", "provenance.json", "provenance.p7s")


class Refused(Exception):
    pass


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw).stdout


def git(*args, cwd=ROOT, text=True):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=text).stdout


def resolve_commit(revision: str) -> str:
    commit = git("rev-parse", "--verify", f"{revision}^{{commit}}").strip()
    if not COMMIT.match(commit):
        raise Refused(f"{revision} did not resolve to a full commit")
    return commit


def release_tags(commit: str, repo: Path = ROOT) -> list[str]:
    """Tags at the commit that look like releases. Empty when git cannot say."""
    try:
        out = git("tag", "--points-at", commit, cwd=repo)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return []
    return [t for t in out.split() if RELEASE_TAG.match(t)]


def git_tar(commit: str, paths: list[str], out: Path) -> None:
    """A deterministic tar of tracked files: git sets every mtime to the commit time."""
    data = git("archive", "--format=tar", commit, "--", *paths, text=False)
    out.write_bytes(data)


def export_source(commit: str, dest: Path) -> None:
    data = git("archive", "--format=tar", commit, text=False)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(dest, filter="data")


def go_build(source: Path, package: str, out: Path, goos: str, goarch: str) -> None:
    version = re.search(r"^go (\d+\.\d+\.\d+)$", (source / "go.mod").read_text(), re.M)
    if not version:
        raise Refused("go.mod must pin a Go patch version")
    env = dict(os.environ, GOENV="off", GOFLAGS="", GOEXPERIMENT="", GOWORK="off",
               GOTOOLCHAIN=f"go{version[1]}", GOOS=goos, GOARCH=goarch,
               GOAMD64="v1", CGO_ENABLED="0", GODEBUG="")
    run(["go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-ldflags=-buildid=",
         "-o", str(out), package], cwd=source, env=env)


def toolchain(source: Path) -> str:
    return "go" + re.search(r"^go (\d+\.\d+\.\d+)$", (source / "go.mod").read_text(), re.M)[1]


def cms_sign(content: Path, cert: Path, key: Path, out: Path) -> None:
    run(["openssl", "cms", "-sign", "-binary", "-md", "sha256", "-nosmimecap", "-in", str(content),
         "-signer", str(cert), "-inkey", str(key), "-outform", "DER", "-out", str(out)])


def cert_pin(cert: Path) -> str:
    der = subprocess.run(["openssl", "x509", "-in", str(cert), "-outform", "DER"],
                         check=True, capture_output=True).stdout
    return hashlib.sha256(der).hexdigest()


def cert_valid_now(cert: Path) -> None:
    out = run(["openssl", "x509", "-in", str(cert), "-noout", "-startdate", "-enddate"])
    dates = dict(line.split("=", 1) for line in out.splitlines())
    fmt = "%b %d %H:%M:%S %Y %Z"
    start = datetime.datetime.strptime(dates["notBefore"], fmt).replace(tzinfo=datetime.timezone.utc)
    end = datetime.datetime.strptime(dates["notAfter"], fmt).replace(tzinfo=datetime.timezone.utc)
    now = datetime.datetime.now(datetime.timezone.utc)
    if not start <= now <= end:
        raise Refused("the release signer certificate is not valid now")


def cms_verify(content: Path, signature: Path, cert: Path) -> None:
    """Check the CMS signature itself. The pin, not a CA chain, is the trust anchor."""
    result = subprocess.run(
        ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", str(signature),
         "-content", str(content), "-certfile", str(cert), "-noverify", "-nointern", "-out", os.devnull],
        capture_output=True, text=True)
    if result.returncode != 0:
        raise Refused(f"signature on {content.name} does not verify: {result.stderr.strip()}")


def ephemeral_signer(directory: Path) -> tuple[Path, Path]:
    cert, key = directory / "rehearsal.crt", directory / "rehearsal.key"
    run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", str(key), "-out", str(cert),
         "-days", "2", "-subj", "/CN=device-audit release candidate rehearsal (not a release signer)"])
    return cert, key


def evaluate_model() -> dict:
    """Run the committed ML05 evaluator on the committed held-out report."""
    env = dict(os.environ, PYTHONPATH=str(ROOT / "models" / "src"))
    result = subprocess.run(
        [sys.executable, "-m", "device_audit_models.evaluation", "--policy", "models/evaluation/ml05-policy.json",
         "--report", "models/evaluation/results/logistic-baseline.backblaze-2013.v1.json"],
        cwd=ROOT, env=env, capture_output=True, text=True)
    return {"exit_code": result.returncode,
            "verdict": {0: "pass", 1: "fail", 2: "blocked"}.get(result.returncode, "error")}


def schema_version(source: Path) -> int | None:
    numbers = [int(m[1]) for p in (source / "infra" / "database" / "migrations").glob("*.sql")
               if (m := re.match(r"^(\d+)_", p.name))]
    return max(numbers) if numbers else None


def artifact(path: Path, base: Path, kind: str, **extra) -> dict:
    return {"path": path.relative_to(base).as_posix(), "kind": kind, "size": path.stat().st_size,
            "sha256": sha256(path), **extra}


def install_text(artifacts: list[dict], commit: str) -> str:
    names = {a["path"] for a in artifacts}
    lines = [
        "# Install instructions for this candidate (draft)", "",
        f"Candidate commit: `{commit}`. This candidate is unpublished. Do not distribute it or",
        "create a release tag before the release owner authorizes it.", "",
        "## 1. Verify the download", "",
        "Obtain the expected commit and signer certificate SHA-256 from the release owner through a",
        "channel other than this download, then from a trusted checkout at that commit:", "",
        "```sh",
        "python3 tools/release-candidate/release_candidate.py verify <this directory> \\",
        "  --signer-sha256 <pin> --commit <commit>",
        "```", "",
        "Stop if it exits non-zero.", "",
        "## 2. Controller and relay (Linux amd64)", "",
        "Follow the [deployment guide](docs/operations/deployment.md) in the repository at the same commit.",
        "The binaries are `controller/controller-linux-amd64` and `controller/relay-linux-amd64`.",
        "They need a private PostgreSQL and the settings that guide lists. The controller applies its",
        "schema migrations when it starts; take a backup first (see the backup guide).", "",
        "## 3. Windows endpoint", "",
        "Follow `packaging/windows/README.md` and the endpoint walkthrough in the repository at the same",
        "commit. Copy `endpoint/device-audit-windows-amd64.zip`, `endpoint/provenance.json` and",
        "`endpoint/provenance.p7s` into one directory and run `Install-DeviceAudit.ps1` with",
        "`-PackageDir` pointing at it, `-SignerSHA256` set to the pin and `-SourceCommit` set to the commit.", "",
    ]
    if "model/model-candidate.tar" in names:
        lines += ["## 4. Model", "",
                  "`model/model-candidate.tar` holds the training spec, the ML05 policy and the held-out",
                  "report. See the manifest `model` entry: a model that fails ML05 is not installable and",
                  "must not be passed to the endpoint build.", ""]
    lines += ["## Not covered", "",
              "These steps were checked for consistency with the files in this bundle. They were not run",
              "on a Windows endpoint or a deployed controller by this tool.", ""]
    return "\n".join(lines)


def notes_text(commit: str, source: Path, model: dict, rehearsal: bool, state_version: str | None,
               schema: int | None, evidence: dict) -> str:
    lines = [
        f"# Release notes (DRAFT) for candidate `{commit[:12]}`", "",
        "Draft. Not reviewed, not approved, not published. Every statement below is bounded by the",
        "linked records; none is a production, patent, prediction or privacy claim.", "",
        "## Tested platforms", "",
        "- Endpoint: only the platform matrix in `docs/roadmap/release-scope.md` (one Windows 11 Home",
        "  25H2 x64 configuration). The installed physical lifecycle is not qualified; see",
        "  `docs/validation/endpoint-release-requalification-147.md`.",
        "- Controller and relay: Linux amd64 builds. Server evidence is one host with local PostgreSQL and",
        "  a local Anvil chain (`docs/validation/server-requalification-148.md`).",
        "- Chain: local EVM tests only. Release-network evidence does not exist.", "",
        "## Migration", "",
        f"- Controller database schema: latest migration is version {schema}." if schema else
        "- Controller database schema version could not be read.",
        f"- Endpoint state version: {state_version}." if state_version else "- Endpoint state version: not recorded.",
        "- Back up before upgrading (`docs/operations/backup-restore.md`).", "",
        "## Rollback", "",
        "- Endpoint: the updater and uninstaller are described in `packaging/windows/README.md`. The hosted",
        "  upgrade rollback test failed in the last requalification; do not claim supported rollback.",
        "- Controller: restore from backup (`docs/operations/backup-restore.md`).",
        "- Model: signed rollback is a recorded feature (`docs/validation/model-activation-116.md`).", "",
        "## Known limitations and open gates", "",
        f"- Model: ML05 evaluation verdict is **{model['verdict']}**. "
        + ("It is excluded from any endpoint build." if model["verdict"] != "pass" else ""),
    ]
    if rehearsal:
        lines.append("- Signing: this candidate was signed by a throwaway rehearsal key. It is not a release signature.")
    lines += [
        "- Release authorization (REL01) and explicit owner approval are absent. No tag or publication exists.",
        "- Physical installed lifecycle, second-device gates and deployed mesh remain unqualified.",
    ]
    for name, digest in sorted(evidence.items()):
        lines.append(f"- Attached evidence `{name}` has SHA-256 `{digest}`; read it, this tool does not judge it.")
    lines.append("")
    return "\n".join(lines)


def assemble(args) -> int:
    commit = resolve_commit(args.revision)
    out = Path(args.out)
    if out.exists():
        raise Refused(f"{out} exists; assemble writes a new directory")
    if args.signer_cert or args.signer_key:
        if args.rehearsal:
            raise Refused("--rehearsal cannot be combined with a real signer")
        if not (args.signer_cert and args.signer_key):
            raise Refused("give both --signer-cert and --signer-key")
    elif not args.rehearsal:
        raise Refused("a signer is required: pass --signer-cert and --signer-key, or --rehearsal for a throwaway key")
    tags = release_tags(commit)
    if tags:
        raise Refused(f"commit {commit[:12]} already has release tag(s) {tags}; no tag may exist before authorization")

    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        rehearsal = not args.signer_cert
        if rehearsal:
            cert, key = ephemeral_signer(scratch)
        else:
            cert, key = Path(args.signer_cert), Path(args.signer_key)
        cert_valid_now(cert)

        out.mkdir(parents=True)
        source = scratch / "src"
        source.mkdir()
        export_source(commit, source)
        artifacts: list[dict] = []

        (out / "controller").mkdir()
        for name, package in (("controller", "./apps/controller"), ("relay", "./apps/relay")):
            path = out / "controller" / f"{name}-linux-amd64"
            go_build(source, package, path, "linux", "amd64")
            artifacts.append(artifact(path, out, "controller", target="linux/amd64", go_toolchain=toolchain(source)))

        (out / "endpoint").mkdir()
        staging = scratch / "endpoint"
        build_cmd = [sys.executable, str(ROOT / "packaging" / "windows" / "build.py"),
                     "--revision", commit, "--output", str(staging)]
        if args.model_dir:
            build_cmd += ["--model-dir", args.model_dir]
        run(build_cmd)
        cms_sign(staging / "provenance.json", cert, key, staging / "provenance.p7s")
        for name in ENDPOINT_FILES:
            shutil.copy2(staging / name, out / "endpoint" / name)
            artifacts.append(artifact(out / "endpoint" / name, out, "endpoint", target="windows/amd64"))

        model = evaluate_model()
        (out / "model").mkdir()
        git_tar(commit, MODEL_PATHS, out / "model" / "model-candidate.tar")
        artifacts.append(artifact(out / "model" / "model-candidate.tar", out, "model",
                                  ml05_verdict=model["verdict"], installable=model["verdict"] == "pass",
                                  approved_bundle_in_endpoint=bool(args.model_dir)))

        (out / "contracts").mkdir()
        git_tar(commit, CHAIN_PATHS, out / "contracts" / "chain-contracts.tar")
        artifacts.append(artifact(out / "contracts" / "chain-contracts.tar", out, "contract", scope="solidity-and-commitment"))
        git_tar(commit, WIRE_PATHS, out / "contracts" / "wire-contracts.tar")
        artifacts.append(artifact(out / "contracts" / "wire-contracts.tar", out, "contract", scope="wire-schemas-and-fixtures"))

        evidence = {}
        for item in args.evidence or []:
            name, _, path = item.partition("=")
            if not name or not path or not Path(path).is_file():
                raise Refused(f"--evidence must be NAME=FILE with an existing file, got {item!r}")
            evidence[name] = sha256(Path(path))

        state = source / "apps" / "endpoint-agent" / "endpoint-state-version.txt"
        state_version = state.read_text().strip() if state.exists() else None
        artifacts.sort(key=lambda a: a["path"])
        open_gates = ["release authorization (REL01) absent", "not published and untagged; both stay forbidden until authorized"]
        if rehearsal:
            open_gates.append("signed by a throwaway rehearsal key")
        if model["verdict"] != "pass":
            open_gates.append(f"model ML05 verdict is {model['verdict']}")
        manifest = {
            "schema_version": SCHEMA,
            "source_repository": "https://github.com/i-got-this-faa/device-audit",
            "source_commit": commit,
            "published": False,
            "release_tag": None,
            "release_authorized": False,
            "rehearsal_signer": rehearsal,
            "signer_sha256": cert_pin(cert),
            "schema_version_database": schema_version(source),
            "endpoint_state_version": state_version,
            "evidence": evidence,
            "open_gates": open_gates,
            "artifacts": artifacts,
        }
        (out / INSTALL).write_text(install_text(artifacts, commit))
        (out / NOTES).write_text(notes_text(commit, source, model, rehearsal, state_version,
                                           manifest["schema_version_database"], evidence))
        manifest["documents"] = {n: sha256(out / n) for n in (INSTALL, NOTES)}
        (out / MANIFEST).write_bytes((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
        shutil.copy2(cert, out / SIGNER_CERT)
        cms_sign(out / MANIFEST, cert, key, out / SIGNATURE)
    print(f"assembled {out} for {commit}; signer pin {manifest['signer_sha256']}")
    print("open gates: " + "; ".join(open_gates))
    return 0


def stage(args) -> int:
    source, target = Path(args.candidate), Path(args.to)
    if target.exists():
        raise Refused(f"{target} exists; staging writes a new directory")
    target.mkdir(parents=True, mode=0o700)
    copy_tree(source, target)
    os.chmod(target, 0o700)
    print(f"staged {source} to private directory {target} (mode 0700)")
    return 0


def copy_tree(source: Path, dest: Path) -> None:
    for path in sorted(source.rglob("*")):
        if path.is_symlink():
            raise Refused(f"{path} is a symbolic link")
        rel = path.relative_to(source)
        if path.is_dir():
            (dest / rel).mkdir(parents=True, exist_ok=True)
        elif path.is_file():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest / rel)
        else:
            raise Refused(f"{path} is not a regular file")


def check_staging_private(path: Path) -> None:
    if os.name == "posix" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise Refused(f"{path} is readable by group or others; staging must be private (mode 0700)")


def verify_documents(root: Path, manifest: dict, report: list) -> None:
    for name, digest in manifest.get("documents", {}).items():
        if name not in (INSTALL, NOTES) or sha256(root / name) != digest:
            raise Refused(f"{name} digest differs from the signed manifest")
    report.append("install instructions and draft notes match the signed manifest")
    names = {a["path"] for a in manifest["artifacts"]}
    text = (root / INSTALL).read_text()
    for ref in re.findall(r"`((?:controller|endpoint|model|contracts)/[A-Za-z0-9._/-]+)`", text):
        if ref not in names:
            raise Refused(f"{INSTALL} names {ref}, which is not a manifest artifact")
    commit = manifest["source_commit"]
    if commit not in text:
        raise Refused(f"{INSTALL} does not name the candidate commit")
    for needed in ("controller/controller-linux-amd64", "controller/relay-linux-amd64") + tuple(f"endpoint/{n}" for n in ENDPOINT_FILES):
        if needed not in names:
            raise Refused(f"candidate lacks {needed}")
        if needed not in text and needed.split("/")[1] not in text:
            raise Refused(f"{INSTALL} does not mention {needed}")
    report.append("install instructions name only files in the bundle and cover every required artifact")


def verify_endpoint(root: Path, manifest: dict, cert: Path, report: list) -> None:
    provenance_path = root / "endpoint" / "provenance.json"
    cms_verify(provenance_path, root / "endpoint" / "provenance.p7s", cert)
    provenance = json.loads(provenance_path.read_text())
    archive = root / "endpoint" / ENDPOINT_FILES[0]
    if provenance.get("archive_sha256") != sha256(archive):
        raise Refused("endpoint provenance archive digest does not match the package")
    if provenance.get("source_commit") != manifest["source_commit"]:
        raise Refused("endpoint provenance names a different commit")
    with zipfile.ZipFile(archive) as bundle:
        entries = set(bundle.namelist())
        if bad := [n for n in entries if not SAFE_PATH.match(n)]:
            raise Refused(f"endpoint package has unsafe entry names {bad}")
        for need in ("endpoint-agent.exe", "Install-EndpointService.ps1", "Uninstall-EndpointService.ps1"):
            if need not in entries:
                raise Refused(f"endpoint package lacks {need}")
        if bundle.testzip() is not None:
            raise Refused("endpoint package has a corrupt entry")
    report.append("endpoint provenance signature, archive digest, commit and package contents verified")


def verify(args) -> int:
    pin, expected = args.signer_sha256.lower(), args.commit.lower()
    if not PIN.match(pin) or not COMMIT.match(expected):
        print("--signer-sha256 must be 64 hex digits and --commit a full 40-hex commit", file=sys.stderr)
        return 2
    source = Path(args.candidate)
    if args.require_private:
        check_staging_private(source)
    report: list[str] = []
    with tempfile.TemporaryDirectory() as download:
        root = Path(download) / "download"
        root.mkdir()
        copy_tree(source, root)  # work from the copy: nothing in the source tree is trusted in place
        report.append(f"downloaded {sum(1 for p in root.rglob('*') if p.is_file())} files into a clean directory")
        for need in (MANIFEST, SIGNATURE, SIGNER_CERT, INSTALL, NOTES):
            if not (root / need).is_file():
                raise Refused(f"candidate lacks {need}")
        cert = root / SIGNER_CERT
        if cert_pin(cert) != pin:
            raise Refused("signer certificate does not match the pinned SHA-256")
        cert_valid_now(cert)
        cms_verify(root / MANIFEST, root / SIGNATURE, cert)
        manifest = json.loads((root / MANIFEST).read_text())
        report.append("manifest signature verified against the pinned signer")
        if manifest.get("schema_version") != SCHEMA:
            raise Refused("unknown manifest schema")
        if manifest.get("source_commit") != expected:
            raise Refused("manifest commit differs from the expected commit")
        if manifest.get("signer_sha256") != pin:
            raise Refused("manifest signer differs from the pin")
        if manifest.get("published") is not False or manifest.get("release_tag") is not None \
                or manifest.get("release_authorized") is not False:
            raise Refused("manifest claims publication, a tag or authorization; this tool never records those")
        allowed = getattr(args, "allow_release_tag", None)  # only REL02 verification of an authorized publication sets this
        tags = [t for t in release_tags(expected, ROOT) if t != allowed]
        if tags:
            raise Refused(f"release tag(s) {tags} exist at the candidate commit; none may exist before authorization")
        report.append("no release tag at the candidate commit" if (ROOT / ".git").exists()
                      else "release tags not checked: no repository here")

        listed = set()
        for item in manifest["artifacts"]:
            rel = item["path"]
            if not SAFE_PATH.match(rel) or rel in FIXED_FILES:
                raise Refused(f"unsafe or reserved artifact path {rel!r}")
            file = root / rel
            if not file.is_file():
                raise Refused(f"{rel} is missing")
            if file.stat().st_size != item["size"] or sha256(file) != item["sha256"]:
                raise Refused(f"{rel} does not match its signed size and digest")
            listed.add(rel)
        extra = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} - listed - FIXED_FILES
        if extra:
            raise Refused(f"unlisted files in the candidate: {sorted(extra)}")
        report.append(f"{len(listed)} artifacts match their signed sizes and SHA-256 digests; no unlisted files")
        verify_endpoint(root, manifest, cert, report)
        verify_documents(root, manifest, report)
        open_gates = manifest.get("open_gates", [])
    for line in report:
        print("ok:", line)
    print("integrity verified. This is not a release approval. Open gates:")
    for gate in open_gates:
        print(" -", gate)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("assemble", help="build and sign a candidate into a new directory")
    a.add_argument("--revision", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--signer-cert")
    a.add_argument("--signer-key")
    a.add_argument("--rehearsal", action="store_true", help="sign with a throwaway key; the manifest says so")
    a.add_argument("--model-dir", help="approved inference bundle for the endpoint package")
    a.add_argument("--evidence", action="append", metavar="NAME=FILE", help="attach a report's digest")
    s = sub.add_parser("stage", help="copy a candidate into a new private directory")
    s.add_argument("candidate")
    s.add_argument("--to", required=True)
    v = sub.add_parser("verify", help="check a candidate from a clean copy")
    v.add_argument("candidate")
    v.add_argument("--signer-sha256", required=True)
    v.add_argument("--commit", required=True)
    v.add_argument("--allow-release-tag", help="accept this one tag at the commit (verifying a published release)")
    v.add_argument("--require-private", action="store_true", help="refuse a source readable by group or others")
    args = parser.parse_args(argv)
    try:
        return {"assemble": assemble, "stage": stage, "verify": verify}[args.command](args)
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as error:
        print(f"command failed: {' '.join(map(str, error.cmd))}\n{error.stderr or ''}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
