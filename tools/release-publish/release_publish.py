#!/usr/bin/env python3
"""Publish and verify a release from an approved candidate (REL02 #69).

This is the only tool that can tag or publish. It refuses unless every gate holds,
and without `--execute` it changes nothing and only reports the gates.

    python3 tools/release-publish/release_publish.py publish CANDIDATE \
        --authorization authorization.json --notes approved-notes.md \
        --signer-sha256 PIN --commit COMMIT --tag vX.Y.Z --repo OWNER/NAME [--execute]
    python3 tools/release-publish/release_publish.py verify-published CANDIDATE DOWNLOAD \
        --published-notes body.md --authorization authorization.json --notes approved-notes.md \
        --signer-sha256 PIN --commit COMMIT --tag vX.Y.Z

Gates for `publish`, all required, checked in this order:

1. REL01 approval: `release_approval.py verdict` exits 0 (zero open P0, both developers signed).
2. An authorization file that binds this exact candidate: commit, tag, SHA-256 of the signed
   manifest, signer pin, SHA-256 of the approved notes, and both required developers.
3. The candidate verifies from a clean copy (`release_candidate.py verify`) against the pin.
4. The approved notes name tested platforms, limitations, migration and rollback, are not a
   draft, name the commit and tag, and make no unsupported claim.
5. The tag exists neither locally nor on the remote.

`--execute` then tags the commit, pushes the tag, creates the GitHub release with every
candidate file as an asset, downloads the public assets and notes back, and runs
`verify-published`. A mismatch exits 1 and the release is not complete; nothing is deleted.

`verify-published` checks the public download against the approved candidate: the same
files and digests, the manifest signature against the pinned signer, and notes identical to
the approved notes. Standard library only, plus `git` and `gh` for `--execute`.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rc = _load("release_candidate", "tools/release-candidate/release_candidate.py")
ra = _load("release_approval", "tools/release-approval/release_approval.py")

AUTH_SCHEMA = "device-audit.release-authorization.v1"
AUTH_KEYS = {"schema", "commit", "tag", "candidate_manifest_sha256", "signer_sha256", "notes_sha256",
             "authorized_by", "statement"}
TAG = re.compile(r"^v\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?$")
REQUIRED_SECTIONS = ("Tested platforms", "Limitations", "Migration", "Rollback")
# Affirmative claims the project may not make (docs/requirements.md). Negated statements such
# as "no production claim" do not match these narrow phrases.
FORBIDDEN = ("production-ready", "production ready", "fully qualified", "patent-conformant", "patent conformant",
             "conforms to the patent", "privacy-preserving", "guarantees privacy", "predicts failures",
             "predicts device failure", "enterprise-grade")
SEP = "__"


class Refused(Exception):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def asset_name(rel: str) -> str:
    """GitHub assets are flat, so a candidate path becomes one name; the mapping is reversible."""
    if SEP in rel:
        raise Refused(f"{rel} contains {SEP!r}, which the flat asset naming reserves")
    return rel.replace("/", SEP)


def candidate_files(root: Path) -> dict[str, Path]:
    files = {}
    for p in sorted(root.rglob("*")):
        if p.is_symlink() or (p.exists() and not p.is_dir() and not p.is_file()):
            raise Refused(f"{p} is not a regular file")
        if p.is_file():
            files[p.relative_to(root).as_posix()] = p
    return files


def check_notes(text: str, commit: str, tag: str) -> None:
    if re.search(r"\bdraft\b", text, re.I):
        raise Refused("release notes still say draft")
    if commit[:12] not in text or tag not in text:
        raise Refused("release notes must name the commit (12 characters) and the tag")
    for section in REQUIRED_SECTIONS:
        m = re.search(rf"^##+ +[^\n]*{re.escape(section)}[^\n]*\n(.*?)(?=^##+ |\Z)", text, re.I | re.M | re.S)
        if not m or not m[1].strip():
            raise Refused(f"release notes lack a non-empty section on: {section.lower()}")
    low = text.lower()
    for phrase in FORBIDDEN:
        if phrase in low:
            raise Refused(f"release notes make an unsupported claim: {phrase!r}")


def check_authorization(auth: dict, candidate: Path, notes: bytes, pin: str, commit: str, tag: str,
                        developers: list[str]) -> None:
    if set(auth) != AUTH_KEYS or auth["schema"] != AUTH_SCHEMA:
        raise Refused(f"authorization must have exactly the keys {sorted(AUTH_KEYS)} and schema {AUTH_SCHEMA}")
    for field, want in (("commit", commit), ("tag", tag), ("signer_sha256", pin),
                        ("candidate_manifest_sha256", sha256_file(candidate / rc.MANIFEST)),
                        ("notes_sha256", sha256_bytes(notes))):
        if auth[field] != want:
            raise Refused(f"authorization {field} does not match this candidate ({auth[field]!r} != {want!r})")
    if sorted(auth["authorized_by"]) != sorted(developers):
        raise Refused(f"authorization must be by both required developers {developers}")
    if not str(auth["statement"]).strip():
        raise Refused("authorization needs a statement")


def tag_exists(tag: str, remote: str | None, runner) -> bool:
    if runner(["git", "tag", "--list", tag], cwd=ROOT).stdout.strip():
        return True
    if remote:
        return bool(runner(["git", "ls-remote", "--tags", remote, f"refs/tags/{tag}"], cwd=ROOT).stdout.strip())
    return False


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True)


def gates(args, runner=run, approval=None) -> tuple[dict, bytes]:
    """Evaluate every gate. Returns the parsed authorization and notes; raises Refused on the first failure."""
    pin, commit, tag = args.signer_sha256.lower(), args.commit.lower(), args.tag
    if not rc.PIN.match(pin) or not rc.COMMIT.match(commit) or not TAG.match(tag):
        raise Refused("--signer-sha256 needs 64 hex digits, --commit 40, and --tag the form vMAJOR.MINOR.PATCH")
    if (approval or ra.verdict)() != 0:
        raise Refused("REL01 approval is not recorded: release_approval.py verdict did not exit 0")
    notes = Path(args.notes).read_bytes()
    auth = json.loads(Path(args.authorization).read_text())
    record = ra.ev.read_json(ra.RECORD)
    check_authorization(auth, Path(args.candidate), notes, pin, commit, tag, record["required_developers"])
    code = rc.main(["verify", args.candidate, "--signer-sha256", pin, "--commit", commit, "--require-private"])
    if code != 0:
        raise Refused("the candidate does not verify")
    check_notes(notes.decode(), commit, tag)
    if tag_exists(tag, args.remote, runner):
        raise Refused(f"tag {tag} already exists")
    return auth, notes


def verify_published(args) -> int:
    pin, commit, tag = args.signer_sha256.lower(), args.commit.lower(), args.tag
    candidate, download = Path(args.candidate), Path(args.download)
    notes = Path(args.notes).read_bytes()
    auth = json.loads(Path(args.authorization).read_text())
    record = ra.ev.read_json(ra.RECORD)
    check_authorization(auth, candidate, notes, pin, commit, tag, record["required_developers"])
    expected = {asset_name(rel): p for rel, p in candidate_files(candidate).items()}
    got = {p.name: p for p in sorted(download.iterdir())}
    if any(not p.is_file() or p.is_symlink() for p in got.values()):
        raise Refused("the download holds something other than regular files")
    missing, extra = sorted(set(expected) - set(got)), sorted(set(got) - set(expected))
    if missing or extra:
        raise Refused(f"published assets differ from the approved candidate: missing {missing}, unexpected {extra}")
    for name, path in expected.items():
        if sha256_file(path) != sha256_file(got[name]):
            raise Refused(f"published asset {name} does not match the approved candidate digest")
    with tempfile.TemporaryDirectory() as tmp:  # the download itself must verify, signature and all
        tree = Path(tmp) / "published"
        for name, path in got.items():
            dest = tree / name.replace(SEP, "/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
        code = rc.main(["verify", str(tree), "--signer-sha256", pin, "--commit", commit, "--allow-release-tag", tag])
        if code != 0:
            raise Refused("the published download does not verify against the pinned signer")
    published = Path(args.published_notes).read_text().replace("\r\n", "\n").strip("\n")
    if published != notes.decode().replace("\r\n", "\n").strip("\n"):
        raise Refused("published notes differ from the approved notes")
    check_notes(published, commit, tag)
    print(f"ok: {len(expected)} public assets match the approved candidate; published notes match the approved notes "
          f"and name tested platforms, limitations, migration and rollback")
    return 0


def publish(args, runner=run, approval=None) -> int:
    auth, notes = gates(args, runner, approval)
    candidate = Path(args.candidate)
    files = candidate_files(candidate)
    print(f"gates pass for {args.tag} at {args.commit[:12]}: {len(files)} assets, approved notes {auth['notes_sha256'][:12]}")
    if not args.execute:
        print("dry run: nothing tagged or published. Re-run with --execute to publish.")
        return 0
    runner(["git", "tag", "-a", args.tag, args.commit, "-m", f"Release {args.tag}"], cwd=ROOT)
    runner(["git", "push", args.remote or "origin", f"refs/tags/{args.tag}"], cwd=ROOT)
    with tempfile.TemporaryDirectory() as tmp:
        flat = Path(tmp) / "assets"
        flat.mkdir()
        for rel, path in files.items():
            shutil.copyfile(path, flat / asset_name(rel))
        runner(["gh", "release", "create", args.tag, "--repo", args.repo, "--title", args.tag,
                "--notes-file", args.notes, "--verify-tag", *map(str, sorted(flat.iterdir()))])
        download = Path(tmp) / "download"
        download.mkdir()
        runner(["gh", "release", "download", args.tag, "--repo", args.repo, "--dir", str(download)])
        body = runner(["gh", "release", "view", args.tag, "--repo", args.repo, "--json", "body", "--jq", ".body"]).stdout
        (Path(tmp) / "published-notes.md").write_text(body)
        args.download, args.published_notes = str(download), str(Path(tmp) / "published-notes.md")
        try:
            verify_published(args)
        except Refused as error:
            print(f"RELEASE INCOMPLETE: {args.tag} is public but does not match the approved candidate: {error}\n"
                  "Nothing was deleted. Do not announce the release; investigate and decide with both developers.",
                  file=sys.stderr)
            return 1
    print(f"release {args.tag} published and verified")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--authorization", required=True)
        p.add_argument("--notes", required=True, help="the approved release notes")
        p.add_argument("--signer-sha256", required=True)
        p.add_argument("--commit", required=True)
        p.add_argument("--tag", required=True)

    pub = sub.add_parser("publish", help="check every gate; with --execute tag, publish and verify")
    pub.add_argument("candidate")
    common(pub)
    pub.add_argument("--repo", required=True, help="OWNER/NAME of the GitHub repository")
    pub.add_argument("--remote", default="origin")
    pub.add_argument("--execute", action="store_true")
    ver = sub.add_parser("verify-published", help="check a public download against the approved candidate")
    ver.add_argument("candidate")
    ver.add_argument("download")
    ver.add_argument("--published-notes", required=True)
    common(ver)
    args = parser.parse_args(argv)
    try:
        return publish(args) if args.command == "publish" else verify_published(args)
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    except (subprocess.CalledProcessError, FileNotFoundError, json.JSONDecodeError) as error:
        print(f"failed: {error}\n{getattr(error, 'stderr', '') or ''}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
