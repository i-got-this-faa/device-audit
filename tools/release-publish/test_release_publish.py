"""Tests for the release publication gate and published-download verifier (REL02 #69).

They build a real signed candidate (throwaway signer, real openssl), then drive
`publish` with a fake command runner so nothing is tagged, pushed or uploaded.
The live `git push` and `gh release` calls are not exercised here.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


rp = load("release_publish", HERE / "release_publish.py")
cand_tests = load("test_release_candidate_support", ROOT / "tools/release-candidate/test_release_candidate.py")
COMMIT = cand_tests.COMMIT
TAG = "v1.0.0"
NOTES = f"""# Device Audit v1.0.0 ({COMMIT[:12]})

Release {TAG}.

## Tested platforms

Windows 11 25H2 x64, one configuration.

## Limitations

No production claim; the model is excluded.

## Migration

Controller schema version 17; back up first.

## Rollback

Restore the controller from backup.
"""


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Fake:
    """Stands in for git and gh. `corrupt` changes one downloaded asset; `body` is what the release page shows."""

    def __init__(self, tag_exists=False, corrupt=False, body=NOTES):
        self.calls, self.assets, self.tag_exists, self.corrupt, self.body = [], [], tag_exists, corrupt, body

    def __call__(self, cmd, cwd=None):
        self.calls.append(cmd)
        out = ""
        if cmd[:3] == ["git", "tag", "--list"]:
            out = TAG if self.tag_exists else ""
        elif cmd[:2] == ["gh", "release"] and cmd[2] == "create":
            self.assets = [Path(p) for p in cmd[cmd.index("--verify-tag") + 1:]]
        elif cmd[:2] == ["gh", "release"] and cmd[2] == "download":
            target = Path(cmd[cmd.index("--dir") + 1])
            for a in self.assets:
                shutil.copyfile(a, target / a.name)
            if self.corrupt:
                (target / sorted(self.assets)[0].name).write_bytes(b"tampered")
        elif cmd[:2] == ["gh", "release"] and cmd[2] == "view":
            out = self.body
        return SimpleNamespace(stdout=out, stderr="")

    def mutating(self):
        return [c for c in self.calls if c[:2] in (["git", "tag"], ["git", "push"], ["gh", "release"]) and c[2:3] != ["--list"]]


class Publish(cand_tests.Candidate):
    def setUp(self):
        super().setUp()
        os.chmod(self.dir, 0o700)
        self.notes = self.tmp / "notes.md"
        self.notes.write_text(NOTES)
        self.auth_path = self.tmp / "auth.json"
        self.write_auth()
        patcher = mock.patch.object(rp.rc, "release_tags", return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_auth(self, **override):
        auth = {"schema": rp.AUTH_SCHEMA, "commit": COMMIT, "tag": TAG, "signer_sha256": self.pin,
                "candidate_manifest_sha256": sha((self.dir / rp.rc.MANIFEST).read_bytes()),
                "notes_sha256": sha(self.notes.read_bytes()), "authorized_by": ["CierCier", "jR4dh3y"],
                "statement": "authorized this candidate and these notes"}
        auth.update(override)
        self.auth_path.write_text(json.dumps(auth))

    def args(self, execute=False):
        return SimpleNamespace(candidate=str(self.dir), authorization=str(self.auth_path), notes=str(self.notes),
                               signer_sha256=self.pin, commit=COMMIT, tag=TAG, repo="o/n", remote="origin",
                               execute=execute)

    def run_publish(self, fake, execute=False, approval=lambda: 0):
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            try:
                code = rp.publish(self.args(execute), runner=fake, approval=approval)
            except rp.Refused as e:
                code = 1
                err.write(f"refused: {e}")
        return code, out.getvalue() + err.getvalue()

    def refused(self, text, **kw):
        fake = Fake(**kw.pop("fake", {}))
        code, output = self.run_publish(fake, **kw)
        self.assertEqual(code, 1, output)
        self.assertIn(text, output)
        self.assertEqual(fake.mutating(), [], "a refused publish must not tag, push or upload")

    def test_dry_run_passes_and_changes_nothing(self):
        fake = Fake()
        code, output = self.run_publish(fake)
        self.assertEqual(code, 0, output)
        self.assertIn("dry run", output)
        self.assertEqual(fake.mutating(), [])

    def test_publish_refused_without_release_approval(self):
        self.refused("approval is not recorded", approval=lambda: 1)

    def test_committed_approval_blocks_by_default(self):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(rp.Refused):
                rp.gates(self.args(), Fake())

    def test_authorization_must_bind_each_field(self):
        for field, value in (("commit", "b" * 40), ("tag", "v9.9.9"), ("signer_sha256", "0" * 64),
                             ("candidate_manifest_sha256", "0" * 64), ("notes_sha256", "0" * 64)):
            self.write_auth(**{field: value})
            self.refused("does not match this candidate")

    def test_authorization_needs_both_developers_and_statement(self):
        self.write_auth(authorized_by=["CierCier"])
        self.refused("both required developers")
        self.write_auth(statement=" ")
        self.refused("needs a statement")

    def test_authorization_rejects_unknown_fields(self):
        self.write_auth(deadline_passed=True)
        self.refused("exactly the keys")

    def test_tampered_candidate_is_refused(self):
        (self.dir / "controller/controller-linux-amd64").write_bytes(b"evil")
        self.refused("does not verify")

    def test_notes_must_be_approved_not_draft(self):
        self.notes.write_text(NOTES.replace("Release", "Draft release"))
        self.write_auth()
        self.refused("still say draft")

    def test_notes_need_every_section(self):
        for section in rp.REQUIRED_SECTIONS:
            self.notes.write_text(NOTES.replace(f"## {section}", "## Other"))
            self.write_auth()
            self.refused(section.lower())

    def test_notes_section_must_not_be_empty(self):
        self.notes.write_text(NOTES.replace("Restore the controller from backup.\n", ""))
        self.write_auth()
        self.refused("rollback")

    def test_notes_must_name_commit_and_tag(self):
        self.notes.write_text(NOTES.replace(COMMIT[:12], "x"))
        self.write_auth()
        self.refused("name the commit")

    def test_notes_unsupported_claim_is_refused(self):
        self.notes.write_text(NOTES + "\nThis release is production-ready.\n")
        self.write_auth()
        self.refused("unsupported claim")

    def test_existing_tag_is_refused(self):
        self.refused("already exists", fake={"tag_exists": True})

    def test_execute_tags_publishes_and_verifies(self):
        fake = Fake()
        code, output = self.run_publish(fake, execute=True)
        self.assertEqual(code, 0, output)
        verbs = [c[:3] for c in fake.mutating()]
        self.assertEqual(verbs, [["git", "tag", "-a"], ["git", "push", "origin"], ["gh", "release", "create"],
                                 ["gh", "release", "download"], ["gh", "release", "view"]])
        self.assertEqual(len(fake.assets), len(rp.candidate_files(self.dir)))  # every candidate file is an asset
        self.assertIn("published and verified", output)

    def test_assets_are_flat_and_reversible(self):
        names = {a.name for a in Fake().assets} or {rp.asset_name(r) for r in rp.candidate_files(self.dir)}
        self.assertTrue(all("/" not in n for n in names))
        self.assertIn("controller__controller-linux-amd64", names)

    def test_corrupted_public_asset_blocks_completion(self):
        code, output = self.run_publish(Fake(corrupt=True), execute=True)
        self.assertEqual(code, 1)
        self.assertIn("RELEASE INCOMPLETE", output)

    def test_published_notes_mismatch_blocks_completion(self):
        code, output = self.run_publish(Fake(body=NOTES + "\nExtra claim.\n"), execute=True)
        self.assertEqual(code, 1)
        self.assertIn("RELEASE INCOMPLETE", output)
        self.assertIn("published notes differ", output)

    def download(self, mutate=lambda d: None):
        d = self.tmp / "dl"
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir()
        for rel, p in rp.candidate_files(self.dir).items():
            shutil.copyfile(p, d / rp.asset_name(rel))
        mutate(d)
        body = self.tmp / "body.md"
        body.write_text(NOTES)
        a = self.args()
        a.download, a.published_notes = str(d), str(body)
        return a

    def verify_published(self, args):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            return rp.verify_published(args)

    def test_verify_published_accepts_matching_download(self):
        self.assertEqual(self.verify_published(self.download()), 0)

    def test_verify_published_refuses_missing_and_extra_assets(self):
        with self.assertRaisesRegex(rp.Refused, "missing"):
            self.verify_published(self.download(lambda d: (d / "controller__relay-linux-amd64").unlink()))
        with self.assertRaisesRegex(rp.Refused, "unexpected"):
            self.verify_published(self.download(lambda d: (d / "extra.bin").write_bytes(b"x")))

    def test_verify_published_refuses_changed_asset_and_signature(self):
        with self.assertRaisesRegex(rp.Refused, "does not match the approved candidate digest"):
            self.verify_published(self.download(lambda d: (d / "model__model-candidate.tar").write_bytes(b"x")))
        with self.assertRaisesRegex(rp.Refused, "does not match the approved candidate digest"):
            self.verify_published(self.download(lambda d: (d / "candidate-manifest.p7s").write_bytes(b"x")))

    def test_published_notes_must_state_required_sections(self):
        a = self.download()
        Path(a.published_notes).write_text(NOTES.replace("## Rollback", "## Elsewhere"))
        with self.assertRaisesRegex(rp.Refused, "published notes differ"):
            self.verify_published(a)

    def test_candidate_verify_refuses_a_tag_unless_it_is_the_allowed_one(self):
        with mock.patch.object(rp.rc, "release_tags", return_value=[TAG]):
            for extra, want in (([], 1), (["--allow-release-tag", TAG], 0), (["--allow-release-tag", "v2.0.0"], 1)):
                with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                    code = rp.rc.main(["verify", str(self.dir), "--signer-sha256", self.pin, "--commit", COMMIT, *extra])
                self.assertEqual(code, want, extra)


for _name in dir(cand_tests.Candidate):  # reuse the candidate builder only, not its inherited tests
    if _name.startswith("test_") and _name not in Publish.__dict__:
        setattr(Publish, _name, None)
del cand_tests.Candidate
if __name__ == "__main__":
    unittest.main()
