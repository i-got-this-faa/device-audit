"""Tests for the release candidate assembler and verifier (REL04 #149).

They build a small candidate by hand, with a real throwaway signer and real
`openssl` signatures, then check that `verify` accepts it and refuses each kind
of tampering. They do not run the Go builds that `assemble` performs; that path
is covered by the recorded run in docs/validation/release-candidate-149.md.
"""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("release_candidate", HERE / "release_candidate.py")
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)

COMMIT = "a" * 40


class Candidate(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cert, self.key = rc.ephemeral_signer(self.tmp)
        self.pin = rc.cert_pin(self.cert)
        self.dir = self.tmp / "candidate"
        self.build(self.dir)

    def build(self, out, **override):
        out.mkdir()
        for d in ("controller", "endpoint", "model", "contracts"):
            (out / d).mkdir()
        files = {
            "controller/controller-linux-amd64": b"controller",
            "controller/relay-linux-amd64": b"relay",
            "model/model-candidate.tar": b"model",
            "contracts/chain-contracts.tar": b"chain",
            "contracts/wire-contracts.tar": b"wire",
        }
        with zipfile.ZipFile(out / "endpoint/device-audit-windows-amd64.zip", "w") as z:
            for n in ("endpoint-agent.exe", "Install-EndpointService.ps1", "Uninstall-EndpointService.ps1"):
                z.writestr(n, n)
        archive = out / "endpoint/device-audit-windows-amd64.zip"
        (out / "endpoint/provenance.json").write_text(json.dumps(
            {"archive_sha256": rc.sha256(archive), "source_commit": override.get("prov_commit", COMMIT)}))
        rc.cms_sign(out / "endpoint/provenance.json", self.cert, self.key, out / "endpoint/provenance.p7s")
        for name, data in files.items():
            (out / name).write_bytes(data)
        artifacts = [rc.artifact(out / n, out, "x") for n in
                     sorted(list(files) + ["endpoint/" + f for f in rc.ENDPOINT_FILES])]
        install = rc.install_text(artifacts, COMMIT)
        (out / rc.INSTALL).write_text(override.get("install", install))
        (out / rc.NOTES).write_text("draft")
        manifest = {"schema_version": rc.SCHEMA, "source_commit": COMMIT, "published": False, "release_tag": None,
                    "release_authorized": False, "signer_sha256": self.pin, "open_gates": ["x"],
                    "artifacts": artifacts,
                    "documents": {n: rc.sha256(out / n) for n in (rc.INSTALL, rc.NOTES)}}
        manifest.update(override.get("manifest", {}))
        (out / rc.MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True))
        shutil.copy2(self.cert, out / rc.SIGNER_CERT)
        rc.cms_sign(out / rc.MANIFEST, self.cert, self.key, out / rc.SIGNATURE)

    def verify(self, directory=None, pin=None, commit=COMMIT, private=False):
        argv = ["verify", str(directory or self.dir), "--signer-sha256", pin or self.pin, "--commit", commit]
        if private:
            argv.append("--require-private")
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out), \
                mock.patch.object(rc, "release_tags", return_value=[]):
            code = rc.main(argv)
        return code, out.getvalue() + err.getvalue()

    def assertRefused(self, text, **kw):
        code, output = self.verify(**kw)
        self.assertEqual(code, 1, output)
        self.assertIn(text, output)

    def test_valid_candidate_verifies(self):
        code, output = self.verify()
        self.assertEqual(code, 0, output)
        self.assertIn("not a release approval", output)

    def test_verifies_from_a_copy_not_in_place(self):
        code, _ = self.verify()
        self.assertEqual(code, 0)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir() if p.is_file()),
                         sorted([rc.INSTALL, rc.NOTES, rc.MANIFEST, rc.SIGNATURE, rc.SIGNER_CERT]))

    def test_tampered_artifact_is_refused(self):
        (self.dir / "controller/controller-linux-amd64").write_bytes(b"evil")
        self.assertRefused("signed size and digest")

    def test_same_size_tamper_is_refused(self):
        (self.dir / "controller/controller-linux-amd64").write_bytes(b"controllex")
        self.assertRefused("signed size and digest")

    def test_tampered_manifest_fails_signature(self):
        path = self.dir / rc.MANIFEST
        path.write_text(path.read_text().replace('"published": false', '"published": true'))
        self.assertRefused("does not verify")

    def test_wrong_pin_is_refused(self):
        self.assertRefused("pinned SHA-256", pin="0" * 64)

    def test_signature_from_another_key_is_refused(self):
        other = self.tmp / "other"
        other.mkdir()
        cert, key = rc.ephemeral_signer(other)
        rc.cms_sign(self.dir / rc.MANIFEST, cert, key, self.dir / rc.SIGNATURE)
        self.assertRefused("does not verify")

    def test_wrong_commit_is_refused(self):
        self.assertRefused("expected commit", commit="b" * 40)

    def test_unlisted_file_is_refused(self):
        (self.dir / "controller/extra").write_bytes(b"x")
        self.assertRefused("unlisted files")

    def test_missing_artifact_is_refused(self):
        (self.dir / "model/model-candidate.tar").unlink()
        self.assertRefused("is missing")

    def test_symlink_is_refused(self):
        (self.dir / "controller/link").symlink_to("/etc/passwd")
        self.assertRefused("symbolic link")

    def test_manifest_claiming_publication_is_refused(self):
        self.build(self.tmp / "pub", manifest={"published": True})
        self.assertRefused("never records", directory=self.tmp / "pub")

    def test_manifest_claiming_authorization_is_refused(self):
        self.build(self.tmp / "auth", manifest={"release_authorized": True})
        self.assertRefused("never records", directory=self.tmp / "auth")

    def test_release_tag_at_commit_is_refused(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out), \
                mock.patch.object(rc, "release_tags", return_value=["v1.0.0"]):
            code = rc.main(["verify", str(self.dir), "--signer-sha256", self.pin, "--commit", COMMIT])
        self.assertEqual(code, 1)
        self.assertIn("release tag", err.getvalue())

    def test_provenance_for_another_commit_is_refused(self):
        self.build(self.tmp / "prov", prov_commit="c" * 40)
        self.assertRefused("different commit", directory=self.tmp / "prov")

    def test_endpoint_archive_swap_is_refused(self):
        self.build(self.tmp / "swap")
        d = self.tmp / "swap"
        with zipfile.ZipFile(d / "endpoint/device-audit-windows-amd64.zip", "a") as z:
            z.writestr("evil.exe", "x")
        self.assertRefused("signed size and digest", directory=d)

    def test_install_instructions_naming_missing_file_are_refused(self):
        text = rc.install_text([], COMMIT) + "\nRun `controller/ghost`.\n"
        self.build(self.tmp / "ghost", install=text)
        self.assertRefused("not a manifest artifact", directory=self.tmp / "ghost")

    def test_install_instructions_without_commit_are_refused(self):
        self.build(self.tmp / "nocommit", install="`controller/controller-linux-amd64` `controller/relay-linux-amd64`")
        self.assertRefused("does not name the candidate commit", directory=self.tmp / "nocommit")

    def test_expired_signer_is_refused(self):
        with mock.patch.object(rc, "cert_valid_now", side_effect=rc.Refused("the release signer certificate is not valid now")):
            self.assertRefused("not valid now")

    def test_bad_arguments_exit_2(self):
        self.assertEqual(self.verify(pin="zz")[0], 2)
        self.assertEqual(self.verify(commit="abc")[0], 2)

    def test_stage_is_private_and_verifies(self):
        target = self.tmp / "staging"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rc.main(["stage", str(self.dir), "--to", str(target)]), 0)
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.verify(directory=target, private=True)[0], 0)

    def test_open_staging_is_refused_when_private_required(self):
        os.chmod(self.dir, 0o755)
        self.assertRefused("staging must be private", private=True)

    def test_stage_refuses_existing_target(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(rc.main(["stage", str(self.dir), "--to", str(self.tmp)]), 1)

    def test_assemble_requires_a_signer_and_a_new_directory(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(rc.main(["assemble", "--revision", "HEAD", "--out", str(self.tmp / "n")]), 1)
            self.assertEqual(rc.main(["assemble", "--revision", "HEAD", "--out", str(self.dir), "--rehearsal"]), 1)
            self.assertEqual(rc.main(["assemble", "--revision", "HEAD", "--out", str(self.tmp / "m"),
                                      "--rehearsal", "--signer-cert", str(self.cert), "--signer-key", str(self.key)]), 1)
            self.assertEqual(rc.main(["assemble", "--revision", "HEAD", "--out", str(self.tmp / "k"),
                                      "--signer-cert", str(self.cert)]), 1)

    def test_assemble_refuses_a_tagged_commit(self):
        with contextlib.redirect_stderr(io.StringIO()) as err, \
                mock.patch.object(rc, "release_tags", return_value=["v1"]):
            code = rc.main(["assemble", "--revision", "HEAD", "--out", str(self.tmp / "t"), "--rehearsal"])
        self.assertEqual(code, 1)
        self.assertIn("release tag", err.getvalue())

    def test_tool_never_contacts_a_network_or_publishes(self):
        source = (HERE / "release_candidate.py").read_text()
        for word in ("urllib", "requests", "socket", "http.client", "git push", '"push"', "gh release", '"tag",'):
            self.assertNotIn(word, source.replace("tag\", \"--points-at", ""))


if __name__ == "__main__":
    unittest.main()
