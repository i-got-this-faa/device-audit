"""Offline tests for release_audit.py: parsers, license classes and the triage verdict."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_audit as ra  # noqa: E402

GOVULN = "\n".join(json.dumps(m) for m in [
    {"config": {"scanner_name": "govulncheck", "db_last_modified": "2026-11-29T00:00:00Z"}},
    {"osv": {"id": "GO-2026-0001", "summary": "Parser overflow"}},
    {"osv": {"id": "GO-2026-0002", "summary": "Never linked"}},
    {"finding": {"osv": "GO-2026-0001", "fixed_version": "v1.2.4",
                 "trace": [{"module": "example.com/lib", "version": "v1.2.3", "package": "example.com/lib/p", "function": "Parse"}]}},
    {"finding": {"osv": "GO-2026-0002", "trace": [{"module": "example.com/other", "version": "v0.1.0"}]}},
])


class ParserTests(unittest.TestCase):
    def test_govulncheck_keeps_only_linked_symbols_and_records_the_fix(self):
        found, stamp = ra.parse_govulncheck(GOVULN, "controller-linux")
        self.assertEqual(stamp, "2026-11-29T00:00:00Z")
        self.assertEqual([f["id"] for f in found], ["vuln:go:GO-2026-0001:example.com/lib"])
        self.assertEqual(found[0]["version"], "v1.2.3")
        self.assertIn("fixed in v1.2.4", found[0]["detail"])

    def test_merge_joins_the_binaries_that_link_one_advisory(self):
        a, _ = ra.parse_govulncheck(GOVULN, "controller-linux")
        b, _ = ra.parse_govulncheck(GOVULN, "relay-linux")
        merged = ra.merge_findings(a + b)
        self.assertEqual(len(merged), 1)
        self.assertIn("relay-linux", merged[0]["detail"])

    def test_npm_audit_names_each_advisory(self):
        report = json.dumps({"vulnerabilities": {"left-pad": {"severity": "high", "range": "<1.3.1", "via": [
            {"source": 1, "title": "ReDoS", "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"}, "transitive"]}}})
        found = ra.parse_npm_audit(report)
        self.assertEqual([f["id"] for f in found], ["vuln:npm:GHSA-aaaa-bbbb-cccc:left-pad"])
        self.assertEqual(found[0]["version"], "<1.3.1")
        self.assertEqual(ra.parse_npm_audit(json.dumps({"vulnerabilities": {}})), [])
        with self.assertRaises(ra.AuditError):
            ra.parse_npm_audit(json.dumps({"error": {"code": "ENOTFOUND"}}))

    def test_pip_audit_names_fixed_versions(self):
        report = json.dumps({"dependencies": [
            {"name": "numpy", "version": "2.5.5", "vulns": [{"id": "PYSEC-1", "fix_versions": ["2.5.6"], "description": "bad"}]},
            {"name": "six", "version": "1.17.0", "vulns": []}]})
        found = ra.parse_pip_audit(report, "models/evaluation/requirements.txt")
        self.assertEqual([f["id"] for f in found], ["vuln:python:PYSEC-1:numpy"])
        self.assertIn("2.5.6", found[0]["detail"])


class LicenseTests(unittest.TestCase):
    def test_classes(self):
        mit = "Permission is hereby granted, free of charge, to any person obtaining a copy"
        bsd2 = "Redistribution and use in source and binary forms, with or without modification, are permitted"
        self.assertEqual(ra.classify_license(mit), "MIT")
        self.assertEqual(ra.classify_license(bsd2), "BSD-2-Clause")
        self.assertEqual(ra.classify_license(bsd2 + " Neither the name of X may be used"), "BSD-3-Clause")
        self.assertEqual(ra.classify_license("Apache License\n Version 2.0, January 2004"), "Apache-2.0")
        self.assertEqual(ra.classify_license("GNU General Public License version 3"), "GPL")
        self.assertEqual(ra.classify_license("Mozilla Public License Version 2.0"), "MPL-2.0")
        self.assertEqual(ra.classify_license("all rights reserved"), "UNKNOWN")

    def test_module_license_ignores_source_files_and_flags_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(ra.module_license(root), ("NONE", []))
            (root / "license_test.go").write_text("package x")
            (root / "LICENSE").write_text("Permission is hereby granted, free of charge")
            self.assertEqual(ra.module_license(root), ("MIT", ["LICENSE"]))

    def test_only_permissive_licenses_are_allowed(self):
        self.assertTrue({"GPL", "LGPL", "AGPL", "MPL-2.0", "UNKNOWN", "NONE"}.isdisjoint(ra.ALLOWED_LICENSES))

    def test_pypi_license_reads_expression_or_classifier(self):
        reply = lambda info: (lambda url: json.dumps({"info": info}).encode())  # noqa: E731
        self.assertEqual(ra.pypi_license("n", "1", reply({"license_expression": "BSD-3-Clause"})), "BSD-3-Clause")
        self.assertEqual(ra.pypi_license("n", "1", reply({"classifiers": ["License :: OSI Approved :: MIT License"]})), "MIT")
        self.assertEqual(ra.pypi_license("n", "1", reply({"license": "proprietary"})), "UNKNOWN")
        with self.assertRaises(ra.AuditError):
            ra.pypi_license("n", "1", lambda url: b"not json")

    def test_requirements_must_be_exact_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.txt"
            path.write_text("# c\nnumpy==2.5.5\n-r other.txt\n")
            self.assertEqual(ra.parse_requirements(path), [("numpy", "2.5.5")])
            path.write_text("numpy>=2\n")
            with self.assertRaises(ra.AuditError):
                ra.parse_requirements(path)


class TriageTests(unittest.TestCase):
    def write(self, entries):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump({"entries": entries}, handle)
        handle.close()
        return handle.name

    def test_entries_need_a_known_disposition_reason_and_affected_version(self):
        for bad in ([{"id": "x", "disposition": "later", "reason": "r"}],
                    [{"id": "x", "disposition": "accepted"}],
                    [{"id": "vuln:go:GO-1:m", "disposition": "accepted", "reason": "r"}],
                    [{"id": "x", "disposition": "fixture", "reason": "r"}] * 2):
            with self.assertRaises(ra.AuditError, msg=bad):
                ra.load_triage(self.write(bad))
        _, ok = ra.load_triage(self.write([{"id": "vuln:go:GO-1:m", "disposition": "accepted", "reason": "r", "affected": "m v1"}]))
        self.assertIn("vuln:go:GO-1:m", ok)

    def test_checked_in_triage_is_well_formed(self):
        data, entries = ra.load_triage()
        self.assertTrue(entries)
        for literal in data["fixture_literals"]:
            self.assertTrue(literal["literal"] and literal["reason"])

    def test_verdict_lists_untriaged_blocking_and_stale(self):
        found = [ra.Finding(id="secret:r:a"), ra.Finding(id="secret:r:b"), ra.Finding(id="secret:r:c")]
        entries = {"secret:r:a": {"disposition": "fixture"}, "secret:r:b": {"disposition": "release_blocking"},
                   "secret:r:gone": {"disposition": "fixture"}, "vuln:go:GO-9:m": {"disposition": "accepted"}}
        verdict = ra.evaluate(found, entries, ["secrets"])
        self.assertEqual([f["id"] for f in verdict["untriaged"]], ["secret:r:c"])
        self.assertEqual([f["id"] for f in verdict["release_blocking"]], ["secret:r:b"])
        self.assertEqual(verdict["stale"], ["secret:r:gone"])
        self.assertEqual(verdict["stale_vulnerability_entries"], ["vuln:go:GO-9:m"])


class ArtifactTests(unittest.TestCase):
    def test_private_key_blocks_and_fixture_literals_are_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            clean, key, literal = out / "clean.bin", out / "key.bin", out / "lit.bin"
            clean.write_bytes(b"\x00hello")
            key.write_bytes(b"\x00-----BEGIN PRIVATE KEY-----\nabc")
            literal.write_bytes(b"x postgres:postgres@host y")
            found = ra.audit_artifacts({"clean": clean, "key": key, "lit": literal}, out / "reports", ["postgres:postgres"])
        self.assertEqual(sorted(f["id"] for f in found),
                         ["artifact:fixture-literal:lit", "artifact:private-key-block:key"])


class InputTests(unittest.TestCase):
    def test_repository_contract_and_frontend_inputs_are_clean(self):
        facts, findings = ra.audit_contracts()
        self.assertEqual(findings, [])
        self.assertRegex(facts["solc_version"], r"^\d+\.\d+\.\d+$")
        self.assertEqual(ra.audit_frontend_inputs(), [])
        self.assertEqual(ra.audit_lab_pins(), [])


if __name__ == "__main__":
    unittest.main()
