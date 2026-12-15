package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type verifyFixture struct {
	manifest   contracts.AuditManifestV1
	commitment contracts.AuditCommitmentV1
	key        ed25519.PublicKey
	evidence   map[string]Evidence
	now        time.Time
}

func predictionBytes(t *testing.T, device, model string) []byte {
	t.Helper()
	probability, horizon := 0.4, uint32(168)
	data, err := json.Marshal(contracts.PredictionV2{SchemaVersion: contracts.PredictionV2Version, DeviceID: device,
		Model:       &contracts.ModelReferenceV2{Version: model, SHA256: strings.Repeat("a", 64)},
		Evidence:    &contracts.EvidenceV2{Digest: strings.Repeat("b", 64), TelemetrySchemaVersion: contracts.TelemetryV2Version},
		GeneratedAt: time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2026, 11, 28, 13, 0, 0, 0, time.UTC),
		Health:    contracts.HealthV2{Status: "healthy", Probability: &probability, ProbabilityUnit: "probability", HorizonHours: &horizon},
		Forecasts: []contracts.FaultForecastV2{}}) //nolint
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func newVerifyFixture(t *testing.T) verifyFixture {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	created := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	content := predictionBytes(t, "device:one", "model.v1")
	sum := sha256.Sum256(content)
	spec := ManifestSpec{DeploymentID: "deployment:audit", ManifestID: "manifest:v", CommitmentID: strings.Repeat("a1", 32), BlindingNonce: strings.Repeat("b2", 32),
		PolicyVersion: contracts.AuditManifestPolicyV1, CreatedAt: created, ExpiresAt: created.Add(7 * 24 * time.Hour),
		Evidence: []contracts.AuditEvidenceReferenceV1{{ReferenceID: "evidence:prediction:1", SchemaVersion: contracts.PredictionV2Version,
			SHA256: hex.EncodeToString(sum[:]), SizeBytes: uint32(len(content)), ExpiresAt: created.Add(30 * 24 * time.Hour).Format(time.RFC3339)}}}
	manifest, commitment, err := BuildManifest(spec, key)
	if err != nil {
		t.Fatal(err)
	}
	return verifyFixture{manifest: manifest, commitment: commitment, key: key.Public().(ed25519.PublicKey), now: created.Add(time.Hour),
		evidence: map[string]Evidence{"evidence:prediction:1": {Found: true, SchemaVersion: contracts.PredictionV2Version, RetentionEndsAt: created.Add(30 * 24 * time.Hour), Content: content}}}
}

func (f verifyFixture) input() VerifyInput {
	evidence := map[string]Evidence{}
	for id, e := range f.evidence {
		evidence[id] = e
	}
	manifest := f.manifest
	manifest.Evidence = append([]contracts.AuditEvidenceReferenceV1(nil), f.manifest.Evidence...)
	return VerifyInput{Manifest: &manifest, Commitment: f.commitment, AuditKey: f.key, Now: f.now, Evidence: evidence}
}

func TestVerifyManifestReportsDistinctOutcomesAndIntegrityOnly(t *testing.T) {
	f := newVerifyFixture(t)
	reference := "evidence:prediction:1"
	run := func(name string, input VerifyInput, wantStatus string, wantReference contracts.AuditReferenceStatusV1) contracts.AuditManifestVerificationV1 {
		t.Helper()
		report, err := VerifyManifest(input)
		if err != nil || report.EvidenceStatus != wantStatus || report.AnchorState != "unverified" ||
			report.Scope != contracts.AuditVerificationScopeV1 || report.Truthfulness != contracts.AuditTruthfulnessV1 {
			t.Fatalf("%s: %+v err=%v", name, report, err)
		}
		if wantReference != "" && (len(report.References) != 1 || report.References[0].Status != wantReference) {
			t.Fatalf("%s: references %+v want %s", name, report.References, wantReference)
		}
		return report
	}

	report := run("intact", f.input(), "verified", contracts.AuditReferenceVerified)
	if report.References[0].Reason != "digest_and_shape_only" {
		t.Fatalf("a record with no device signature claimed one: %+v", report.References[0])
	}

	edited := f.input()
	changed := append([]byte(nil), f.evidence[reference].Content...)
	changed[len(changed)-2] ^= 1
	e := edited.Evidence[reference]
	e.Content = changed
	edited.Evidence[reference] = e
	run("edited", edited, "digest_mismatch", contracts.AuditReferenceEdited)

	missing := f.input()
	delete(missing.Evidence, reference)
	run("missing", missing, "evidence_missing", contracts.AuditReferenceMissing)
	notFound := f.input()
	notFound.Evidence[reference] = Evidence{}
	run("not found", notFound, "evidence_missing", contracts.AuditReferenceMissing)

	expired := f.input()
	e = expired.Evidence[reference]
	e.RetentionEndsAt = f.now.Add(-time.Second)
	expired.Evidence[reference] = e
	run("retention ended", expired, "evidence_expired", contracts.AuditReferenceExpired)

	wrongSchema := f.input()
	e = wrongSchema.Evidence[reference]
	e.SchemaVersion = contracts.LifecycleV2Version
	wrongSchema.Evidence[reference] = e
	run("stored schema", wrongSchema, "digest_mismatch", contracts.AuditReferenceWrongVersion)

	// A record of another model version than the one signed over is a version error.
	model, sha := "model.v2", strings.Repeat("a", 64)
	wrongModel := f.input()
	wrongModel.Bindings = map[string]Binding{reference: {ModelVersion: &model, ModelSHA256: &sha}}
	run("model version", wrongModel, "digest_mismatch", contracts.AuditReferenceWrongVersion)
	model = "model.v1"
	wrongModel.Bindings = map[string]Binding{reference: {ModelVersion: &model, ModelSHA256: &sha}}
	run("bound model", wrongModel, "verified", contracts.AuditReferenceVerified)

	// A record that is not valid JSON of its schema is malformed, not edited.
	garbage := f.input()
	notJSON := []byte("not json at all")
	sum := sha256.Sum256(notJSON)
	garbage.Manifest.Evidence[0].SHA256 = hex.EncodeToString(sum[:])
	garbage.Manifest.Evidence[0].SizeBytes = uint32(len(notJSON))
	e = garbage.Evidence[reference]
	e.Content = notJSON
	garbage.Evidence[reference] = e
	// Re-sign so that only the evidence, not the manifest, is at fault.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	signing, _ := garbage.Manifest.SigningBytes()
	garbage.Manifest.Signature = hex.EncodeToString(ed25519.Sign(key, signing))
	garbage.Commitment, _ = garbage.Manifest.Commitment()
	run("malformed", garbage, "digest_mismatch", contracts.AuditReferenceMalformed)

	// Manifest-level failures come first and examine no reference.
	other := f.input()
	other.AuditKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{10}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if r := run("other key", other, "invalid_signature", ""); len(r.References) != 0 {
		t.Fatalf("references examined for an unauthenticated manifest: %+v", r.References)
	}
	wrongCommitment := f.input()
	wrongCommitment.Commitment.CommitmentSHA256 = strings.Repeat("0", 64)
	run("commitment", wrongCommitment, "digest_mismatch", "")
	late := f.input()
	late.Now = f.now.Add(8 * 24 * time.Hour)
	run("manifest expired", late, "evidence_expired", "")
	absent := f.input()
	absent.Manifest = nil
	run("no manifest", absent, "evidence_missing", "")
	early := f.input()
	early.Now = f.now.Add(-2 * time.Hour)
	if _, err := VerifyManifest(early); err == nil {
		t.Fatal("a manifest from the future was verified")
	}
	if _, err := VerifyManifest(VerifyInput{}); err == nil {
		t.Fatal("verified without a clock")
	}

	// Cross-deployment manifest and cross-device indirect reference isolation.
	wrongDeploy := f.input()
	wrongDeploy.ExpectedDeploymentID = "deployment:other"
	if _, err := VerifyManifest(wrongDeploy); err == nil {
		t.Fatal("expected wrong deployment scope manifest to be rejected")
	}
	wrongBoundDevice := f.input()
	wrongBoundDevice.Bindings = map[string]Binding{reference: {DeviceID: "device:other"}}
	if r := run("cross-device prediction binding", wrongBoundDevice, "digest_mismatch", contracts.AuditReferenceMalformed); r.References[0].Reason != "device_mismatch" {
		t.Fatalf("expected device_mismatch reason, got %+v", r.References[0])
	}
}

// SEC10 #132: purged evidence is reported expired, never verified, and a
// tombstone never proves the contents it replaced.
func TestVerifyManifestReportsTombstonedEvidenceAsExpiredNeverVerified(t *testing.T) {
	f := newVerifyFixture(t)
	reference := "evidence:prediction:1"
	signed := f.manifest.Evidence[0].SHA256
	check := func(name string, tombstone *Tombstone, want contracts.AuditReferenceStatusV1, wantReason string) {
		t.Helper()
		input := f.input()
		input.Evidence[reference] = Evidence{Tombstone: tombstone}
		report, err := VerifyManifest(input)
		if err != nil || len(report.References) != 1 {
			t.Fatalf("%s: %+v err=%v", name, report, err)
		}
		if got := report.References[0]; got.Status != want || got.Reason != wantReason || report.EvidenceStatus == "verified" {
			t.Fatalf("%s: %+v overall=%s", name, got, report.EvidenceStatus)
		}
	}
	check("tombstone of the signed digest", &Tombstone{RecordedSHA256: signed}, contracts.AuditReferenceExpired, "tombstoned_after_retention")
	check("tombstone of another digest", &Tombstone{RecordedSHA256: strings.Repeat("0", 64)}, contracts.AuditReferenceMissing, "tombstone_digest_differs")
	check("no tombstone", nil, contracts.AuditReferenceMissing, "no_record")
}

func astTypedStringConsts(t *testing.T, path, typeName string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := map[string]bool{}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			id, ok := vs.Type.(*ast.Ident)
			if !ok || id.Name != typeName {
				continue
			}
			for i := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					val, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatalf("unquote %s: %v", lit.Value, err)
					}
					out[val] = true
				}
			}
		}
	}
	if len(out) == 0 {
		t.Fatalf("no %s constants found in %s", typeName, path)
	}
	return out
}

func parseTSStringMap(t *testing.T, src, name string) map[string]string {
	t.Helper()
	marker := "const " + name + ":"
	start := strings.Index(src, marker)
	if start < 0 {
		t.Fatalf("map %s not found", name)
	}
	body := src[start:]
	end := strings.Index(body, "};")
	if end < 0 {
		t.Fatalf("map %s unterminated", name)
	}
	entryRe := regexp.MustCompile(`(?m)^\s*([a-z0-9_]+)\s*:\s*"([^"]+)"`)
	out := map[string]string{}
	for _, m := range entryRe.FindAllStringSubmatch(body[:end], -1) {
		out[m[1]] = strings.TrimSpace(m[2])
	}
	return out
}

// TestAuditVerdictsAndEvidenceStatusesHaveFixes derives every non-verified
// receipt verdict, manifest evidence status, and reference status from source
// and asserts reports-view.tsx provides a remediation step for each one.
func TestAuditVerdictsAndEvidenceStatusesHaveFixes(t *testing.T) {
	verdicts := astTypedStringConsts(t, filepath.Join("..", "contracts", "audit_receipt_verification_v1.go"), "AuditReceiptVerdictV1")
	delete(verdicts, string(contracts.AuditReceiptVerified))

	refStatuses := astTypedStringConsts(t, filepath.Join("..", "contracts", "audit_manifest_verification_v1.go"), "AuditReferenceStatusV1")
	delete(refStatuses, string(contracts.AuditReferenceVerified))

	fset := token.NewFileSet()
	verifyFile, err := parser.ParseFile(fset, "verify.go", nil, 0)
	if err != nil {
		t.Fatalf("parse verify.go: %v", err)
	}
	evidenceStatuses := map[string]bool{}
	ast.Inspect(verifyFile, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		sel, ok := as.Lhs[0].(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "EvidenceStatus" {
			return true
		}
		if lit, ok := as.Rhs[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			val, err := strconv.Unquote(lit.Value)
			if err == nil && val != "" && val != "verified" {
				evidenceStatuses[val] = true
			}
		}
		return true
	})
	if len(evidenceStatuses) == 0 {
		t.Fatal("no non-verified EvidenceStatus assignments found in verify.go")
	}
	allEvidence := map[string]bool{}
	for k := range evidenceStatuses {
		allEvidence[k] = true
	}
	for k := range refStatuses {
		allEvidence[k] = true
	}

	reportsPath := filepath.Join("..", "..", "apps", "web-console", "dashboard", "src", "components", "views", "reports-view.tsx")
	raw, err := os.ReadFile(reportsPath)
	if err != nil {
		t.Fatalf("read %s: %v", reportsPath, err)
	}
	reports := string(raw)
	forbidden := regexp.MustCompile(`(?i)private|signing_key|-----BEGIN`)

	check := func(name string, want map[string]bool) {
		t.Helper()
		got := parseTSStringMap(t, reports, name)
		var missing, dead []string
		for k := range want {
			if got[k] == "" {
				missing = append(missing, k)
			} else if forbidden.MatchString(got[k]) {
				t.Errorf("%s[%q] contains forbidden secret-like token: %q", name, k, got[k])
			}
		}
		for k := range got {
			if !want[k] {
				dead = append(dead, k)
			}
		}
		sort.Strings(missing)
		sort.Strings(dead)
		if len(missing) > 0 {
			t.Errorf("reports-view.tsx %s missing remediation for: %v", name, missing)
		}
		if len(dead) > 0 {
			t.Errorf("reports-view.tsx %s has dead entries: %v", name, dead)
		}
	}

	check("verdictFixes", verdicts)
	check("evidenceFixes", allEvidence)
}
