package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var doctorNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

// writeCertificate writes a self-signed certificate for names that is valid
// from notBefore to notAfter, and returns the certificate and key paths.
func writeCertificate(t *testing.T, dir string, names []string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "controller.crt"), filepath.Join(dir, "controller.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func writeEd25519Key(t *testing.T, path string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func doctorReport(t *testing.T, cfg doctorConfig) (string, error) {
	t.Helper()
	if cfg.transport == "" {
		cfg.transport = "loopback" // the --transport default
	}
	var out bytes.Buffer
	err := runDoctor(context.Background(), cfg, doctorNow, &out)
	return out.String(), err
}

func TestDoctorTLSNamesTheFix(t *testing.T) {
	origin := "https://audit.example.org"
	for _, tc := range []struct {
		name      string
		names     []string
		notBefore time.Time
		notAfter  time.Time
		want      string
	}{
		{"wrong host", []string{"other.example.org"}, doctorNow.AddDate(0, -1, 0), doctorNow.AddDate(1, 0, 0), "include audit.example.org"},
		{"expired", []string{"audit.example.org"}, doctorNow.AddDate(-1, 0, 0), doctorNow.AddDate(0, 0, -1), "expired on 2026-12-14"},
		{"expiring", []string{"audit.example.org"}, doctorNow.AddDate(0, -1, 0), doctorNow.AddDate(0, 0, 10), "renew it now"},
		{"future", []string{"audit.example.org"}, doctorNow.AddDate(0, 0, 2), doctorNow.AddDate(1, 0, 0), "check this host's clock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := writeCertificate(t, t.TempDir(), tc.names, tc.notBefore, tc.notAfter)
			out, err := doctorReport(t, doctorConfig{tlsCertFile: cert, tlsKeyFile: key, auth: authFlags{publicOrigin: origin}, databaseURL: ""})
			if err == nil {
				t.Fatal("doctor passed a broken certificate")
			}
			if !strings.Contains(out, "FIX  TLS certificate") || !strings.Contains(out, tc.want) {
				t.Fatalf("report does not name the fix %q:\n%s", tc.want, out)
			}
		})
	}
}

func TestDoctorAcceptsAValidCertificate(t *testing.T) {
	cert, key := writeCertificate(t, t.TempDir(), []string{"audit.example.org"}, doctorNow.AddDate(0, -1, 0), doctorNow.AddDate(1, 0, 0))
	out, err := doctorReport(t, doctorConfig{tlsCertFile: cert, tlsKeyFile: key})
	if err != nil || !strings.Contains(out, "ok   TLS certificate: valid until 2027-12-15") || !strings.Contains(out, "configuration ready") {
		t.Fatalf("valid certificate: %v\n%s", err, out)
	}
}

func TestDoctorReportsEveryProblemAtOnce(t *testing.T) {
	dir := t.TempDir()
	shared := filepath.Join(dir, "shared.key")
	writeEd25519Key(t, shared)
	cert, key := writeCertificate(t, dir, []string{"audit.example.org"}, doctorNow.AddDate(0, -1, 0), doctorNow.AddDate(1, 0, 0))
	password := "s3cret-db-password"
	out, err := doctorReport(t, doctorConfig{
		deploymentID: "prod", transport: "mesh", tlsCertFile: cert, tlsKeyFile: key,
		databaseURL:  "postgres://device_audit:" + password + "@127.0.0.1:1/device_audit?sslmode=disable&connect_timeout=1",
		auditKeyFile: shared, diagnosticKey: shared, journalDir: filepath.Join(dir, "missing-journal"),
		auth: authFlags{publicOrigin: "https://audit.example.org", clientID: "id", redirectURL: "https://audit.example.org/callback"},
	})
	if err == nil {
		t.Fatal("doctor passed a broken configuration")
	}
	for _, want := range []string{
		"FIX  Database: cannot connect",
		"missing DEVICE_AUDIT_GITHUB_CLIENT_SECRET, DEVICE_AUDIT_GITHUB_ORG, DEVICE_AUDIT_GITHUB_ADMIN_TEAM",
		"callback https://audit.example.org/auth/callback",
		"DEVICE_AUDIT_GITHUB_REDIRECT_URL=https://audit.example.org/auth/callback",
		"FIX  Acknowledgement key: not configured",
		"FIX  Diagnostic signing key: reuses the audit signing key",
		"FIX  Mesh identity: no --mesh-state-dir",
		"FIX  Revocation journal: directory missing",
		"FIX  Relay region: no --derp-region-file",
		"ok   TLS certificate",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(out, password) || strings.Contains(err.Error(), password) {
		t.Fatal("report printed the database password")
	}
	if !strings.Contains(err.Error(), "8 configuration problem(s)") {
		t.Fatalf("summary: %v\n%s", err, out)
	}
}

func TestDoctorRejectsPlainHTTPOrigin(t *testing.T) {
	out, err := doctorReport(t, doctorConfig{deploymentID: "prod", auth: authFlags{publicOrigin: "http://audit.example.org"}})
	if err == nil || !strings.Contains(out, "FIX  Public origin: must use https") {
		t.Fatalf("plain HTTP origin: %v\n%s", err, out)
	}
}

func TestRunCheckConfigNeverListens(t *testing.T) {
	address := freeAddress(t)
	err := run(context.Background(), []string{"--check-config", "--listen", address, "--deployment-id", "prod"}, environment{})
	if err == nil || !strings.Contains(err.Error(), "configuration problem(s)") {
		t.Fatalf("check-config: %v", err)
	}
}

// Each of these once printed "configuration ready" and then failed at start.
func TestDoctorCatchesWhatStartupRejects(t *testing.T) {
	dir := t.TempDir()
	region := filepath.Join(dir, "derp-region.json")
	if err := os.WriteFile(region, []byte(`{"RegionID":`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEVICE_AUDIT_PART_PRICES_ENABLED", "true")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_PROVIDER", "ebay")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_API_KEY", "only-an-id")
	out, err := doctorReport(t, doctorConfig{transport: "mseh", regionFile: region,
		databaseURL: "postgres://device_audit:pw@127.0.0.1:1/device_audit?sslmode=disable&connect_timeout=1"})
	if err == nil {
		t.Fatalf("doctor passed:\n%s", out)
	}
	for _, want := range []string{
		`FIX  Transport: unknown transport "mseh"`,
		"FIX  Database: cannot connect",
		"FIX  Relay region:",
		"FIX  Part prices: the ebay provider key must be the application keyset as client_id:client_secret",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "only-an-id") {
		t.Fatal("report printed the provider key")
	}
}

func TestDoctorRejectsInvalidPredictionIntervals(t *testing.T) {
	out, err := doctorReport(t, doctorConfig{
		predictionMinInterval:   2 * time.Hour,
		predictionMinSet:        true,
		predictionSweepInterval: 0,
		predictionSweepSet:      true,
	})
	if err == nil {
		t.Fatalf("doctor accepted invalid prediction intervals:\n%s", out)
	}
	for _, want := range []string{
		"FIX  Prediction minimum interval",
		"FIX  Prediction sweep interval",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}

func TestDoctorNotificationsTokenAndAlertIntervals(t *testing.T) {
	dir := t.TempDir()
	shortFile := filepath.Join(dir, "short.token")
	if err := os.WriteFile(shortFile, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := doctorReport(t, doctorConfig{
		notificationsTokenFile: shortFile,
		alertSilentAfter:       0,
		alertSilentSet:         true,
		alertEvalInterval:      -time.Second,
		alertEvalSet:           true,
	})
	if err == nil {
		t.Fatalf("doctor accepted short notifications token and invalid alert intervals:\n%s", out)
	}
	for _, want := range []string{
		"FIX  Notifications token: notifications token must be at least 24 bytes",
		"FIX  Alert silent threshold: --alert-silent-after must be positive",
		"FIX  Alert evaluation interval: --alert-eval-interval must be positive",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}

	validFile := filepath.Join(dir, "valid.token")
	if err := os.WriteFile(validFile, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = doctorReport(t, doctorConfig{
		notificationsTokenFile: validFile,
		alertSilentAfter:       24 * time.Hour,
		alertSilentSet:         true,
		alertEvalInterval:      time.Minute,
		alertEvalSet:           true,
	})
	if err != nil || !strings.Contains(out, "ok   Notifications token: GET /v1/notifications enabled") {
		t.Fatalf("valid notifications token failed: %v\n%s", err, out)
	}
}

// An unusable enrollment CA must reach the report with a fix, not end
// --check-config before any check runs.
func TestDoctorReportsEnrollmentCA(t *testing.T) {
	err := run(context.Background(), []string{"--check-config", "--enrollment-ca-file", filepath.Join(t.TempDir(), "missing.pem")}, environment{})
	if err == nil || !strings.Contains(err.Error(), "configuration problem(s)") {
		t.Fatalf("check-config stopped before the report: %v", err)
	}
	keyOnly := filepath.Join(t.TempDir(), "ca.pem")
	writeEd25519Key(t, keyOnly)
	out, err := doctorReport(t, doctorConfig{enrollmentCAFile: keyOnly})
	if err == nil || !strings.Contains(out, "FIX  Enrollment CA: invalid enrollment CA") || !strings.Contains(out, "rerun sh infra/deploy/setup.sh") {
		t.Fatalf("report:\n%s", out)
	}
}

func isNonEmptyFixExpr(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			val, err := strconv.Unquote(e.Value)
			return err == nil && strings.TrimSpace(val) != ""
		}
	case *ast.Ident:
		return e.Name != ""
	case *ast.BinaryExpr:
		return e.Op == token.ADD && (isNonEmptyFixExpr(e.X) || isNonEmptyFixExpr(e.Y))
	case *ast.CallExpr:
		return true
	}
	return false
}

// TestDoctorEveryFailingCheckHasFix verifies statically (AST) and at runtime
// that every failing doctor check produces a non-empty fix.
func TestDoctorEveryFailingCheckHasFix(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "doctor.go", nil, 0)
	if err != nil {
		t.Fatalf("parse doctor.go: %v", err)
	}
	compositeProblems := 0
	assignProblems := 0
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			id, ok := node.Type.(*ast.Ident)
			if !ok || id.Name != "doctorCheck" {
				return true
			}
			hasProblem := false
			hasFix := false
			for _, elt := range node.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				k, ok := kv.Key.(*ast.Ident)
				if !ok {
					continue
				}
				if k.Name == "problem" {
					hasProblem = true
				}
				if k.Name == "fix" && isNonEmptyFixExpr(kv.Value) {
					hasFix = true
				}
			}
			if hasProblem {
				compositeProblems++
				if !hasFix {
					t.Errorf("%s: doctorCheck with problem lacks non-empty fix", fset.Position(node.Pos()))
				}
			}
		case *ast.CallExpr:
			id, ok := node.Fun.(*ast.Ident)
			if !ok || id.Name != "keyCheck" || len(node.Args) != 5 {
				return true
			}
			if req, ok := node.Args[3].(*ast.Ident); ok && req.Name == "false" {
				return true
			}
			if !isNonEmptyFixExpr(node.Args[4]) {
				t.Errorf("%s: required keyCheck lacks non-empty fix", fset.Position(node.Pos()))
			}
		case *ast.BlockStmt:
			for i, stmt := range node.List {
				as, ok := stmt.(*ast.AssignStmt)
				if !ok {
					continue
				}
				setsProblem := false
				setsFix := false
				for idx, lhs := range as.Lhs {
					sel, ok := lhs.(*ast.SelectorExpr)
					if !ok {
						continue
					}
					if sel.Sel.Name == "problem" {
						setsProblem = true
					}
					if sel.Sel.Name == "fix" && idx < len(as.Rhs) && isNonEmptyFixExpr(as.Rhs[idx]) {
						setsFix = true
					}
				}
				if !setsProblem {
					continue
				}
				assignProblems++
				if !setsFix && i+1 < len(node.List) {
					if next, ok := node.List[i+1].(*ast.AssignStmt); ok {
						for idx, lhs := range next.Lhs {
							if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "fix" && idx < len(next.Rhs) && isNonEmptyFixExpr(next.Rhs[idx]) {
								setsFix = true
							}
						}
					}
				}
				if !setsFix {
					t.Errorf("%s: assignment to .problem lacks matching non-empty .fix", fset.Position(as.Pos()))
				}
			}
		}
		return true
	})
	if compositeProblems == 0 || assignProblems == 0 {
		t.Fatalf("AST scan found unexpected counts: composite=%d assign=%d", compositeProblems, assignProblems)
	}

	dir := t.TempDir()
	missing := filepath.Join(dir, "missing", "target")
	checks := doctorChecks(context.Background(), doctorConfig{
		deploymentID:           "prod",
		transport:              "invalid",
		meshState:              missing,
		tlsCertFile:            missing,
		tlsKeyFile:             missing,
		ackKeyFile:             missing,
		auditKeyFile:           missing,
		diagnosticKey:          missing,
		publisherKey:           missing,
		relayAdmission:         missing,
		regionFile:             missing,
		journalDir:             missing,
		enrollmentCAFile:       missing,
		sustainabilityFactors:  missing,
		chainDescriptor:        missing,
		metricsTokenFile:       missing,
		notificationsTokenFile: missing,
		alertSilentAfter:       -time.Minute,
		alertSilentSet:         true,
		alertEvalInterval:      0,
		alertEvalSet:           true,
		windowsSetupFile:       missing,
		windowsSetupURL:        "http://insecure.example/setup.exe",
		predictionMinInterval:  2 * time.Hour,
		predictionMinSet:       true,
		auth:                   authFlags{publicOrigin: "http://audit.example.org"},
	}, doctorNow)
	failed := 0
	for _, c := range checks {
		if c.problem != "" {
			failed++
			if strings.TrimSpace(c.fix) == "" {
				t.Errorf("failing check %q (%q) returned empty fix", c.name, c.problem)
			}
		}
	}
	if failed < 10 {
		t.Fatalf("expected many failing checks in runtime sweep, got %d", failed)
	}
}

// TestDoctorCoversAllStartupFileFlags derives every -file and -dir flag from
// apps/controller/main.go and asserts that passing an unreadable/missing path
// under --check-config routes through runDoctor and reports a configuration
// problem rather than bypassing runDoctor or passing silently.
func TestDoctorCoversAllStartupFileFlags(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	var flagNames []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 1 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "String" {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		name, err := strconv.Unquote(lit.Value)
		if err == nil && (strings.HasSuffix(name, "-file") || strings.HasSuffix(name, "-dir")) {
			flagNames = append(flagNames, name)
		}
		return true
	})
	if len(flagNames) == 0 {
		t.Fatal("no -file/-dir flags discovered in main.go")
	}

	missing := filepath.Join(t.TempDir(), "missing", "target")
	for _, name := range flagNames {
		t.Run(name, func(t *testing.T) {
			err := run(context.Background(), []string{"--check-config", "--" + name, missing}, environment{})
			if err == nil || !strings.Contains(err.Error(), "configuration problem(s)") {
				t.Fatalf("--check-config --%s %s did not report a doctor configuration problem: err=%v", name, missing, err)
			}
		})
	}
}

// tokenizeShellLine splits one POSIX shell line (after line-continuation joining)
// into word and operator tokens while respecting quotes and comments.
func tokenizeShellLine(line string) []string {
	var tokens []string
	var cur strings.Builder
	inToken := false
	flush := func() {
		if inToken {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inToken = false
		}
	}
	i := 0
	for i < len(line) {
		ch := line[i]
		if ch == ' ' || ch == '\t' {
			flush()
			i++
			continue
		}
		if ch == '#' && !inToken {
			break
		}
		if ch == ';' || ch == '|' || ch == '&' {
			flush()
			if i+1 < len(line) && line[i+1] == ch {
				tokens = append(tokens, line[i:i+2])
				i += 2
			} else {
				tokens = append(tokens, string(ch))
				i++
			}
			continue
		}
		if ch == '\'' {
			inToken = true
			i++
			for i < len(line) && line[i] != '\'' {
				cur.WriteByte(line[i])
				i++
			}
			if i < len(line) {
				i++
			}
			continue
		}
		if ch == '"' {
			inToken = true
			i++
			for i < len(line) && line[i] != '"' {
				if line[i] == '\\' && i+1 < len(line) {
					i++
					cur.WriteByte(line[i])
					i++
					continue
				}
				cur.WriteByte(line[i])
				i++
			}
			if i < len(line) {
				i++
			}
			continue
		}
		if ch == '\\' && i+1 < len(line) {
			inToken = true
			i++
			cur.WriteByte(line[i])
			i++
			continue
		}
		inToken = true
		cur.WriteByte(ch)
		i++
	}
	flush()
	return tokens
}

// TestDeployScriptsFailCallsHaveFixes checks setup.sh and bootstrap.sh so every
// fail() call supplies a non-empty fix argument and every ${VAR:?msg} check has
// a non-empty message.
func TestDeployScriptsFailCallsHaveFixes(t *testing.T) {
	isOperator := func(tok string) bool {
		return tok == "||" || tok == "&&" || tok == ";" || tok == "|" || tok == "&"
	}
	paramErrRe := regexp.MustCompile(`\$\{[A-Za-z0-9_]+:\?([^}]*)\}`)
	failCounts := map[string]int{}
	paramCounts := map[string]int{}

	for _, name := range []string{"setup.sh", "bootstrap.sh"} {
		path := filepath.Join("..", "..", "infra", "deploy", name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		joined := strings.ReplaceAll(string(raw), "\\\n", " ")
		for lineNo, line := range strings.Split(joined, "\n") {
			tokens := tokenizeShellLine(line)
			// Under set -e a failing bare Docker command ends setup with no fix.
			if name == "setup.sh" && len(tokens) > 0 && (tokens[0] == "compose" || tokens[0] == "docker") && !slices.Contains(tokens, "||") {
				t.Errorf("%s:%d: Docker command can stop setup without a fix; add || fail: %s", name, lineNo+1, strings.TrimSpace(line))
			}
			for i := 0; i < len(tokens); i++ {
				if tokens[i] != "fail" {
					continue
				}
				// Ignore function definition `fail()` and non-command positions.
				if i > 0 && !isOperator(tokens[i-1]) && tokens[i-1] != "then" && tokens[i-1] != "else" && tokens[i-1] != "do" && tokens[i-1] != "{" {
					continue
				}
				failCounts[name]++
				if i+2 >= len(tokens) || isOperator(tokens[i+1]) || isOperator(tokens[i+2]) {
					t.Errorf("%s:%d: fail() call missing problem or fix argument: %s", name, lineNo+1, strings.TrimSpace(line))
					continue
				}
				if strings.TrimSpace(tokens[i+1]) == "" {
					t.Errorf("%s:%d: fail() call has empty problem argument", name, lineNo+1)
				}
				if strings.TrimSpace(tokens[i+2]) == "" {
					t.Errorf("%s:%d: fail() call has empty fix argument", name, lineNo+1)
				}
			}
			for _, m := range paramErrRe.FindAllStringSubmatch(line, -1) {
				paramCounts[name]++
				if strings.TrimSpace(m[1]) == "" {
					t.Errorf("%s:%d: parameter error ${VAR:?...} has empty message", name, lineNo+1)
				}
			}
		}
	}
	if failCounts["setup.sh"] == 0 {
		t.Fatal("expected fail() calls in setup.sh")
	}
	if paramCounts["bootstrap.sh"] == 0 {
		t.Fatal("expected ${VAR:?msg} checks in bootstrap.sh")
	}
}

// A presigned download URL carries credentials; the report shows only its host.
func TestDoctorRedactsWindowsSetupURL(t *testing.T) {
	out, _ := doctorReport(t, doctorConfig{windowsSetupURL: "https://downloads.example/setup.exe?X-Amz-Signature=sentinel-secret"})
	if strings.Contains(out, "sentinel-secret") || strings.Contains(out, "setup.exe") || !strings.Contains(out, "ok   Windows setup URL: https://downloads.example") {
		t.Fatalf("report:\n%s", out)
	}
}

// Startup and --check-config share chainEndpoints, so distinct plain-HTTP node
// URLs that startup refuses cannot pass the configuration check.
func TestChainEndpointsMatchStartupRules(t *testing.T) {
	for _, urls := range [][3]string{
		{"http://rpc.internal", "http://signer.internal", ""},
		{"https://rpc.example", "https://signer.example", "http://independent.internal"},
		{"https://rpc.example", "https://rpc.example", ""},
		{"https://rpc.example", "https://signer.example", "https://signer.example"},
	} {
		if _, _, _, err := chainEndpoints(urls[0], urls[1], urls[2]); err == nil {
			t.Fatalf("chainEndpoints%v accepted", urls)
		} else if strings.Contains(err.Error(), ".internal") || strings.Contains(err.Error(), ".example") {
			t.Fatalf("error leaks a URL: %v", err)
		}
	}
	if _, _, independent, err := chainEndpoints("https://rpc.example", "http://127.0.0.1:8545", "https://independent.example"); err != nil || independent == nil {
		t.Fatalf("valid endpoints refused: %v", err)
	}
}

// Startup publishes relay admission by renaming a temporary file into place.
func TestDoctorRelayAdmissionNeedsWritableFileTarget(t *testing.T) {
	dir := t.TempDir()
	if out, _ := doctorReport(t, doctorConfig{relayAdmission: dir}); !strings.Contains(out, "FIX  Relay admission: "+dir+" is not a regular file") {
		t.Fatalf("directory target report:\n%s", out)
	}
	if out, _ := doctorReport(t, doctorConfig{relayAdmission: filepath.Join(dir, "relay-admission.json")}); !strings.Contains(out, "ok   Relay admission") {
		t.Fatalf("writable directory report:\n%s", out)
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	if runtime.GOOS == "windows" {
		t.Skip("directory mode bits do not restrict file creation on Windows")
	}
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	if out, _ := doctorReport(t, doctorConfig{relayAdmission: filepath.Join(locked, "relay-admission.json")}); !strings.Contains(out, "is not writable by the controller user") {
		t.Fatalf("read-only directory report:\n%s", out)
	}
}

func TestDoctorRelayAddress(t *testing.T) {
	for _, tc := range []struct {
		host, ip string
		fix      bool
	}{
		{"audit.example.org", "127.0.1.1", true},
		{"audit.example.org", "0.0.0.0", true},
		{"audit.example.org", "10.0.0.5", false},
		{"localhost", "127.0.0.1", false},
	} {
		path := filepath.Join(t.TempDir(), "region.json")
		data := `{"RegionID":1,"Nodes":[{"HostName":"relay.internal","RegionID":1,"DERPPort":443,"STUNPort":-1,"IPv4":"` + tc.ip + `"}]}`
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		out, _ := doctorReport(t, doctorConfig{regionFile: path, auth: authFlags{publicOrigin: "https://" + tc.host}})
		if strings.Contains(out, "FIX  Relay region:") != tc.fix {
			t.Errorf("%s relay %s: expected fix=%t", tc.host, tc.ip, tc.fix)
		}
	}
}

func TestPriceScheduleConfiguration(t *testing.T) {
	t.Setenv("DEVICE_AUDIT_PART_PRICES_ENABLED", "true")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_PROVIDER", "ebay")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_API_KEY", "id:secret")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER", "")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED", "")
	if cfg, err := configuredPrices("", ""); err != nil || cfg.budget != 0 {
		t.Fatalf("default schedule: %+v %v", cfg, err)
	}
	t.Setenv("DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED", "true")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET", "US")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET", "200")
	if cfg, err := configuredPrices("postgres", "fleet"); err != nil || cfg.budget != 200 || cfg.market != "US" {
		t.Fatal(cfg, err)
	}
	for _, tc := range []struct{ key, value, fix string }{
		{"ENABLED", "false", "PART_PRICES_ENABLED=true"},
		{"SCHEDULE_ENABLED", "yes", "true or false"},
		{"SCHEDULE_MARKET", "IN", "US, GB, DE"},
		{"SCHEDULE_DAILY_BUDGET", "", "1 to 200"},
		{"SCHEDULE_DAILY_BUDGET", "0", "1 to 200"},
		{"SCHEDULE_DAILY_BUDGET", "201", "1 to 200"},
		{"SCHEDULE_DAILY_BUDGET", "1.5", "1 to 200"},
	} {
		t.Run(tc.key+tc.value, func(t *testing.T) {
			t.Setenv("DEVICE_AUDIT_PART_PRICES_"+tc.key, tc.value)
			c, ok := partPriceCheck("postgres", "fleet")
			if !ok || c.problem == "" || !strings.Contains(c.fix, tc.fix) {
				t.Fatal(c)
			}
			if _, err := configuredPrices("postgres", "fleet"); err == nil {
				t.Fatal("startup accepted invalid schedule")
			}
		})
	}
	if c, _ := partPriceCheck("", "fleet"); !strings.Contains(c.fix, "DATABASE_URL") {
		t.Fatal(c)
	}
	if err := run(context.Background(), nil, environment{}); err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("startup: %v", err)
	}
}
