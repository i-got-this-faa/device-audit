package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/internal/controller/onboard"
	"github.com/i-got-this-faa/device-audit/internal/releasekeys"
	"github.com/i-got-this-faa/device-audit/internal/version"
	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

// certificateRenewalWindow is how early --check-config asks for a renewal.
const certificateRenewalWindow = 21 * 24 * time.Hour

// doctorConfig is the resolved startup configuration --check-config inspects.
type doctorConfig struct {
	databaseURL             string
	deploymentID            string
	transport               string
	meshState               string
	tlsCertFile             string
	tlsKeyFile              string
	ackKeyFile              string
	auditKeyFile            string
	diagnosticKey           string
	publisherKey            string
	relayAdmission          string
	regionFile              string
	journalDir              string
	enrollmentCAFile        string
	sustainabilityFactors   string
	chainDescriptor         string
	chainRPCURL             string
	chainSignerURL          string
	chainIndependentRPCURL  string
	metricsTokenFile        string
	notificationsTokenFile  string
	alertSilentAfter        time.Duration
	alertSilentSet          bool
	alertEvalInterval       time.Duration
	alertEvalSet            bool
	windowsSetupFile        string
	agentDir                string
	windowsSetupURL         string
	predictionMinInterval   time.Duration
	predictionMinSet        bool
	predictionSweepInterval time.Duration
	predictionSweepSet      bool
	auth                    authFlags
}

// doctorCheck is one requirement. An empty problem means it passed.
type doctorCheck struct {
	name    string
	detail  string
	problem string
	fix     string
}

// runDoctor checks every startup requirement at once, so an operator fixes
// them in one pass instead of one restart per error. It never migrates,
// listens or writes, and it never prints a secret or the database URL.
func runDoctor(ctx context.Context, cfg doctorConfig, now time.Time, w io.Writer) error {
	checks := doctorChecks(ctx, cfg, now)
	failed := 0
	for _, c := range checks {
		if c.problem == "" {
			fmt.Fprintf(w, "ok   %s: %s\n", c.name, c.detail)
			continue
		}
		failed++
		fmt.Fprintf(w, "FIX  %s: %s\n     -> %s\n", c.name, c.problem, c.fix)
	}
	if failed > 0 {
		return fmt.Errorf("%d configuration problem(s); apply the fixes above and run --check-config again", failed)
	}
	fmt.Fprintln(w, "configuration ready")
	return nil
}

func doctorChecks(ctx context.Context, cfg doctorConfig, now time.Time) []doctorCheck {
	var checks []doctorCheck
	add := func(c doctorCheck) { checks = append(checks, c) }
	enrollment := cfg.deploymentID != ""
	consoleAuth := cfg.auth.configured()

	if cfg.transport != "loopback" && cfg.transport != "mesh" {
		add(doctorCheck{name: "Transport", problem: "unknown transport " + strconv.Quote(cfg.transport),
			fix: "set DEVICE_AUDIT_TRANSPORT (--transport) to mesh for endpoints, or loopback for local testing"})
	}
	if cfg.predictionMinSet || cfg.predictionMinInterval != 0 {
		if err := controller.ValidatePredictionInterval("--prediction-min-interval", cfg.predictionMinInterval, health.MaxEvidenceAge); err != nil {
			add(doctorCheck{name: "Prediction minimum interval", problem: err.Error(),
				fix: "set --prediction-min-interval to a positive duration up to 1h (default 15m)"})
		}
	}
	if cfg.predictionSweepSet || cfg.predictionSweepInterval != 0 {
		if err := controller.ValidatePredictionInterval("--prediction-sweep-interval", cfg.predictionSweepInterval, health.MaxEvidenceAge); err != nil {
			add(doctorCheck{name: "Prediction sweep interval", problem: err.Error(),
				fix: "set --prediction-sweep-interval to a positive duration up to 1h (default 5m)"})
		}
	}
	if cfg.alertSilentSet && cfg.alertSilentAfter <= 0 {
		add(doctorCheck{name: "Alert silent threshold", problem: "--alert-silent-after must be positive",
			fix: "set --alert-silent-after to a positive duration such as 24h"})
	}
	if cfg.alertEvalSet && cfg.alertEvalInterval <= 0 {
		add(doctorCheck{name: "Alert evaluation interval", problem: "--alert-eval-interval must be positive",
			fix: "set --alert-eval-interval to a positive duration such as 1m"})
	}

	origin, originErr := parsePublicOrigin(cfg.auth.publicOrigin)
	switch {
	case cfg.auth.publicOrigin == "" && (enrollment || consoleAuth):
		add(doctorCheck{name: "Public origin", problem: "not set",
			fix: "set DEVICE_AUDIT_PUBLIC_ORIGIN to the HTTPS address admins and endpoints use, such as https://audit.example.org"})
	case originErr != nil:
		add(doctorCheck{name: "Public origin", problem: originErr.Error(),
			fix: "use only a scheme, host and optional port, such as https://audit.example.org:8443"})
	case origin != nil:
		add(doctorCheck{name: "Public origin", detail: origin.String()})
	}

	if enrollment || cfg.tlsCertFile != "" || cfg.tlsKeyFile != "" {
		add(tlsCheck(cfg.tlsCertFile, cfg.tlsKeyFile, origin, now))
	}
	if cfg.enrollmentCAFile != "" {
		if _, err := loadEnrollmentCA(cfg.enrollmentCAFile); err != nil {
			add(doctorCheck{name: "Enrollment CA", problem: err.Error(),
				fix: "rerun sh infra/deploy/setup.sh; it mounts $DEVICE_AUDIT_HOME/ca/ca.pem, which must hold one readable public certificate"})
		} else {
			add(doctorCheck{name: "Enrollment CA", detail: "included in new installers"})
		}
	}

	if enrollment || consoleAuth || cfg.databaseURL != "" {
		add(databaseCheck(ctx, cfg.databaseURL))
	}
	if c, configured := partPriceCheck(cfg.databaseURL, cfg.deploymentID); configured {
		add(c)
	}

	if enrollment || consoleAuth {
		checks = append(checks, authChecks(cfg.auth, origin)...)
	}
	if enrollment {
		add(doctorCheck{name: "Deployment ID", detail: cfg.deploymentID})
	}

	keys := map[string]string{}
	keyCheck := func(name, flagName, path string, required bool, requiredFix string) {
		if path == "" {
			if required {
				add(doctorCheck{name: name, problem: "not configured", fix: requiredFix})
			}
			return
		}
		key, err := loadEd25519PrivateKey(path, flagName)
		if err != nil {
			add(doctorCheck{name: name, problem: err.Error(),
				fix: "create it with: openssl genpkey -algorithm ED25519 -out " + path + " (infra/deploy/bootstrap.sh does this)"})
			return
		}
		id, _ := contracts.SigningKeyIDV1(key.Public().(ed25519.PublicKey))
		if other, dup := keys[id]; dup {
			add(doctorCheck{name: name, problem: "reuses the " + other,
				fix: "generate a separate key for each role; one leaked key must not sign for another"})
			return
		}
		keys[id] = strings.ToLower(name)
		add(doctorCheck{name: name, detail: "key " + id})
	}
	mesh := cfg.transport == "mesh"
	keyCheck("Acknowledgement key", "--ack-key-file", cfg.ackKeyFile, mesh || cfg.journalDir != "",
		"pass --ack-key-file; mesh delivery and the revocation journal need it")
	keyCheck("Audit signing key", "--audit-signing-key-file", cfg.auditKeyFile, false, "")
	keyCheck("Diagnostic signing key", "--diagnostic-signing-key-file", cfg.diagnosticKey, false, "")
	if cfg.publisherKey != "" {
		if _, err := loadPublisherKey(cfg.publisherKey); err != nil {
			add(doctorCheck{name: "Model publisher key", problem: err.Error(),
				fix: "copy the publisher's Ed25519 public key PEM here, or drop --model-publisher-key-file to run without the model registry"})
		} else {
			add(doctorCheck{name: "Model publisher key", detail: "loaded"})
		}
	}

	if mesh || cfg.relayAdmission != "" || cfg.meshState != "" {
		add(meshCheck(cfg.meshState))
	}
	if cfg.relayAdmission != "" {
		add(relayAdmissionCheck(cfg.relayAdmission))
	}
	if mesh || cfg.regionFile != "" {
		add(regionCheck(cfg.regionFile, origin))
	}
	if (mesh || cfg.relayAdmission != "" || cfg.journalDir != "") && !enrollment {
		add(doctorCheck{name: "Mesh and journal prerequisites", problem: "no deployment ID",
			fix: "set DEVICE_AUDIT_DEPLOYMENT_ID; mesh admission, the relay file and the journal are deployment-scoped"})
	}
	if cfg.journalDir != "" {
		if info, err := os.Stat(cfg.journalDir); err != nil || !info.IsDir() {
			add(doctorCheck{name: "Revocation journal", problem: "directory missing",
				fix: "create " + cfg.journalDir + " owned by the controller user, on a different volume from the database"})
		} else {
			add(doctorCheck{name: "Revocation journal", detail: cfg.journalDir})
		}
	}
	if cfg.sustainabilityFactors != "" {
		if factors, err := loadSustainabilityFactors(cfg.sustainabilityFactors); err != nil {
			add(doctorCheck{name: "Sustainability factors", problem: err.Error(),
				fix: "provide a valid device-audit.sustainability-factors.v1 JSON file for --sustainability-factors-file, or drop the flag"})
		} else {
			add(doctorCheck{name: "Sustainability factors", detail: factors.Set.FactorSetVersion})
		}
	}
	if err := requireDescriptorForChainURLs(cfg.chainDescriptor, cfg.chainRPCURL, cfg.chainSignerURL, cfg.chainIndependentRPCURL); err != nil {
		add(doctorCheck{name: "Audit anchoring", problem: err.Error(),
			fix: "set DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE (--chain-descriptor-file) or clear the DEVICE_AUDIT_CHAIN_* URLs"})
	} else if cfg.chainDescriptor != "" {
		add(chainCheck(cfg.chainDescriptor, cfg.auditKeyFile, cfg.chainRPCURL, cfg.chainSignerURL, cfg.chainIndependentRPCURL))
	}
	if cfg.metricsTokenFile != "" {
		if _, err := loadMetricsToken(cfg.metricsTokenFile); err != nil {
			add(doctorCheck{name: "Metrics token", problem: err.Error(),
				fix: "run openssl rand -hex 24 > " + cfg.metricsTokenFile + " and make it readable only by the controller user, or drop --metrics-token-file"})
		} else {
			add(doctorCheck{name: "Metrics token", detail: "GET /metrics enabled"})
		}
	}
	if cfg.notificationsTokenFile != "" {
		if _, err := loadNotificationsToken(cfg.notificationsTokenFile); err != nil {
			add(doctorCheck{name: "Notifications token", problem: err.Error(),
				fix: "run openssl rand -hex 24 > " + cfg.notificationsTokenFile + " and make it readable only by the controller user, or drop --notifications-token-file"})
		} else {
			add(doctorCheck{name: "Notifications token", detail: "GET /v1/notifications enabled"})
		}
	}
	if cfg.windowsSetupFile != "" {
		if info, err := os.Stat(cfg.windowsSetupFile); err != nil || !info.Mode().IsRegular() || !readable(cfg.windowsSetupFile) {
			add(doctorCheck{name: "Windows setup file", problem: "cannot read " + cfg.windowsSetupFile,
				fix: "point --windows-setup-file (DEVICE_AUDIT_WINDOWS_SETUP_FILE) to a readable DeviceAuditSetup.exe, or unset it to redirect to releases"})
		} else {
			add(doctorCheck{name: "Windows setup file", detail: cfg.windowsSetupFile})
		}
	}
	if cfg.agentDir != "" {
		agents, err := onboard.LoadAgents(cfg.agentDir)
		switch {
		case err != nil:
			add(doctorCheck{name: "Endpoint agents", problem: err.Error(),
				fix: "point --agent-dir (DEVICE_AUDIT_AGENT_DIR) to a readable directory of endpoint-agent-<os>-<arch> files, or unset it so onboarding downloads GitHub releases"})
		case len(agents) == 0:
			add(doctorCheck{name: "Endpoint agents", problem: "no endpoint-agent-<os>-<arch> files in " + cfg.agentDir,
				fix: "build them with go build -o " + cfg.agentDir + "/endpoint-agent-linux-amd64 ./apps/endpoint-agent (GOOS and GOARCH per platform), or unset --agent-dir"})
		default:
			targets := make([]string, 0, len(agents))
			for _, agent := range agents {
				targets = append(targets, agent.Target)
			}
			add(doctorCheck{name: "Endpoint agents", detail: strings.Join(targets, ", ")})
			release, err := controller.LoadAgentRelease(cfg.agentDir, releasekeys.Trusted(), version.Current())
			if err != nil {
				add(doctorCheck{name: "Agent updates", problem: err.Error(),
					fix: "serve the agents and agent-release.json from this controller's own release image, or remove agent-release.json to turn agent updates off"})
			} else if release != nil {
				add(doctorCheck{name: "Agent updates", detail: "signed release " + release.Version})
			}
		}
	}
	if cfg.windowsSetupURL != "" {
		u, err := url.Parse(cfg.windowsSetupURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			add(doctorCheck{name: "Windows setup URL", problem: "must be an HTTPS URL",
				fix: "set --windows-setup-url (DEVICE_AUDIT_WINDOWS_SETUP_URL) to an https:// URL without credentials, or unset it"})
		} else {
			// A presigned download URL carries credentials in its path or query.
			add(doctorCheck{name: "Windows setup URL", detail: "https://" + u.Host})
		}
	}
	return checks
}

func relayAdmissionCheck(path string) doctorCheck {
	c := doctorCheck{name: "Relay admission"}
	if !filepath.IsAbs(path) {
		c.problem = "must be an absolute path"
		c.fix = "pass an absolute path to --relay-admission-file, such as /config/relay-admission.json"
		return c
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		c.problem = path + " is not a regular file"
		c.fix = "remove " + path + " (the controller creates the file) or pass a file path to --relay-admission-file"
		return c
	}
	// Startup publishes the file by creating a temporary file beside it and
	// renaming it, so the directory itself must be writable.
	dir := filepath.Dir(path)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		c.problem = "directory " + dir + " does not exist"
		c.fix = "create " + dir + " writable by the controller user (infra/deploy/bootstrap.sh creates it)"
		return c
	}
	if err := dirWritable(dir); err != nil {
		c.problem = "directory " + dir + " is not writable by the controller user"
		c.fix = "make " + dir + " writable by the controller user and mount it read-write (rerun sh infra/deploy/setup.sh for the Compose deployment)"
		return c
	}
	c.detail = path
	return c
}

func chainCheck(descriptorFile, auditKeyFile, rpcURL, signerURL, independentURL string) doctorCheck {
	c := doctorCheck{name: "Audit anchoring"}
	deployment, err := loadChainDescriptor(descriptorFile)
	if err != nil {
		c.problem = err.Error()
		c.fix = "provide an enabled CHAIN01 descriptor JSON at --chain-descriptor-file; to run without anchoring, unset it and every DEVICE_AUDIT_CHAIN_* URL"
		return c
	}
	if auditKeyFile == "" {
		c.problem = "audit signing key not configured"
		c.fix = "pass --audit-signing-key-file alongside --chain-descriptor-file"
		return c
	}
	if _, _, _, err := chainEndpoints(rpcURL, signerURL, independentURL); err != nil {
		c.problem = err.Error()
		c.fix = "set DEVICE_AUDIT_CHAIN_RPC_URL, DEVICE_AUDIT_CHAIN_SIGNER_URL and the optional DEVICE_AUDIT_CHAIN_INDEPENDENT_RPC_URL to three different https:// (or loopback) node URLs"
		return c
	}
	c.detail = deployment.AdapterID
	return c
}

// loadMetricsToken reads and validates the bearer token for GET /metrics.
// Startup and --check-config share it so both report the same problem.
func loadMetricsToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("read --metrics-token-file")
	}
	token := strings.TrimSpace(string(data))
	if len(token) < 24 {
		return "", errors.New("metrics token must be at least 24 bytes")
	}
	return token, nil
}

// loadNotificationsToken reads and validates the bearer token for
// GET /v1/notifications. Startup and --check-config share it.
func loadNotificationsToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("read --notifications-token-file")
	}
	token := strings.TrimSpace(string(data))
	if len(token) < 24 {
		return "", errors.New("notifications token must be at least 24 bytes")
	}
	return token, nil
}

// regionCheck decodes the self-hosted DERP region the mesh transport dials.
func regionCheck(path string, origin *url.URL) doctorCheck {
	c := doctorCheck{name: "Relay region"}
	if path == "" {
		c.problem, c.fix = "no --derp-region-file", "pass the region file bootstrap.sh wrote (config/derp-region.json); mesh endpoints reach the controller through it"
		return c
	}
	data, err := os.ReadFile(path)
	if err != nil {
		c.problem, c.fix = "cannot read "+path, "regenerate it with: relay --print-region (infra/deploy/bootstrap.sh does this)"
		return c
	}
	region, err := mesh.DecodeRegion(data)
	if err != nil {
		c.problem, c.fix = err.Error(), "regenerate "+path+" with: relay --print-region (infra/deploy/bootstrap.sh does this)"
		return c
	}
	if origin != nil && !strings.EqualFold(origin.Hostname(), "localhost") && !net.ParseIP(origin.Hostname()).IsLoopback() {
		for _, node := range region.Nodes {
			ip := net.ParseIP(node.IPv4)
			if ip.IsLoopback() || (ip.To4() != nil && ip.To4()[0] == 0) {
				c.problem = "relay IPv4 " + node.IPv4 + " is unreachable from remote endpoints"
				c.fix = "set DEVICE_AUDIT_RELAY_IPV4 to a reachable address and regenerate the region and matching relay certificate"
				return c
			}
		}
	}
	c.detail = fmt.Sprintf("region %d, %d relay node(s)", region.RegionID, len(region.Nodes))
	return c
}

// partPriceCheck builds the configured price providers the way the
// controller does. configured is false when online pricing is off.
func partPriceCheck(databaseURL, deploymentID string) (c doctorCheck, configured bool) {
	c = doctorCheck{name: "Part prices"}
	prices, err := configuredPrices(databaseURL, deploymentID)
	switch {
	case err != nil:
		c.problem = "invalid pricing configuration"
		c.fix = err.Error()
		if _, ok := err.(priceProviderError); ok {
			c.problem = err.Error()
			c.fix = "set DEVICE_AUDIT_PART_PRICES_PROVIDER to serpapi, firecrawl or ebay with its DEVICE_AUDIT_PART_PRICES_API_KEY, or disable pricing"
		}
	case prices.provider == nil:
		return c, false
	default:
		c.detail = "online lookup enabled"
	}
	return c, true
}

func parsePublicOrigin(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("not an absolute origin")
	}
	if u.Scheme != "https" {
		return nil, errors.New("must use https")
	}
	u.Path = ""
	return u, nil
}

func tlsCheck(certFile, keyFile string, origin *url.URL, now time.Time) doctorCheck {
	c := doctorCheck{name: "TLS certificate"}
	if certFile == "" || keyFile == "" {
		c.problem = "certificate or key file not set"
		c.fix = "set DEVICE_AUDIT_TLS_CERT_FILE and DEVICE_AUDIT_TLS_KEY_FILE; infra/deploy/setup.sh can issue a private-CA certificate"
		return c
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		switch {
		case !readable(certFile):
			c.problem, c.fix = "cannot read "+certFile, "check the path and that the controller user can read it"
		case !readable(keyFile):
			c.problem, c.fix = "cannot read "+keyFile, "check the path and that the controller user can read it"
		default:
			c.problem, c.fix = "the certificate and key do not form a pair", "use the key that the certificate was issued for, or issue a new pair"
		}
		return c
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		c.problem, c.fix = "the certificate cannot be parsed", "issue a new X.509 certificate"
		return c
	}
	switch {
	case now.Before(leaf.NotBefore):
		c.problem = "not valid until " + leaf.NotBefore.UTC().Format(time.DateOnly)
		c.fix = "check this host's clock, or wait for the certificate's start date"
		return c
	case !now.Before(leaf.NotAfter):
		c.problem = "expired on " + leaf.NotAfter.UTC().Format(time.DateOnly)
		c.fix = "renew the certificate; endpoints refuse an expired one"
		return c
	}
	if origin != nil {
		if err := leaf.VerifyHostname(origin.Hostname()); err != nil {
			c.problem = "does not cover " + origin.Hostname()
			c.fix = "issue a certificate whose subject alternative names include " + origin.Hostname()
			return c
		}
	}
	if leaf.NotAfter.Sub(now) < certificateRenewalWindow {
		c.problem = "expires on " + leaf.NotAfter.UTC().Format(time.DateOnly)
		c.fix = "renew it now; endpoints stop reporting when it expires"
		return c
	}
	c.detail = "valid until " + leaf.NotAfter.UTC().Format(time.DateOnly)
	return c
}

func readable(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func databaseCheck(ctx context.Context, databaseURL string) doctorCheck {
	c := doctorCheck{name: "Database"}
	if databaseURL == "" {
		c.problem = "not configured"
		c.fix = "set DEVICE_AUDIT_DATABASE_URL to the PostgreSQL 17 database; enrollment and sign-in need durable storage"
		return c
	}
	db, err := database.Open(ctx, databaseURL)
	if err != nil {
		// The driver error can echo the URL, which holds the password.
		c.problem = "cannot connect"
		c.fix = "start PostgreSQL (docker compose up -d postgres) and check the host, port, user and password in DEVICE_AUDIT_DATABASE_URL"
		return c
	}
	defer db.Close()
	var present bool
	if err := db.QueryRowContext(ctx, "SELECT to_regclass('schema_migrations') IS NOT NULL").Scan(&present); err != nil {
		c.problem = "connected but cannot query the database"
		c.fix = "grant the DEVICE_AUDIT_DATABASE_URL user CONNECT and USAGE on its schema, then rerun the check"
		return c
	}
	if !present {
		c.detail = "connected; empty schema, migrations run at first start"
		return c
	}
	var version int
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&version); err != nil {
		c.problem = "cannot read schema_migrations"
		c.fix = "grant the DEVICE_AUDIT_DATABASE_URL user SELECT on schema_migrations; the controller owns this schema and must be able to migrate it"
		return c
	}
	c.detail = fmt.Sprintf("connected; schema version %d", version)
	return c
}

func authChecks(cfg authFlags, origin *url.URL) []doctorCheck {
	missing := []string{}
	for _, field := range []struct{ env, value string }{
		{"DEVICE_AUDIT_GITHUB_CLIENT_ID", cfg.clientID},
		{"DEVICE_AUDIT_GITHUB_CLIENT_SECRET", cfg.clientSecret},
		{"DEVICE_AUDIT_GITHUB_ORG", cfg.org},
		{"DEVICE_AUDIT_GITHUB_ADMIN_TEAM", cfg.adminTeam},
	} {
		if strings.TrimSpace(field.value) == "" {
			missing = append(missing, field.env)
		}
	}
	checks := []doctorCheck{}
	if len(missing) > 0 {
		fix := "register a GitHub OAuth app"
		if origin != nil {
			fix += " with homepage " + origin.String() + " and callback " + origin.String() + "/auth/callback"
		}
		fix += " at https://github.com/settings/applications/new (or your organization's settings), then set " + strings.Join(missing, ", ")
		checks = append(checks, doctorCheck{name: "Console sign-in", problem: "missing " + strings.Join(missing, ", "), fix: fix})
	} else {
		checks = append(checks, doctorCheck{name: "Console sign-in", detail: "GitHub team " + cfg.org + "/" + cfg.adminTeam})
	}
	if origin != nil {
		want := origin.String() + "/auth/callback"
		if cfg.redirectURL != want {
			problem := "callback URL is " + cfg.redirectURL
			if cfg.redirectURL == "" {
				problem = "callback URL not set"
			}
			checks = append(checks, doctorCheck{name: "Sign-in callback", problem: problem,
				fix: "set DEVICE_AUDIT_GITHUB_REDIRECT_URL=" + want + " and use the same callback in the GitHub OAuth app"})
		} else {
			checks = append(checks, doctorCheck{name: "Sign-in callback", detail: want})
		}
	}
	return checks
}

func meshCheck(dir string) doctorCheck {
	c := doctorCheck{name: "Mesh identity"}
	if dir == "" {
		c.problem, c.fix = "no --mesh-state-dir", "pass --mesh-state-dir and create the identity with --mesh-init"
		return c
	}
	public, err := mesh.ServerPublicKey(dir)
	if err != nil {
		c.problem = "no usable identity in " + dir
		c.fix = "run the controller once with --mesh-init --mesh-state-dir " + dir + " (bootstrap.sh does this); if the controller is running, stop it first because it holds the state lock"
		return c
	}
	c.detail = "public key " + public
	return c
}

// loadEnrollmentCA reads the public deployment root that new installers
// trust. Startup and --check-config share it so both report the same problem.
func loadEnrollmentCA(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read enrollment CA: %w", err)
	}
	ca, err := contracts.CanonicalEnrollmentCAPEMV1(string(data))
	if err != nil {
		return "", fmt.Errorf("invalid enrollment CA: %w", err)
	}
	return ca, nil
}
