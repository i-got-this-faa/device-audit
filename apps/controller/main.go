package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/assistant"
	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/internal/releasekeys"
	"github.com/i-got-this-faa/device-audit/internal/revocationjournal"
	"github.com/i-got-this-faa/device-audit/internal/version"
	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
	"tailscale.com/tailcfg"
)

type environment struct {
	DatabaseURL        string
	GitHubClientID     string
	GitHubClientSecret string
	GitHubOrg          string
	GitHubAdminTeam    string
	GitHubRedirectURL  string
	GitHubWebURL       string
	GitHubAPIURL       string
	GitHubRequire2FA   bool
	PublicOrigin       string
	ConsoleUIOrigin    string
	DeploymentID       string
	TLSCertFile        string
	TLSKeyFile         string
	ChainRPCURL        string
	ChainSignerURL     string
	// ChainDescriptorFile enables anchoring when set; empty runs without a chain.
	ChainDescriptorFile string
	// ChainIndependentRPCURL is the CHAIN01 independent node for receipt
	// cross-checks (#126). Without it nothing is reported as finalized.
	ChainIndependentRPCURL string
	WindowsSetupFile       string
	WindowsSetupURL        string
	// AgentDir holds endpoint-agent binaries the onboarding script downloads.
	AgentDir string
	// CheckConfig lets `docker compose run` reuse the service's flags for --check-config.
	CheckConfig bool
}

func main() {
	if err := run(context.Background(), os.Args[1:], environmentFromOS()); err != nil {
		slog.Error("controller failed", "error", err)
		os.Exit(1)
	}
}

func environmentFromOS() environment {
	env := environment{
		DatabaseURL:            os.Getenv("DEVICE_AUDIT_DATABASE_URL"),
		GitHubClientID:         os.Getenv("DEVICE_AUDIT_GITHUB_CLIENT_ID"),
		GitHubClientSecret:     os.Getenv("DEVICE_AUDIT_GITHUB_CLIENT_SECRET"),
		GitHubOrg:              os.Getenv("DEVICE_AUDIT_GITHUB_ORG"),
		GitHubAdminTeam:        os.Getenv("DEVICE_AUDIT_GITHUB_ADMIN_TEAM"),
		GitHubRedirectURL:      os.Getenv("DEVICE_AUDIT_GITHUB_REDIRECT_URL"),
		GitHubWebURL:           os.Getenv("DEVICE_AUDIT_GITHUB_WEB_URL"),
		GitHubAPIURL:           os.Getenv("DEVICE_AUDIT_GITHUB_API_URL"),
		GitHubRequire2FA:       os.Getenv("DEVICE_AUDIT_GITHUB_REQUIRE_2FA") != "false",
		PublicOrigin:           os.Getenv("DEVICE_AUDIT_PUBLIC_ORIGIN"),
		ConsoleUIOrigin:        os.Getenv("DEVICE_AUDIT_CONSOLE_UI_ORIGIN"),
		DeploymentID:           os.Getenv("DEVICE_AUDIT_DEPLOYMENT_ID"),
		TLSCertFile:            os.Getenv("DEVICE_AUDIT_TLS_CERT_FILE"),
		TLSKeyFile:             os.Getenv("DEVICE_AUDIT_TLS_KEY_FILE"),
		ChainRPCURL:            os.Getenv("DEVICE_AUDIT_CHAIN_RPC_URL"),
		ChainSignerURL:         os.Getenv("DEVICE_AUDIT_CHAIN_SIGNER_URL"),
		ChainDescriptorFile:    os.Getenv("DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE"),
		ChainIndependentRPCURL: os.Getenv("DEVICE_AUDIT_CHAIN_INDEPENDENT_RPC_URL"),
		WindowsSetupFile:       os.Getenv("DEVICE_AUDIT_WINDOWS_SETUP_FILE"),
		WindowsSetupURL:        os.Getenv("DEVICE_AUDIT_WINDOWS_SETUP_URL"),
		AgentDir:               os.Getenv("DEVICE_AUDIT_AGENT_DIR"),
		CheckConfig:            os.Getenv("DEVICE_AUDIT_CHECK_CONFIG") == "true",
	}
	return env
}

func run(ctx context.Context, args []string, defaults environment) error {
	consoleUI, err := webconsole.NewConsoleUI(defaults.ConsoleUIOrigin)
	if err != nil {
		return err
	}
	flags := flag.NewFlagSet("controller", flag.ContinueOnError)
	address := flags.String("listen", "127.0.0.1:8080", "loopback development listener")
	transport := flags.String("transport", "loopback", "loopback or mesh")
	meshState := flags.String("mesh-state-dir", "", "private persisted controller mesh state")
	meshInit := flags.Bool("mesh-init", false, "exclusively provision controller mesh identity and exit")
	meshPublicKey := flags.Bool("mesh-public-key", false, "print the existing controller mesh public key and exit")
	regionFile := flags.String("derp-region-file", "", "local explicit self-hosted DERP region JSON")
	ackKeyFile := flags.String("ack-key-file", "", "PKCS#8 PEM Ed25519 key that signs mesh evidence acknowledgements")
	databaseURL := flags.String("database-url", "", "PostgreSQL URL; empty keeps development samples in memory")
	githubClientID := flags.String("github-client-id", defaults.GitHubClientID, "GitHub OAuth app client ID")
	githubClientSecret := flags.String("github-client-secret", "", "GitHub OAuth app client secret")
	githubOrg := flags.String("github-org", defaults.GitHubOrg, "GitHub organization that owns the admin team")
	githubAdminTeam := flags.String("github-admin-team", defaults.GitHubAdminTeam, "slug of the GitHub team whose active members sign in as admin")
	githubRedirectURL := flags.String("github-redirect-url", defaults.GitHubRedirectURL, "exact OAuth callback URL: the /auth/callback path on --public-origin")
	githubWebURL := flags.String("github-web-url", defaults.GitHubWebURL, "GitHub web base URL; empty means https://github.com")
	githubAPIURL := flags.String("github-api-url", defaults.GitHubAPIURL, "GitHub API base URL; empty means https://api.github.com")
	githubRequire2FA := flags.Bool("github-require-2fa", defaults.GitHubRequire2FA, "deny sign-in when the GitHub account has no two-factor authentication")
	publicOrigin := flags.String("public-origin", defaults.PublicOrigin, "public HTTPS origin used for cookies and Origin checks")
	deploymentID := flags.String("deployment-id", defaults.DeploymentID, "enable durable bootstrap enrollment for this configured deployment")
	deploymentCAFile := flags.String("enrollment-ca-file", "", "public deployment CA PEM included in enrollment installers")
	tlsCertFile := flags.String("tls-cert-file", defaults.TLSCertFile, "TLS certificate PEM file for the controller listener")
	tlsKeyFile := flags.String("tls-key-file", defaults.TLSKeyFile, "TLS private-key PEM file for the controller listener")
	publisherKeyFile := flags.String("model-publisher-key-file", "", "PKIX PEM Ed25519 public key that model manifests must verify against; enables the model registry")
	auditKeyFile := flags.String("audit-signing-key-file", "", "PKCS#8 PEM Ed25519 private key that signs off-chain audit manifests; enables audit manifests")
	sustainabilityFactorsFile := flags.String("sustainability-factors-file", "", "LIF02 sustainability factor set JSON (device-audit.sustainability-factors.v1); without it, sustainability assessments are insufficient_evidence")
	chainDescriptorFile := flags.String("chain-descriptor-file", defaults.ChainDescriptorFile, "enabled CHAIN01 descriptor JSON; enables durable audit anchoring with DEVICE_AUDIT_CHAIN_RPC_URL and DEVICE_AUDIT_CHAIN_SIGNER_URL")
	refuseLegacyInstallerTokens := flags.Bool("refuse-legacy-installer-tokens", false, "reject deprecated unsigned installer-token-request.v1 exchanges")
	windowsSetupFile := flags.String("windows-setup-file", defaults.WindowsSetupFile, "optional local DeviceAuditSetup.exe file served at /admin/enrollment-setup/windows")
	windowsSetupURL := flags.String("windows-setup-url", defaults.WindowsSetupURL, "optional HTTPS URL redirected from /admin/enrollment-setup/windows when no local file is set")
	agentDir := flags.String("agent-dir", defaults.AgentDir, "optional directory of endpoint-agent-<os>-<arch> binaries served to the Linux and macOS onboarding script")
	auditRetentionInterval := flags.Duration("audit-retention-interval", time.Hour, "how often expired raw audit evidence is purged and tombstoned (SEC10); 0 disables the scheduled run")
	predictionMinInterval := flags.Duration("prediction-min-interval", controller.DefaultPredictionMinInterval, "minimum interval between recorded health predictions per device (positive, at most 1h)")
	predictionSweepInterval := flags.Duration("prediction-sweep-interval", controller.DefaultPredictionSweepInterval, "how often the controller sweeps enrolled active devices for due health predictions (positive, at most 1h)")
	journalDir := flags.String("revocation-journal-dir", "", "directory of the append-only revocation journal kept outside the database; every revocation, retirement, removal and console role change is written and fsynced there before it commits. A restore re-applies it. Needs --ack-key-file and --deployment-id (SEC12 #311)")
	journalCheckpoint := flags.Duration("revocation-journal-checkpoint", 15*time.Minute, "how often the journal gets a checkpoint entry, which bounds how stale it can look to the DR drill")
	relayAdmissionFile := flags.String("relay-admission-file", "", "relay admission JSON this controller writes: its own mesh key plus every enrolled device network key that is not revoked or retired, republished after each enrollment, rotation, revocation, retirement and removal. The relay reads it and nothing else (SEC13 #312). Needs --deployment-id and --mesh-state-dir")
	metricsTokenFile := flags.String("metrics-token-file", "", "file holding a bearer token (at least 24 bytes) that enables GET /metrics; without it /metrics is not served")
	notificationsTokenFile := flags.String("notifications-token-file", "", "file holding a bearer token (at least 24 bytes) that enables GET /v1/notifications; without it /v1/notifications is not served")
	alertSilentAfter := flags.Duration("alert-silent-after", controller.DefaultAlertSilentAfter, "how long an enrolled device may go without reporting before device_silent alerts open (default 24h)")
	alertEvalInterval := flags.Duration("alert-eval-interval", controller.DefaultAlertEvalInterval, "how often the controller evaluates fleet and operational alerts (default 1m)")
	admissionDefaults := map[string]controller.AdmissionConfig{}
	for _, class := range controller.AdmissionClasses {
		admissionDefaults[class] = controller.DefaultAdmission(class)
	}
	evidenceInFlight := flags.Int("evidence-max-in-flight", admissionDefaults[controller.AdmissionEvidence].MaxInFlight, "evidence requests ingested at once; more wait in the queue or get 503 with Retry-After (OPS05)")
	evidenceQueue := flags.Int("evidence-max-queue", admissionDefaults[controller.AdmissionEvidence].MaxQueue, "evidence requests allowed to wait for a slot")
	enrollmentInFlight := flags.Int("enrollment-max-in-flight", admissionDefaults[controller.AdmissionEnrollment].MaxInFlight, "enrollment requests served at once")
	enrollmentQueue := flags.Int("enrollment-max-queue", admissionDefaults[controller.AdmissionEnrollment].MaxQueue, "enrollment requests allowed to wait for a slot")
	queryInFlight := flags.Int("query-max-in-flight", admissionDefaults[controller.AdmissionQuery].MaxInFlight, "console read requests served at once")
	queryQueue := flags.Int("query-max-queue", admissionDefaults[controller.AdmissionQuery].MaxQueue, "console read requests allowed to wait for a slot")
	admissionWait := flags.Duration("admission-max-wait", admissionDefaults[controller.AdmissionEvidence].MaxWait, "longest a queued request waits for a slot before it is refused")
	diagnosticKeyFile := flags.String("diagnostic-signing-key-file", "", "PKCS#8 PEM Ed25519 private key that signs controller diagnostic assignments; enables diagnostics")
	checkConfig := flags.Bool("check-config", defaults.CheckConfig, "check every startup requirement, print one fix per problem and exit without listening or migrating")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	provided := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { provided[f.Name] = true })
	if !provided["database-url"] {
		*databaseURL = defaults.DatabaseURL
	}
	if !provided["github-client-secret"] {
		*githubClientSecret = defaults.GitHubClientSecret
	}
	if *checkConfig {
		return runDoctor(ctx, doctorConfig{
			databaseURL: *databaseURL, deploymentID: *deploymentID, transport: *transport, meshState: *meshState,
			tlsCertFile: *tlsCertFile, tlsKeyFile: *tlsKeyFile, ackKeyFile: *ackKeyFile, auditKeyFile: *auditKeyFile,
			diagnosticKey: *diagnosticKeyFile, publisherKey: *publisherKeyFile, relayAdmission: *relayAdmissionFile,
			regionFile:              *regionFile,
			journalDir:              *journalDir,
			enrollmentCAFile:        *deploymentCAFile,
			sustainabilityFactors:   *sustainabilityFactorsFile,
			chainDescriptor:         *chainDescriptorFile,
			chainRPCURL:             defaults.ChainRPCURL,
			chainSignerURL:          defaults.ChainSignerURL,
			chainIndependentRPCURL:  defaults.ChainIndependentRPCURL,
			metricsTokenFile:        *metricsTokenFile,
			notificationsTokenFile:  *notificationsTokenFile,
			alertSilentAfter:        *alertSilentAfter,
			alertSilentSet:          provided["alert-silent-after"],
			alertEvalInterval:       *alertEvalInterval,
			alertEvalSet:            provided["alert-eval-interval"],
			windowsSetupFile:        *windowsSetupFile,
			agentDir:                *agentDir,
			windowsSetupURL:         *windowsSetupURL,
			predictionMinInterval:   *predictionMinInterval,
			predictionMinSet:        provided["prediction-min-interval"],
			predictionSweepInterval: *predictionSweepInterval,
			predictionSweepSet:      provided["prediction-sweep-interval"],
			auth: authFlags{clientID: *githubClientID, clientSecret: *githubClientSecret, org: *githubOrg,
				adminTeam: *githubAdminTeam, redirectURL: *githubRedirectURL, publicOrigin: *publicOrigin},
		}, time.Now(), os.Stdout)
	}
	if *meshInit || *meshPublicKey {
		if *meshState == "" {
			return errors.New("mesh initialization requires --mesh-state-dir")
		}
		if *meshInit {
			if err := mesh.InitializeServer(*meshState); err != nil {
				return err
			}
		}
		public, err := mesh.ServerPublicKey(*meshState)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, public)
		return nil
	}
	if *transport != "loopback" && *transport != "mesh" {
		return errors.New("transport must be loopback or mesh")
	}
	if err := controller.ValidatePredictionInterval("--prediction-min-interval", *predictionMinInterval, health.MaxEvidenceAge); err != nil {
		return err
	}
	if err := controller.ValidatePredictionInterval("--prediction-sweep-interval", *predictionSweepInterval, health.MaxEvidenceAge); err != nil {
		return err
	}
	if *alertSilentAfter <= 0 {
		return errors.New("--alert-silent-after must be positive")
	}
	if *alertEvalInterval <= 0 {
		return errors.New("--alert-eval-interval must be positive")
	}
	var deploymentCA string
	if *deploymentCAFile != "" {
		var err error
		if deploymentCA, err = loadEnrollmentCA(*deploymentCAFile); err != nil {
			return err
		}
	}
	var tlsConfig *tls.Config
	if *tlsCertFile != "" || *tlsKeyFile != "" {
		certificate, err := tls.LoadX509KeyPair(*tlsCertFile, *tlsKeyFile)
		if err != nil {
			return errors.New("valid TLS certificate and private-key files are required")
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}
	}
	if *deploymentID != "" && (tlsConfig == nil || !strings.HasPrefix(*publicOrigin, "https://")) {
		return errors.New("bootstrap enrollment requires TLS and an HTTPS public origin")
	}

	prices, err := configuredPrices(*databaseURL, *deploymentID)
	if err != nil {
		return err
	}
	databaseStatus := "not_configured"
	schemaVersion := 0
	var db *sql.DB
	if *databaseURL != "" {
		var err error
		db, err = database.Open(ctx, *databaseURL)
		if err != nil {
			return fmt.Errorf("database startup failed: %w", err)
		}
		defer db.Close()
		schemaVersion, err = database.Migrate(ctx, db)
		if err != nil {
			return fmt.Errorf("schema migration failed: %w", err)
		}
		databaseStatus = "connected"
		slog.Info("database schema ready", "schema_version", schemaVersion)
	} else {
		slog.Warn("durable database not configured; samples remain in memory")
	}

	authStatus := "not_configured"
	agentRelease, agentReleaseProblem := loadAgentRelease(*agentDir)
	var consoleAuth *auth.Service
	authConfig := authFlags{
		clientID:     *githubClientID,
		clientSecret: *githubClientSecret,
		org:          *githubOrg,
		adminTeam:    *githubAdminTeam,
		redirectURL:  *githubRedirectURL,
		webURL:       *githubWebURL,
		apiURL:       *githubAPIURL,
		require2FA:   *githubRequire2FA,
		publicOrigin: *publicOrigin,
	}
	var repository *controller.PostgresRepository
	if *deploymentID != "" {
		if db == nil || !authConfig.configured() {
			return errors.New("bootstrap enrollment requires a durable database and configured administrator authentication")
		}
		var err error
		repository, err = controller.NewPostgresRepository(ctx, db, controller.RepositoryConfig{DeploymentID: *deploymentID})
		if err != nil {
			return fmt.Errorf("enrollment repository startup failed: %w", err)
		}
	}
	var roleJournal auth.RoleJournal
	if *journalDir != "" {
		if repository == nil || *ackKeyFile == "" {
			return errors.New("--revocation-journal-dir requires --deployment-id, a durable database and --ack-key-file")
		}
		ackKey, err := loadEd25519PrivateKey(*ackKeyFile, "--ack-key-file")
		if err != nil {
			return err
		}
		journalKey, err := revocationjournal.DeriveKey(ackKey)
		if err != nil {
			return err
		}
		journal, err := revocationjournal.Open(revocationjournal.Options{Dir: *journalDir, Key: journalKey, DeploymentID: *deploymentID})
		if err != nil {
			return fmt.Errorf("revocation journal startup failed: %w", err)
		}
		defer journal.Close()
		repository.UseRevocationJournal(journal)
		roleJournal = func(_ context.Context, binding auth.Binding, actorIssuer, actorSubject string) error {
			_, err := journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindConsoleRoleSet, At: binding.UpdatedAt,
				Issuer: binding.Issuer, Subject: binding.Subject, Role: string(binding.Role), CreatedAt: binding.CreatedAt,
				ActorIssuer: actorIssuer, ActorSubject: actorSubject})
			return err
		}
		journalCtx, stopJournal := context.WithCancel(ctx)
		defer stopJournal()
		if *journalCheckpoint > 0 {
			go controller.RunRevocationJournalCheckpoints(journalCtx, journal, *journalCheckpoint)
		}
		slog.Info("revocation journal open", "head_seq", journal.Head().Seq, "checkpoint_interval", *journalCheckpoint)
	} else if repository != nil {
		slog.Warn("no --revocation-journal-dir: a restore will not know about revocations made after the backup")
	}
	var relayAdmission *controller.RelayAdmission
	if *relayAdmissionFile != "" {
		if repository == nil || *meshState == "" {
			return errors.New("--relay-admission-file requires --deployment-id, a durable database and --mesh-state-dir")
		}
		// Read before the mesh node starts: the running node holds the state lock.
		controllerKey, err := mesh.ServerPublicKey(*meshState)
		if err != nil {
			return fmt.Errorf("relay admission needs the controller mesh identity: %w", err)
		}
		if relayAdmission, err = controller.NewRelayAdmission(repository, *relayAdmissionFile, controllerKey); err != nil {
			return err
		}
		if _, err := relayAdmission.Sync(ctx); err != nil {
			return fmt.Errorf("relay admission could not be published at startup: %w", err)
		}
		admissionCtx, stopAdmission := context.WithCancel(ctx)
		defer stopAdmission()
		go relayAdmission.Run(admissionCtx, 30*time.Second)
		slog.Info("relay admission file managed by the controller", "file", *relayAdmissionFile)
	}
	if repository != nil && *auditRetentionInterval > 0 {
		retentionCtx, stopRetention := context.WithCancel(ctx)
		defer stopRetention()
		go repository.RunAuditRetention(retentionCtx, *auditRetentionInterval)
	}
	if authConfig.configured() {
		if db == nil {
			return errors.New("console auth requires --database-url for durable sessions and role bindings")
		}
		var err error
		var schedule *pricing.Schedule
		var catalogue *pricing.Catalogue
		if prices.provider != nil {
			var store pricing.Store
			if repository != nil {
				store = repository.PartPriceStore()
			}
			if prices.freeTier {
				if repository == nil {
					return errors.New("free pricing requires persistent usage tracking")
				}
				prices.provider = pricing.FreeTier(prices.provider, repository)
			}
			catalogue = pricing.NewCatalogue(prices.provider, store)
			if prices.budget > 0 {
				schedule = pricing.NewSchedule(catalogue, repository, prices.market, prices.budget)
			}
		}
		consoleAuth, err = configureAuth(db, authConfig, repository, roleJournal, catalogue, schedule, agentRelease, agentReleaseProblem)
		if err != nil {
			return fmt.Errorf("console auth startup failed: %w", err)
		}
		if schedule != nil {
			workerCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			go schedule.Run(workerCtx)
		}
		authStatus = "github"
		slog.Info("console authentication ready", "github_org", authConfig.org, "github_admin_team", authConfig.adminTeam, "require_2fa", authConfig.require2FA)
	}

	var enrollment *controller.EnrollmentService
	var inventory *controller.InventoryService
	var deviceState *controller.DeviceStateService
	var revocation *controller.RevocationService
	var modelRegistry *controller.ModelRegistryService
	var publisherKey ed25519.PublicKey
	var diagnostics *controller.DiagnosticService
	var diagnosticKeyID string
	if *publisherKeyFile != "" {
		if repository == nil || consoleAuth == nil {
			return errors.New("the model registry requires --deployment-id, a durable database and administrator authentication")
		}
		var err error
		publisherKey, err = loadPublisherKey(*publisherKeyFile)
		if err != nil {
			return err
		}
		if modelRegistry, err = controller.NewModelRegistryService(repository, consoleAuth, publisherKey); err != nil {
			return err
		}
	}
	if *diagnosticKeyFile != "" {
		if repository == nil || consoleAuth == nil {
			return errors.New("diagnostics requires --deployment-id, a durable database and administrator authentication")
		}
		diagKey, err := loadEd25519PrivateKey(*diagnosticKeyFile, "--diagnostic-signing-key-file")
		if err != nil {
			return err
		}
		diagKeyID, _ := contracts.SigningKeyIDV1(diagKey.Public().(ed25519.PublicKey))
		diagnosticKeyID = diagKeyID
		slog.Info("diagnostic assignment key loaded", "controller_key_id", diagKeyID)
		if diagnostics, err = controller.NewDiagnosticService(repository, consoleAuth, diagKey); err != nil {
			return err
		}
		consoleAuth.UseDiagnostics(diagnostics.Console())
	}
	var auditManifests *controller.AuditManifestService
	var auditPublicKey ed25519.PublicKey
	if *auditKeyFile != "" {
		if repository == nil || consoleAuth == nil {
			return errors.New("audit manifests require --deployment-id, a durable database and administrator authentication")
		}
		auditKey, err := loadEd25519PrivateKey(*auditKeyFile, "--audit-signing-key-file")
		if err != nil {
			return err
		}
		auditPublicKey = auditKey.Public().(ed25519.PublicKey)
		auditKeyID, _ := contracts.SigningKeyIDV1(auditPublicKey)
		if auditKeyID == diagnosticKeyID {
			return errors.New("--audit-signing-key-file must not reuse the diagnostic signing key")
		}
		slog.Info("audit manifest key loaded", "controller_key_id", auditKeyID)
		if auditManifests, err = controller.NewAuditManifestService(repository, consoleAuth, auditKey); err != nil {
			return err
		}
	}
	var auditAnchors *controller.AuditAnchorService
	if err := requireDescriptorForChainURLs(*chainDescriptorFile, defaults.ChainRPCURL, defaults.ChainSignerURL, defaults.ChainIndependentRPCURL); err != nil {
		return err
	}
	if *chainDescriptorFile != "" {
		if auditManifests == nil {
			return errors.New("audit anchoring requires --audit-signing-key-file and audit manifests")
		}
		var err error
		if auditAnchors, err = configureAnchoring(repository, consoleAuth, *chainDescriptorFile, defaults.ChainRPCURL, defaults.ChainSignerURL, defaults.ChainIndependentRPCURL); err != nil {
			return err
		}
		auditAnchors.UseAuditKey(auditPublicKey)
		deployment := auditAnchors.Deployment()
		slog.Info("durable audit anchoring configured; receipts are finalized only by the CHAIN01 checks on two nodes", "adapter_id", deployment.AdapterID, "evidence_class", deployment.EvidenceClass, "independent_node", defaults.ChainIndependentRPCURL != "")
		anchorCtx, stopAnchoring := context.WithCancel(ctx)
		defer stopAnchoring()
		go auditAnchors.Run(anchorCtx, 5*time.Minute)
	}
	if repository != nil {
		var err error
		enrollment, err = controller.NewEnrollmentService(repository, consoleAuth)
		if err != nil {
			return err
		}
		enrollment.SetDefaultOrigin(*publicOrigin)
		if deploymentCA != "" {
			if err := enrollment.SetDeploymentCA(deploymentCA); err != nil {
				return err
			}
		}
		if *refuseLegacyInstallerTokens {
			enrollment.RefuseLegacyInstallerTokens()
		}
		if err := enrollment.SetWindowsSetup(*windowsSetupFile, *windowsSetupURL); err != nil {
			return err
		}
		if *agentDir != "" {
			if err := enrollment.SetAgentDir(*agentDir); err != nil {
				return err
			}
		}
		if tlsConfig != nil {
			if leaf, err := x509.ParseCertificate(tlsConfig.Certificates[0].Certificate[0]); err == nil {
				enrollment.SetServingCertificate(leaf)
			}
		}
		inventory, err = controller.NewInventoryService(repository, consoleAuth)
		if err != nil {
			return err
		}
		deviceState, err = controller.NewDeviceStateService(repository, consoleAuth)
		if err != nil {
			return err
		}
		if *sustainabilityFactorsFile != "" {
			factors, err := loadSustainabilityFactors(*sustainabilityFactorsFile)
			if err != nil {
				return err
			}
			deviceState.UseSustainabilityFactors(factors)
			slog.Info("sustainability factor set loaded", "factor_set_version", factors.Set.FactorSetVersion, "sha256", factors.SHA256, "methodology_version", factors.Set.MethodologyVersion)
			if consoleAuth != nil {
				consoleAuth.UseLifecycle(repository.ConsoleLifecycle(auditPublicKey, factors))
			}
		} else if consoleAuth != nil {
			consoleAuth.UseLifecycle(repository.ConsoleLifecycle(auditPublicKey, nil))
		}
		if consoleAuth != nil {
			consoleAuth.UseFleet(repository.ConsoleFleet())
			consoleAuth.UseInsights(repository.ConsoleInsights())
		}
		revocation, err = controller.NewRevocationService(repository, consoleAuth)
		if err != nil {
			return err
		}
	}
	var predictionRecorder *controller.PredictionRecorder
	if repository != nil {
		var err error
		predictionRecorder, err = controller.NewPredictionRecorder(repository, controller.PredictionRecorderConfig{
			Health: controller.HealthConfig{
				PublisherKey:      publisherKey,
				EvaluationReports: repository,
			},
			MinInterval:   *predictionMinInterval,
			SweepInterval: *predictionSweepInterval,
		})
		if err != nil {
			return fmt.Errorf("prediction recorder startup failed: %w", err)
		}
	}
	// Establish the pre-upgrade endpoint baseline before a live report can
	// supersede a correction or pricing can read an incomplete inventory.
	if repository != nil {
		if err := repository.BackfillEndpointInventory(ctx); err != nil {
			return fmt.Errorf("endpoint inventory backfill failed: %w", err)
		}
	}
	listener, err := listenController(*address, *transport, tlsConfig != nil, repository != nil)
	if err != nil {
		return fmt.Errorf("listen failed: %w", err)
	}
	// OPS04 #135: live readiness, bounded metrics and alerts need the durable store.
	var ops *controller.OpsHealthService
	var alerts *controller.AlertService
	var alertEvaluator *controller.AlertEvaluator
	if repository != nil {
		metricsToken := ""
		if *metricsTokenFile != "" {
			var err error
			if metricsToken, err = loadMetricsToken(*metricsTokenFile); err != nil {
				return err
			}
		}
		notificationsToken := ""
		if *notificationsTokenFile != "" {
			var err error
			if notificationsToken, err = loadNotificationsToken(*notificationsTokenFile); err != nil {
				return err
			}
		}
		var err error
		if ops, err = controller.NewOpsHealthService(repository, consoleAuth, metricsToken, controller.OpsThresholds{}); err != nil {
			return err
		}
		if relayAdmission != nil {
			if err := ops.AddProbe(controller.OpsDependencyRelayAdmission, relayAdmission.Probe); err != nil {
				return err
			}
		}
		if auditAnchors != nil {
			if err := ops.AddProbe(controller.OpsDependencyChain, auditAnchors.ChainProbe); err != nil {
				return err
			}
		}
		if alerts, err = controller.NewAlertService(repository, consoleAuth, notificationsToken); err != nil {
			return err
		}
		if alertEvaluator, err = controller.NewAlertEvaluator(repository, controller.AlertEvaluatorConfig{
			Ops:          ops,
			AgentRelease: agentRelease,
			SilentAfter:  *alertSilentAfter,
			EvalInterval: *alertEvalInterval,
		}); err != nil {
			return err
		}
		opsCtx, stopOps := context.WithCancel(ctx)
		defer stopOps()
		go ops.Run(opsCtx, 30*time.Second)
	}
	limiters := map[string]*controller.AdmissionLimiter{}
	for class, sizes := range map[string][2]int{
		controller.AdmissionEvidence:   {*evidenceInFlight, *evidenceQueue},
		controller.AdmissionEnrollment: {*enrollmentInFlight, *enrollmentQueue},
		controller.AdmissionQuery:      {*queryInFlight, *queryQueue},
	} {
		limiter, err := controller.NewAdmissionLimiter(controller.AdmissionConfig{Class: class, MaxInFlight: sizes[0], MaxQueue: sizes[1], MaxWait: *admissionWait})
		if err != nil {
			return err
		}
		limiters[class] = limiter
		if ops != nil {
			if err := ops.AddAdmission(limiter); err != nil {
				return err
			}
		}
	}
	if *transport == "mesh" && repository == nil {
		listener.Close()
		return errors.New("mesh requires durable bootstrap admission and administrator HTTPS")
	}
	api := controller.NewAPI(controller.Config{
		EnrollmentAdmission: limiters[controller.AdmissionEnrollment],
		QueryAdmission:      limiters[controller.AdmissionQuery],
		MaxDevices:          1000,
		DatabaseStatus:      databaseStatus,
		SchemaVersion:       schemaVersion,
		Auth:                consoleAuth,
		AuthStatus:          authStatus,
		ConsoleUI:           consoleUI,
		Enrollment:          enrollment,
		Inventory:           inventory,
		DeviceState:         deviceState,
		Revocation:          revocation,
		ModelRegistry:       modelRegistry,
		Diagnostics:         diagnostics,
		AuditManifests:      auditManifests,
		AuditAnchors:        auditAnchors,
		MeshStatus:          *transport,
		Ops:                 ops,
		Alerts:              alerts,
	})
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	if repository != nil {
		rollupCtx, stopRollup := context.WithCancel(ctx)
		defer stopRollup()
		go repository.RunFleetReliability(rollupCtx)
	}
	if predictionRecorder != nil {
		predCtx, stopPredictions := context.WithCancel(ctx)
		predDone := make(chan struct{})
		go func() {
			defer close(predDone)
			predictionRecorder.Run(predCtx)
		}()
		defer func() {
			stopPredictions()
			<-predDone
		}()
	}
	if alertEvaluator != nil {
		alertCtx, stopAlerts := context.WithCancel(ctx)
		alertDone := make(chan struct{})
		go func() {
			defer close(alertDone)
			alertEvaluator.Run(alertCtx)
		}()
		defer func() {
			stopAlerts()
			<-alertDone
		}()
	}
	server := &http.Server{Handler: api.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	if *transport == "mesh" {
		ackKey, err := loadAcknowledgementKey(*ackKeyFile)
		if err != nil {
			listener.Close()
			return err
		}
		data, err := os.ReadFile(*regionFile)
		if err != nil {
			listener.Close()
			return errors.New("read self-hosted DERP region file")
		}
		region, err := mesh.DecodeRegion(data)
		if err != nil {
			listener.Close()
			return err
		}
		if ops != nil {
			if err := ops.AddProbe(controller.OpsDependencyRelay, relayProbe(region)); err != nil {
				listener.Close()
				return err
			}
		}
		// Tailcat discovery needs the relay. A failed check is reported, not
		// hidden; HTTPS enrollment and administration keep running.
		if err := mesh.CheckServerRelay(ctx, *meshState, mesh.DERPConfig{Region: region}); err != nil && !errors.Is(err, mesh.ErrRelayUnavailable) {
			listener.Close()
			return err
		} else if err != nil {
			slog.Error("self-hosted DERP relay check failed; mesh sessions cannot start until it recovers", "error", err)
		} else {
			slog.Info("self-hosted DERP relay check passed", "region_id", int(region.RegionID))
		}
		// Read the public key before NewServer: the running server holds the
		// state lock, so reading it afterwards always fails.
		serverPub, serverPubErr := mesh.ServerPublicKey(*meshState)
		node, err := mesh.NewServer(mesh.ServerConfig{Context: ctx, StateDir: *meshState, DERP: mesh.DERPConfig{Region: region}, Allow: func(peer string) bool {
			lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			binding, err := repository.NetworkPeerBinding(lookupCtx, peer)
			return err == nil && binding.NetworkPublicKey == peer
		}})
		if err != nil {
			listener.Close()
			return err
		}
		defer node.Close()
		if err := mesh.WriteAddress(*meshState, node.Addr()); err != nil {
			listener.Close()
			return err
		}
		if enrollment != nil {
			// Enrollment hands these to endpoints. Without them a new endpoint
			// is admitted but cannot deliver, so a failure is logged loudly.
			pubDER, derErr := x509.MarshalPKIXPublicKey(ackKey.Public())
			rawRegion, regionErr := json.Marshal(region)
			if err := errors.Join(serverPubErr, derErr, regionErr); err != nil {
				slog.Error("mesh delivery for enrollment is not configured; new endpoints cannot deliver telemetry", "error", err)
			} else if err := enrollment.SetMeshDelivery(&contracts.MeshDeliveryConfigV1{
				MeshServerKey:       serverPub,
				MeshAddress:         node.Addr(),
				ControllerAckKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
				DERPRegion:          rawRegion,
			}); err != nil {
				listener.Close()
				return err
			} else {
				slog.Info("mesh delivery for enrollment configured")
			}
		}
		meshListener, err := node.Listen(ctx, "tcp", ":8080")
		if err != nil {
			listener.Close()
			return errors.New("listen on admitted mesh application port")
		}
		meshConfig := controller.MeshConfig{Node: node, Repository: repository, AcknowledgementKey: ackKey, EvidenceAdmission: limiters[controller.AdmissionEvidence], AgentRelease: agentRelease}
		if modelRegistry != nil {
			meshConfig.ModelDownloads = repository
		}
		meshServer, err := controller.MeshHTTPServer(meshConfig)
		if err != nil {
			listener.Close()
			meshListener.Close()
			return err
		}
		return serveTransports(ctx, listener, api.Handler(), meshListener, meshServer)
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	slog.Info("development controller ready", "address", listener.Addr(), "sample_storage", "memory", "database", databaseStatus, "schema_version", schemaVersion, "auth", authStatus, "health_model", "not_implemented")
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server failed: %w", err)
	}
	return nil
}

// loadAcknowledgementKey reads the controller's CT04 signing key. Endpoints pin
// its public half; it must not be the mesh, TLS, device or chain key.
func loadAcknowledgementKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("mesh requires a readable --ack-key-file")
	}
	key, err := loadEd25519PrivateKey(path, "--ack-key-file")
	if err != nil {
		return nil, err
	}
	keyID, _ := contracts.SigningKeyIDV1(key.Public().(ed25519.PublicKey))
	slog.Info("evidence acknowledgement key loaded", "controller_key_id", keyID)
	return key, nil
}

func loadEd25519PrivateKey(path, flagName string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("readable %s required", flagName)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s must be a PKCS#8 PEM private key", flagName)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("%s must hold an Ed25519 private key", flagName)
	}
	return key, nil
}

// loadPublisherKey reads the model publisher's public key, the trust root for
// uploaded manifests. It is not a device, mesh, TLS, acknowledgement or chain key.
func loadPublisherKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("read --model-publisher-key-file")
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("--model-publisher-key-file must be a PKIX PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("--model-publisher-key-file must hold an Ed25519 public key")
	}
	keyID, _ := contracts.SigningKeyIDV1(key)
	slog.Info("model publisher key loaded", "publisher_key_id", keyID)
	return key, nil
}

type authFlags struct {
	clientID     string
	clientSecret string
	org          string
	adminTeam    string
	redirectURL  string
	webURL       string
	apiURL       string
	require2FA   bool
	publicOrigin string
}

func (f authFlags) configured() bool {
	return f.clientID != "" || f.clientSecret != "" || f.org != "" || f.adminTeam != "" || f.redirectURL != "" || f.publicOrigin != ""
}

// loadAgentRelease returns the signed release for endpoint updates, or why
// there is none. A bad release stops updates, never the controller.
func loadAgentRelease(dir string) (*controller.AgentRelease, string) {
	const unsigned = "This controller has no signed agent release, so agents do not update themselves."
	if dir == "" {
		return nil, unsigned
	}
	release, err := controller.LoadAgentRelease(dir, releasekeys.Trusted(), version.Current())
	switch {
	case err != nil:
		slog.Warn("agent updates are off", "error", err)
		return nil, "The signed agent release was refused: " + err.Error() + "."
	case release == nil:
		return nil, unsigned
	}
	slog.Info("agent updates ready", "version", release.Version, "agents", len(release.Agents))
	return release, ""
}

// configureAuth builds console authentication. A nil repository means no
// deployment is configured, so device pages have no enrolled inventory.
func configureAuth(db *sql.DB, cfg authFlags, repository *controller.PostgresRepository, roleJournal auth.RoleJournal, catalogue *pricing.Catalogue, schedule *pricing.Schedule, agentRelease *controller.AgentRelease, agentReleaseProblem string) (*auth.Service, error) {
	required := []struct {
		name  string
		value string
	}{
		{"--github-client-id", cfg.clientID},
		{"--github-client-secret", cfg.clientSecret},
		{"--github-org", cfg.org},
		{"--github-admin-team", cfg.adminTeam},
		{"--github-redirect-url", cfg.redirectURL},
		{"--public-origin", cfg.publicOrigin},
	}
	for _, field := range required {
		if strings.TrimSpace(field.value) == "" {
			return nil, fmt.Errorf("%s is required when console auth is configured", field.name)
		}
	}
	origin, err := url.Parse(cfg.publicOrigin)
	if err != nil || origin.Scheme == "" || origin.Host == "" || origin.User != nil || (origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, errors.New("--public-origin must be an absolute origin without a path, query or fragment")
	}
	redirect, err := url.Parse(cfg.redirectURL)
	if err != nil || redirect.Scheme != origin.Scheme || redirect.Host != origin.Host || redirect.User != nil || redirect.Path != "/auth/callback" || redirect.RawQuery != "" || redirect.Fragment != "" {
		return nil, errors.New("--github-redirect-url must be the /auth/callback path on --public-origin")
	}
	if origin.Scheme != "https" && !(origin.Scheme == "http" && (origin.Hostname() == "127.0.0.1" || origin.Hostname() == "::1" || origin.Hostname() == "localhost")) {
		return nil, errors.New("--public-origin must use https outside loopback development")
	}

	store := auth.NewPostgresStore(db)
	if roleJournal != nil {
		store.UseRoleJournal(roleJournal)
	}
	provider := auth.NewGitHubProvider(auth.GitHubConfig{
		ClientID:     cfg.clientID,
		ClientSecret: cfg.clientSecret,
		RedirectURL:  cfg.redirectURL,
		Org:          cfg.org,
		AdminTeam:    cfg.adminTeam,
		WebURL:       cfg.webURL,
		APIURL:       cfg.apiURL,
	})
	authConfig := auth.Config{
		Issuer:       auth.GitHubIssuer,
		PublicOrigin: cfg.publicOrigin,
		Store:        store,
		Provider:     provider,
	}
	if os.Getenv("DEVICE_AUDIT_ASSISTANT_ENABLED") == "true" {
		key := strings.TrimSpace(os.Getenv("DEVICE_AUDIT_ASSISTANT_API_KEY"))
		model := strings.TrimSpace(os.Getenv("DEVICE_AUDIT_ASSISTANT_MODEL"))
		if key == "" || model == "" {
			return nil, errors.New("assistant enablement requires a server-side API key and model")
		}
		authConfig.Assistant = assistant.NewOpenAI(key, model)
	}
	if catalogue != nil {
		authConfig.Pricing = catalogue
		authConfig.PriceSchedule = schedule
	}
	if cfg.require2FA {
		authConfig.RequiredAMR = "mfa"
	}
	// Assign only a non-nil repository: a typed nil would look configured.
	if repository != nil {
		authConfig.Devices = repository.ConsoleDevices()
		authConfig.Components = repository
		authConfig.FleetParts = repository
		authConfig.Surveys = repository
		authConfig.Feedback = repository
		authConfig.AgentUpdates = controller.AgentUpdateConsole{Repository: repository, Release: agentRelease, Problem: agentReleaseProblem}
		authConfig.Federated = repository.ConsoleFederated()
	}
	return auth.NewService(authConfig)
}

// partPriceProvider returns the configured online price provider, or nil
// when online part pricing is off. --check-config uses the same rules.
func partPriceProvider() (pricing.Provider, error) {
	if os.Getenv("DEVICE_AUDIT_PART_PRICES_ENABLED") != "true" {
		return nil, nil
	}
	provider, err := pricing.NewProvider(os.Getenv("DEVICE_AUDIT_PART_PRICES_PROVIDER"), os.Getenv("DEVICE_AUDIT_PART_PRICES_API_KEY"))
	if err != nil {
		return nil, err
	}
	// An optional second provider fills in when the first is down or
	// returns fewer than three listings.
	if name := os.Getenv("DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER"); name != "" {
		fallback, err := pricing.NewProvider(name, os.Getenv("DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY"))
		if err != nil {
			return nil, fmt.Errorf("fallback part-price provider: %w", err)
		}
		provider = pricing.Fallback{Primary: provider, Secondary: fallback}
	}
	return provider, nil
}

// relayProbe reports whether the self-hosted DERP relay accepts a TCP
// connection. It does not repeat the TLS and DERP ping of the startup check,
// which needs the exclusive mesh state lock the running node holds.
func relayProbe(region *tailcfg.DERPRegion) controller.OpsProbe {
	node := region.Nodes[0]
	host := node.HostName
	if node.IPv4 != "" && node.IPv4 != "none" {
		host = node.IPv4
	}
	port := node.DERPPort
	if port == 0 {
		port = 443
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	return func(ctx context.Context) error {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
		if err != nil {
			return errors.New("relay unreachable")
		}
		return conn.Close()
	}
}
