package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/internal/controller/onboard"
	"github.com/i-got-this-faa/device-audit/internal/version"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	agentReleaseFile = "agent-release.json"

	// One in ten devices updates at a time, and at least one. A device keeps
	// its place this long; one that is installing for longer needs a person.
	agentUpdateShare = 10
	agentUpdateLease = time.Hour
	// An update pauses for every device after this many of them have trouble.
	agentUpdateMaxFailures = 2

	agentUpdateChunkTimeout = time.Minute
)

// AgentRelease is the signed release whose agents this controller serves.
type AgentRelease struct {
	contracts.AgentReleaseV1
	dir string
}

// LoadAgentRelease verifies agent-release.json and every agent it lists. It
// returns nil without an error when dir has no signed release.
func LoadAgentRelease(dir string, trusted []ed25519.PublicKey, controllerVersion string) (*AgentRelease, error) {
	data, err := os.ReadFile(filepath.Join(dir, agentReleaseFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	release := &AgentRelease{dir: dir}
	if err := json.Unmarshal(data, &release.AgentReleaseV1); err != nil {
		return nil, contracts.ErrInvalidAgentRelease
	}
	if err := release.Verify(trusted); err != nil {
		return nil, err
	}
	// A controller can refuse reports from an agent newer than itself.
	if release.Version != controllerVersion {
		return nil, fmt.Errorf("agent release %s does not match controller %s", release.Version, controllerVersion)
	}
	for _, f := range release.Agents {
		if err := checkAgentFile(filepath.Join(dir, onboard.AgentFile(f.Target)), f); err != nil {
			return nil, fmt.Errorf("agent %s: %w", f.Target, err)
		}
	}
	return release, nil
}

func checkAgentFile(path string, want contracts.AgentReleaseFileV1) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	digest := sha256.New()
	size, err := io.Copy(digest, file)
	if err != nil {
		return err
	}
	if size != want.Size || hex.EncodeToString(digest.Sum(nil)) != want.SHA256 {
		return errors.New("file does not match the signed release")
	}
	return nil
}

type agentUpdateRepository interface {
	OfferAgentUpdate(ctx context.Context, device string, check contracts.AgentUpdateCheckV1, release *AgentRelease) (attempt string, err error)
}

func handleAgentUpdateCheck(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	setNoStoreHeaders(w)
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
	binding, status, _, ok := authenticateMeshPeer(ctx, cfg, peer)
	if !ok {
		http.Error(w, "agent update unavailable", status)
		return
	}
	var check contracts.AgentUpdateCheckV1
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" || r.URL.RawQuery != "" {
		http.Error(w, "invalid agent update check", http.StatusBadRequest)
		return
	}
	if status, _, ok := decodeBoundedMeshJSON(w, r, 2048, &check); !ok || check.Validate() != nil {
		http.Error(w, "invalid agent update check", max(status, http.StatusBadRequest))
		return
	}
	repo, ok := cfg.Repository.(agentUpdateRepository)
	if !ok {
		http.Error(w, "agent update unavailable", http.StatusServiceUnavailable)
		return
	}
	attempt, err := repo.OfferAgentUpdate(ctx, binding.DeviceID, check, cfg.AgentRelease)
	if err != nil {
		http.Error(w, "agent update unavailable", http.StatusServiceUnavailable)
		return
	}
	if check.Failure != nil {
		cfg.Logger.LogAttrs(r.Context(), slog.LevelWarn, "agent update failed",
			slog.String("device_id", binding.DeviceID), slog.String("reason", check.Failure.Reason))
	}
	if attempt == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	offer := contracts.AgentUpdateOfferV1{SchemaVersion: contracts.AgentUpdateOfferV1Version, AttemptID: attempt, Release: cfg.AgentRelease.AgentReleaseV1}
	if check.Installing == attempt {
		offer.Permit = contracts.SignAgentInstall(cfg.AcknowledgementKey, cfg.Now(), binding.DeploymentID, binding.DeviceID, check.Target, check.Version, attempt, offer.Release.Signature)
	}
	writeJSON(w, http.StatusOK, offer)
}

// handleAgentUpdateBinary serves an agent of the signed release. A device
// downloads it in ranges, so a slow link resumes instead of starting again.
func handleAgentUpdateBinary(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	setNoStoreHeaders(w)
	peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if _, status, _, ok := authenticateMeshPeer(ctx, cfg, peer); !ok {
		http.Error(w, "agent update unavailable", status)
		return
	}
	if cfg.AgentRelease == nil {
		http.NotFound(w, r)
		return
	}
	listed, ok := cfg.AgentRelease.File(r.PathValue("target"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	file, err := os.Open(filepath.Join(cfg.AgentRelease.dir, onboard.AgentFile(listed.Target)))
	if err != nil {
		http.Error(w, "agent update unavailable", http.StatusServiceUnavailable)
		return
	}
	defer file.Close()
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(agentUpdateChunkTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		cfg.Logger.WarnContext(r.Context(), "agent update keeps the server write timeout", "error", err)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+listed.SHA256+`"`)
	http.ServeContent(w, r, "", time.Time{}, file)
}

// agentUpdatePolicy is the administrator's choice and the trouble so far.
type agentUpdatePolicy struct {
	window    string
	automatic bool
	approved  string
	resumedAt time.Time
	changedAt *time.Time
	problems  int
}

func (p agentUpdatePolicy) inWindow(now time.Time) bool {
	if p.window == "" {
		return true
	}
	start, end := p.window[:5], p.window[6:]
	at := now.UTC().Format("15:04")
	if start > end {
		return at >= start || at < end
	}
	return at >= start && at < end
}

func (p agentUpdatePolicy) allows(v string) bool { return p.automatic || p.approved == v }
func (p agentUpdatePolicy) paused() bool         { return p.problems >= agentUpdateMaxFailures }

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *PostgresRepository) agentUpdatePolicy(ctx context.Context, q rowQuerier, release string, now time.Time) (agentUpdatePolicy, error) {
	p := agentUpdatePolicy{automatic: true}
	var approved sql.NullString
	var resumed sql.NullTime
	var changed time.Time
	err := q.QueryRowContext(ctx, `SELECT automatic,approved_version,resumed_at,changed_at,window_utc FROM agent_update_policy WHERE deployment_id=$1`, s.deploymentID).
		Scan(&p.automatic, &approved, &resumed, &changed, &p.window)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return p, repositoryUnavailable(err)
	}
	if err == nil {
		changed = changed.UTC()
		p.approved, p.resumedAt, p.changedAt = approved.String, resumed.Time, &changed
	}
	err = q.QueryRowContext(ctx, `SELECT count(*) FROM agent_updates u JOIN device_enrollments e USING (deployment_id,device_id)
		WHERE u.deployment_id=$1 AND u.version=$2 AND e.revoked_at IS NULL AND u.changed_at > $3
		  AND (u.state='failed' OR u.state='installing' AND u.changed_at <= $4)`,
		s.deploymentID, release, p.resumedAt, now.Add(-agentUpdateLease)).Scan(&p.problems)
	if err != nil {
		return p, repositoryUnavailable(err)
	}
	return p, nil
}

// OfferAgentUpdate records what the device reports and returns the attempt it
// may make now, or an empty string.
func (s *PostgresRepository) OfferAgentUpdate(ctx context.Context, device string, check contracts.AgentUpdateCheckV1, release *AgentRelease) (string, error) {
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	// Mesh admission precedes this transaction. Order the decision against
	// revocation and retirement before recording even a failure or check-in.
	var active bool
	err = tx.QueryRowContext(ctx, `SELECT revoked_at IS NULL FROM device_enrollments
		WHERE deployment_id=$1 AND device_id=$2 FOR SHARE`, s.deploymentID, device).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", repositoryUnavailable(err)
	}
	if !active {
		return "", nil
	}
	// Checks run one at a time, so two devices cannot take the last place.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('agent-update:'||$1,0))`, s.deploymentID); err != nil {
		return "", repositoryUnavailable(err)
	}
	now := s.now().UTC()
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_update_devices(deployment_id,device_id,checked_at) VALUES($1,$2,$3)
		ON CONFLICT (deployment_id,device_id) DO UPDATE SET checked_at=EXCLUDED.checked_at`, s.deploymentID, device, now); err != nil {
		return "", repositoryUnavailable(err)
	}
	if check.Failure != nil {
		// An agent can report once and then stop, so this also ends an update
		// that looked installed.
		if _, err := tx.ExecContext(ctx, `UPDATE agent_updates SET state='failed',reason=$4,changed_at=$5
			WHERE deployment_id=$1 AND device_id=$2 AND attempt_id=$3 AND state<>'failed'`,
			s.deploymentID, device, check.Failure.AttemptID, check.Failure.Reason, now); err != nil {
			return "", repositoryUnavailable(err)
		}
	}
	attempt, err := s.offerAgentUpdate(ctx, tx, device, check, release, now)
	if err != nil {
		return "", err
	}
	return attempt, repositoryCommit(tx)
}

func (s *PostgresRepository) offerAgentUpdate(ctx context.Context, tx *sql.Tx, device string, check contracts.AgentUpdateCheckV1, release *AgentRelease, now time.Time) (string, error) {
	if release == nil || !version.Older(check.Version, release.Version) {
		return "", nil
	}
	if _, ok := release.File(check.Target); !ok {
		return "", nil
	}
	policy, err := s.agentUpdatePolicy(ctx, tx, release.Version, now)
	if err != nil || !policy.allows(release.Version) || policy.paused() || !policy.inWindow(now) {
		return "", err
	}
	var attempt, state string
	var changed time.Time
	err = tx.QueryRowContext(ctx, `SELECT attempt_id,state,changed_at FROM agent_updates WHERE deployment_id=$1 AND device_id=$2 AND version=$3`,
		s.deploymentID, device, release.Version).Scan(&attempt, &state, &changed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", repositoryUnavailable(err)
	}
	live := changed.After(now.Add(-agentUpdateLease))
	switch {
	case check.Installing != "":
		if !live || check.Installing != attempt || state != "offered" && state != "installing" {
			return "", nil
		}
		if state == "offered" {
			_, err = tx.ExecContext(ctx, `UPDATE agent_updates SET state='installing',changed_at=$3 WHERE deployment_id=$1 AND attempt_id=$2`, s.deploymentID, attempt, now)
			if err != nil {
				return "", repositoryUnavailable(err)
			}
		}
		return attempt, nil
	case live && (state == "offered" || state == "installing"):
		return attempt, nil
	case changed.After(policy.resumedAt) && (state == "failed" || state == "installing"):
		// This device had its try. An administrator can allow another.
		return "", nil
	}
	var devices, busy int
	err = tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM device_enrollments WHERE deployment_id=$1 AND revoked_at IS NULL),
		(SELECT count(*) FROM agent_updates u JOIN device_enrollments e USING (deployment_id,device_id)
		 WHERE u.deployment_id=$1 AND u.version=$2 AND e.revoked_at IS NULL
		   AND u.state IN ('offered','installing') AND u.changed_at > $3)`,
		s.deploymentID, release.Version, now.Add(-agentUpdateLease)).Scan(&devices, &busy)
	if err != nil {
		return "", repositoryUnavailable(err)
	}
	if busy >= max(1, (devices+agentUpdateShare-1)/agentUpdateShare) {
		return "", nil
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	attempt = hex.EncodeToString(random[:])
	_, err = tx.ExecContext(ctx, `INSERT INTO agent_updates(deployment_id,device_id,version,attempt_id,state,changed_at) VALUES($1,$2,$3,$4,'offered',$5)
		ON CONFLICT (deployment_id,device_id,version) DO UPDATE SET attempt_id=EXCLUDED.attempt_id,state=EXCLUDED.state,reason=NULL,changed_at=EXCLUDED.changed_at`,
		s.deploymentID, device, release.Version, attempt, now)
	if err != nil {
		return "", repositoryUnavailable(err)
	}
	return attempt, nil
}

// AgentUpdateConsole joins the repository with the release this controller serves.
type AgentUpdateConsole struct {
	Repository *PostgresRepository
	Release    *AgentRelease
	// Problem says why Release is nil.
	Problem string
}

// SetAgentUpdatePolicy saves the choice. Approval names a version, so it never
// extends to the release of a later controller.
func (c AgentUpdateConsole) SetAgentUpdatePolicy(ctx context.Context, automatic bool, approve string, issuer, subject string) error {
	if approve != "" && (c.Release == nil || approve != c.Release.Version) {
		return auth.ErrAgentUpdateVersion
	}
	s := c.Repository
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_update_policy(deployment_id,automatic,approved_version,changed_at,changed_by_issuer,changed_by_subject)
		VALUES($1,$2,NULLIF($3,''),$4,$5,$6)
		ON CONFLICT (deployment_id) DO UPDATE SET automatic=EXCLUDED.automatic,approved_version=EXCLUDED.approved_version,
		  changed_at=EXCLUDED.changed_at,changed_by_issuer=EXCLUDED.changed_by_issuer,changed_by_subject=EXCLUDED.changed_by_subject`,
		s.deploymentID, automatic, approve, s.now().UTC(), issuer, subject)
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

// SetAgentUpdateWindow leaves approvals and the failure pause untouched.
func (c AgentUpdateConsole) SetAgentUpdateWindow(ctx context.Context, window, issuer, subject string) error {
	if !auth.AgentUpdateWindowValid(window) {
		return errors.New("invalid agent update window")
	}
	s := c.Repository
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_update_policy(deployment_id,automatic,window_utc,changed_at,changed_by_issuer,changed_by_subject)
		VALUES($1,true,$2,$3,$4,$5)
		ON CONFLICT (deployment_id) DO UPDATE SET window_utc=EXCLUDED.window_utc,changed_at=EXCLUDED.changed_at,
		  changed_by_issuer=EXCLUDED.changed_by_issuer,changed_by_subject=EXCLUDED.changed_by_subject`, s.deploymentID, window, s.now().UTC(), issuer, subject)
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

// RetryAgentUpdates lets every device that had trouble try again.
func (c AgentUpdateConsole) RetryAgentUpdates(ctx context.Context, issuer, subject string) error {
	s := c.Repository
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_update_policy(deployment_id,automatic,resumed_at,changed_at,changed_by_issuer,changed_by_subject)
		VALUES($1,true,$2,$2,$3,$4)
		ON CONFLICT (deployment_id) DO UPDATE SET resumed_at=EXCLUDED.resumed_at,changed_at=EXCLUDED.changed_at,
		  changed_by_issuer=EXCLUDED.changed_by_issuer,changed_by_subject=EXCLUDED.changed_by_subject`, s.deploymentID, s.now().UTC(), issuer, subject)
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

func (c AgentUpdateConsole) AgentUpdates(ctx context.Context, query auth.AgentUpdateQuery) (auth.AgentUpdateReport, error) {
	s, now := c.Repository, c.Repository.now().UTC()
	report := auth.AgentUpdateReport{Problem: c.Problem, Devices: []auth.AgentUpdateDevice{}}
	target := version.Current()
	if c.Release != nil {
		target = c.Release.Version
		report.Version = target
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return report, repositoryUnavailable(err)
	}
	defer tx.Rollback()
	policy, err := s.agentUpdatePolicy(ctx, tx, target, now)
	if err != nil {
		return report, err
	}
	report.Automatic, report.ApprovedVersion, report.ChangedAt = policy.automatic, policy.approved, policy.changedAt
	report.Paused = policy.paused()
	report.WindowUTC, report.OutsideWindow = policy.window, !policy.inWindow(now)
	order := "COALESCE(n.name,a.device_id),a.device_id"
	switch query.Sort {
	case "-device":
		order = "COALESCE(n.name,a.device_id) DESC,a.device_id"
	case "version":
		order = "a.version," + order
	case "-version":
		order = "a.version DESC," + order
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.device_id,COALESCE(n.name,''),a.version,d.checked_at,COALESCE(u.state,''),COALESCE(u.reason,''),u.changed_at
		FROM device_agents a JOIN device_enrollments e USING (deployment_id,device_id)
		LEFT JOIN device_names n USING (deployment_id,device_id)
		LEFT JOIN agent_update_devices d USING (deployment_id,device_id)
		LEFT JOIN agent_updates u ON u.deployment_id=a.deployment_id AND u.device_id=a.device_id AND u.version=$2
		WHERE a.deployment_id=$1 AND e.revoked_at IS NULL ORDER BY `+order, s.deploymentID, target)
	if err != nil {
		return report, repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var d auth.AgentUpdateDevice
		var checked, changed sql.NullTime
		var state string
		if err := rows.Scan(&d.ID, &d.Name, &d.Version, &checked, &state, &d.Reason, &changed); err != nil {
			return report, repositoryUnavailable(err)
		}
		live := changed.Time.After(now.Add(-agentUpdateLease))
		tried := changed.Time.After(policy.resumedAt)
		switch {
		case !version.Older(d.Version, target):
			report.Current++
			continue
		case state == "failed" && tried:
			d.State = auth.AgentUpdateFailed
			report.Failed++
		case state == "installing" && !live && tried:
			d.State, d.Reason = auth.AgentUpdateFailed, "unfinished"
			report.Failed++
		case (state == "offered" && !report.OutsideWindow || state == "installing") && live:
			d.State = auth.AgentUpdateUpdating
			report.Updating++
		case !checked.Valid:
			d.State = auth.AgentUpdateManual
			report.Manual++
		default:
			d.State = auth.AgentUpdateWaiting
			report.Waiting++
		}
		if d.State != auth.AgentUpdateFailed {
			d.Reason = ""
		}
		if query.State != "" && d.State != query.State {
			continue
		}
		report.Matched++
		if report.Matched > query.Offset && len(report.Devices) < query.Limit {
			report.Devices = append(report.Devices, d)
		}
	}
	return report, repositoryRowsError(rows)
}
