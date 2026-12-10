package controller

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/revocationjournal"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SEC12 #311: the revocation journal.
//
// A restore returns the database to a backup, so a revocation made after the
// backup is forgotten. The controller therefore appends each revocation,
// retirement, removal, installer revocation and console role change to an
// authenticated journal outside the database, and fsyncs it, before it commits
// the database change.
// The journal can hold an entry whose commit then failed. That is the safe
// direction for a device (it is stopped) and is documented for roles.
// A request whose journal entry cannot be written fails, so the controller never
// reports a revocation that the journal does not hold.

// UseRevocationJournal makes every later revocation, retirement and removal
// append to the journal inside its transaction. It must be set before serving.
func (s *PostgresRepository) UseRevocationJournal(journal *revocationjournal.Journal) {
	s.journal = journal
}

func (s *PostgresRepository) journalDevice(kind revocationjournal.Kind, deviceID, reason, enrollmentSHA256 string, at time.Time, issuer, subject string) error {
	if s.journal == nil {
		return nil
	}
	if _, err := s.journal.Append(revocationjournal.Entry{Kind: kind, At: at, DeviceID: deviceID, ReasonReference: reason,
		EnrollmentSHA256: enrollmentSHA256, ActorIssuer: issuer, ActorSubject: subject}); err != nil {
		return repositoryUnavailable(fmt.Errorf("revocation journal: %w", err))
	}
	return nil
}

func (s *PostgresRepository) journalInstaller(installerID string, at time.Time, issuer, subject string) error {
	if s.journal == nil {
		return nil
	}
	if _, err := s.journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindInstallerRevoked, At: at, InstallerID: installerID,
		ActorIssuer: issuer, ActorSubject: subject}); err != nil {
		return repositoryUnavailable(fmt.Errorf("revocation journal: %w", err))
	}
	return nil
}

// RunRevocationJournalCheckpoints appends a checkpoint now and then every
// interval until ctx ends. A checkpoint changes nothing; it lets a restore and
// the DR drill tell a quiet journal from a stale or lost one.
func RunRevocationJournalCheckpoints(ctx context.Context, journal *revocationjournal.Journal, interval time.Duration) {
	checkpoint := func() {
		if _, err := journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint}); err != nil {
			slog.Error("revocation journal checkpoint failed", "error", err)
		}
	}
	checkpoint()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkpoint()
		}
	}
}

// JournalReplayer re-applies journal entries to a restored database. It
// satisfies infra/backup's replay hook and holds the controller's own logic, so
// a replayed revocation is exactly what RevokeDevice would have written.
type JournalReplayer struct{}

// Replay applies every entry in order and returns counts. An entry whose
// effect is already in the database is counted, not repeated. It refuses, and
// names the entry, when the journal contradicts the database: a revocation for a
// device enrolled under a different enrollment digest, a removal with no
// preceding retirement or revocation, or a role history that leaves no admin.
func (JournalReplayer) Replay(ctx context.Context, db *sql.DB, deploymentID string, entries []revocationjournal.Entry) (map[string]int, error) {
	counts := map[string]int{}
	repository := func(at time.Time) *PostgresRepository {
		return &PostgresRepository{db: db, deploymentID: deploymentID, now: func() time.Time { return at }}
	}
	issuers := map[string]bool{}
	for _, entry := range entries {
		if entry.DeploymentID != deploymentID {
			return counts, fmt.Errorf("journal entry %d belongs to deployment %q, not %q", entry.Seq, entry.DeploymentID, deploymentID)
		}
		switch entry.Kind {
		case revocationjournal.KindCheckpoint:
		case revocationjournal.KindDeviceRevoked:
			if err := checkEnrollment(ctx, db, deploymentID, entry); err != nil {
				if errors.Is(err, ErrRepositoryNotFound) {
					counts["device_revocations_not_in_backup"]++
					continue
				}
				return counts, err
			}
			request := contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version, DeviceID: entry.DeviceID, ReasonReference: entry.ReasonReference}
			_, created, err := repository(entry.At).RevokeDevice(ctx, request, entry.ActorIssuer, entry.ActorSubject)
			switch {
			case err == nil && created:
				counts["device_revocations_applied"]++
			case err == nil, errors.Is(err, ErrDeviceRetired), errors.Is(err, ErrRevocationUnrecorded):
				counts["device_revocations_already_present"]++
			default:
				return counts, fmt.Errorf("journal entry %d (revoke %s): %w", entry.Seq, entry.DeviceID, err)
			}
		case revocationjournal.KindDeviceRetired, revocationjournal.KindDeviceRemoved:
			request := DeviceLifecycleRequestV1{SchemaVersion: DeviceLifecycleRequestVersion, DeviceID: entry.DeviceID, ReasonReference: entry.ReasonReference}
			do, applied, present, missing := repository(entry.At).RetireDevice, "device_retirements_applied", "device_retirements_already_present", "device_retirements_not_in_backup"
			if entry.Kind == revocationjournal.KindDeviceRemoved {
				do, applied, present, missing = repository(entry.At).RemoveDevice, "device_removals_applied", "device_removals_already_present", "device_removals_not_in_backup"
			}
			_, created, err := do(ctx, request, entry.ActorIssuer, entry.ActorSubject)
			switch {
			case err == nil && created:
				counts[applied]++
			case err == nil:
				counts[present]++
			case errors.Is(err, ErrRepositoryNotFound):
				counts[missing]++
			case errors.Is(err, ErrDeviceLifecycleConflict) && entry.Kind == revocationjournal.KindDeviceRetired:
				// Already removed in the backup: the later state wins.
				counts[present]++
			default:
				return counts, fmt.Errorf("journal entry %d (%s %s): %w", entry.Seq, strings.TrimPrefix(string(entry.Kind), "device_"), entry.DeviceID, err)
			}
		case revocationjournal.KindInstallerRevoked:
			// Restore replays before migrations run. A backup from before
			// migration 028 has no installer table, so no key to revive.
			var installers bool
			if err := db.QueryRowContext(ctx, `SELECT to_regclass('enrollment_installers') IS NOT NULL`).Scan(&installers); err != nil {
				return counts, fmt.Errorf("journal entry %d (revoke installer %s): %w", entry.Seq, entry.InstallerID, err)
			}
			if !installers {
				counts["installer_revocations_not_in_backup"]++
				continue
			}
			_, created, err := repository(entry.At).RevokeInstaller(ctx, entry.InstallerID, entry.ActorIssuer, entry.ActorSubject)
			switch {
			case err == nil && created:
				counts["installer_revocations_applied"]++
			case err == nil:
				counts["installer_revocations_already_present"]++
			case errors.Is(err, ErrRepositoryNotFound):
				// Created after the backup: the restored database has no key to revoke.
				counts["installer_revocations_not_in_backup"]++
			default:
				return counts, fmt.Errorf("journal entry %d (revoke installer %s): %w", entry.Seq, entry.InstallerID, err)
			}
		case revocationjournal.KindConsoleRoleSet:
			issuers[entry.Issuer] = true
			changed, err := applyRoleEntry(ctx, db, entry)
			if err != nil {
				return counts, fmt.Errorf("journal entry %d (console role): %w", entry.Seq, err)
			}
			if changed {
				counts["console_role_changes_applied"]++
			} else {
				counts["console_role_changes_already_present"]++
			}
		default:
			return counts, fmt.Errorf("journal entry %d has unknown kind %q", entry.Seq, entry.Kind)
		}
	}
	for issuer := range issuers {
		var admins int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM console_role_bindings WHERE issuer=$1 AND role='admin'`, issuer).Scan(&admins); err != nil {
			return counts, err
		}
		if admins == 0 {
			return counts, fmt.Errorf("re-applying the journal would leave issuer %q with no administrator", issuer)
		}
	}
	return counts, nil
}

// checkEnrollment refuses a revocation that names a different enrollment than
// the one the restored database holds for that device ID.
func checkEnrollment(ctx context.Context, db *sql.DB, deploymentID string, entry revocationjournal.Entry) error {
	var digest []byte
	err := db.QueryRowContext(ctx, `SELECT request_sha256 FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2`,
		deploymentID, entry.DeviceID).Scan(&digest)
	if err != nil {
		return repositoryReadError(err)
	}
	if hex.EncodeToString(digest) != entry.EnrollmentSHA256 {
		return fmt.Errorf("journal entry %d revokes device %s under enrollment %s, but the restored database holds a different enrollment", entry.Seq, entry.DeviceID, entry.EnrollmentSHA256)
	}
	return nil
}

func applyRoleEntry(ctx context.Context, db *sql.DB, entry revocationjournal.Entry) (bool, error) {
	if entry.Role != "admin" && entry.Role != "viewer" {
		return false, fmt.Errorf("unknown console role %q", entry.Role)
	}
	created := entry.CreatedAt
	if created.IsZero() {
		created = entry.At
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var existing string
	err = tx.QueryRowContext(ctx, `SELECT role FROM console_role_bindings WHERE issuer=$1 AND subject=$2 FOR UPDATE`, entry.Issuer, entry.Subject).Scan(&existing)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err == nil && existing == entry.Role {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO console_role_bindings (issuer, subject, role, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (issuer, subject) DO UPDATE SET role = EXCLUDED.role, updated_at = EXCLUDED.updated_at`,
		entry.Issuer, entry.Subject, entry.Role, created, entry.At); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
