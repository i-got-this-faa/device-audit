package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/revocationjournal"
)

// Replayer re-applies revocation journal entries to a restored database. The
// controller supplies it, so a replayed revocation uses the controller's own
// code. It returns counts by outcome.
type Replayer interface {
	Replay(ctx context.Context, db *sql.DB, deploymentID string, entries []revocationjournal.Entry) (map[string]int, error)
}

// JournalReport is what a restore found in the revocation journal and did.
type JournalReport struct {
	Entries int    `json:"entries"`
	HeadSeq uint64 `json:"head_seq"`
	HeadAt  string `json:"head_at"`
	// BackupHeadSeq is the head the backup recorded; zero when the backup was
	// taken without a journal, which a restore accepts but cannot cross-check.
	BackupHeadSeq uint64 `json:"backup_head_seq"`
	// EntriesAfterBackup counts entries past the backup's head.
	EntriesAfterBackup int            `json:"entries_after_backup"`
	Applied            map[string]int `json:"applied,omitempty"`
	// Missing is true when the operator restored without a journal, so every
	// revocation made after the backup must be repeated by hand.
	Missing bool `json:"journal_missing,omitempty"`
}

// readJournal verifies the journal in dir under the key derived from the ack
// key at ackKeyPath.
func readJournal(dir, ackKeyPath string) (*revocationjournal.Contents, error) {
	pem, err := os.ReadFile(ackKeyPath)
	if err != nil {
		return nil, fmt.Errorf("revocation journal key: %w", err)
	}
	key, err := revocationjournal.DeriveKeyFromPEM(pem)
	if err != nil {
		return nil, err
	}
	return revocationjournal.Read(filepath.Join(dir, revocationjournal.FileName), key)
}

// checkJournal verifies the journal before the database is touched: it must
// authenticate, belong to the backup's deployment, and contain the head the
// backup recorded. It returns the report so far.
func checkJournal(dir, ackKeyPath string, manifest Manifest) (*revocationjournal.Contents, *JournalReport, error) {
	contents, err := readJournal(dir, ackKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("the revocation journal is refused, and the database was not touched: %w", err)
	}
	if contents.DeploymentID != manifest.DeploymentID {
		return nil, nil, fmt.Errorf("the revocation journal belongs to deployment %q but the backup to %q: it is another deployment's journal; the database was not touched", contents.DeploymentID, manifest.DeploymentID)
	}
	report := &JournalReport{Entries: len(contents.Entries), HeadSeq: contents.Head.Seq, HeadAt: contents.Head.At}
	if manifest.Journal != nil {
		if !contents.Covers(*manifest.Journal) {
			return nil, nil, fmt.Errorf("the revocation journal ends at entry %d but the backup was taken when the journal held entry %d: the journal was truncated, replaced or is from another history; the database was not touched",
				contents.Head.Seq, manifest.Journal.Seq)
		}
		report.BackupHeadSeq = manifest.Journal.Seq
		report.EntriesAfterBackup = len(contents.Entries) - int(manifest.Journal.Seq)
	}
	return contents, report, nil
}

// journalAge is how stale the journal's last entry is.
func journalAge(contents *revocationjournal.Contents, now time.Time) (time.Duration, error) {
	last := contents.Entries[len(contents.Entries)-1].At
	if last.After(now.Add(time.Minute)) {
		return 0, errors.New("the revocation journal's last entry is dated in the future: check the clocks")
	}
	return now.Sub(last), nil
}
