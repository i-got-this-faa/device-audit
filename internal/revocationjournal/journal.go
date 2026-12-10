// Package revocationjournal keeps an append-only, authenticated record of the
// actions that stop a device or lower a console role, outside the database.
//
// A restore returns the database to a backup's snapshot, so a revocation made
// after the backup would silently be forgotten and the device admitted again.
// The controller appends one entry to this journal, and fsyncs it, before it
// commits the matching database change. A restore reads the journal and
// re-applies every entry (SEC12 #311).
//
// File format: one JSON object per line, {"entry":{...},"mac":"hex"}. The MAC is
// HMAC-SHA256 under a key derived from the controller's acknowledgement key
// over the exact bytes of "entry". Each entry names the MAC of the one before
// it, so an edit, a deleted or reordered line, or a line from another journal
// breaks the chain. Truncating the end of the file cannot be detected from the
// file alone; a backup records the head it saw and a restore refuses a journal
// shorter than that, and periodic checkpoint entries bound how stale the end can
// be before the drill fails.
//
// The journal holds device IDs, actor subjects and reason references. It holds
// no key and no evidence. It is not secret, but its integrity matters.
package revocationjournal

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// FileName is the journal's name inside its directory.
	FileName = "revocation-journal.log"
	// EntryVersion is the entry layout version.
	EntryVersion = "device-audit.revocation-journal-entry.v1"

	maxLineBytes = 64 << 10
	genesisPrev  = "0000000000000000000000000000000000000000000000000000000000000000"
	keyContext   = "device-audit/revocation-journal/v1"
)

// Kind names what an entry records.
type Kind string

const (
	KindDeviceRevoked Kind = "device_revoked"
	KindDeviceRetired Kind = "device_retired"
	KindDeviceRemoved Kind = "device_removed"
	// KindConsoleRoleSet records a console role binding change, a demotion
	// included. Replaying every entry in order restores the last role.
	KindConsoleRoleSet Kind = "console_role_set"
	// KindInstallerRevoked records an enrollment installer revocation, so a
	// restore cannot make a leaked installer key usable again.
	KindInstallerRevoked Kind = "installer_revoked"
	// KindCheckpoint carries no change. It proves the journal was writable and
	// current at its time.
	KindCheckpoint Kind = "checkpoint"
)

// Entry is one journal record. Fields not used by a kind stay empty.
type Entry struct {
	Version      string    `json:"version"`
	Seq          uint64    `json:"seq"`
	At           time.Time `json:"at"`
	DeploymentID string    `json:"deployment_id"`
	Kind         Kind      `json:"kind"`
	Prev         string    `json:"prev"`

	// Device kinds.
	DeviceID         string `json:"device_id,omitempty"`
	ReasonReference  string `json:"reason_reference,omitempty"`
	EnrollmentSHA256 string `json:"enrollment_sha256,omitempty"`
	// Installer kind.
	InstallerID string `json:"installer_id,omitempty"`
	// Device, installer and role kinds: the authenticated administrator.
	ActorIssuer  string `json:"actor_issuer,omitempty"`
	ActorSubject string `json:"actor_subject,omitempty"`
	// Role kind.
	Issuer    string    `json:"issuer,omitempty"`
	Subject   string    `json:"subject,omitempty"`
	Role      string    `json:"role,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
}

// Head identifies the end of a journal.
type Head struct {
	Seq uint64 `json:"seq"`
	MAC string `json:"mac"`
	At  string `json:"at,omitempty"`
}

// DeriveKey returns the journal MAC key for a controller acknowledgement key.
// The ack key is already a required secret that a backup carries, so restore can
// verify the journal without a new secret. The derivation is domain separated.
func DeriveKey(ackKey ed25519.PrivateKey) ([]byte, error) {
	if len(ackKey) != ed25519.PrivateKeySize {
		return nil, errors.New("the acknowledgement key is not an Ed25519 private key")
	}
	mac := hmac.New(sha256.New, ackKey.Seed())
	mac.Write([]byte(keyContext))
	return mac.Sum(nil), nil
}

// DeriveKeyFromPEM parses a PKCS#8 PEM Ed25519 key, as ack.key is stored.
func DeriveKeyFromPEM(data []byte) ([]byte, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("the acknowledgement key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the acknowledgement key is not PKCS#8: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("the acknowledgement key is not Ed25519")
	}
	return DeriveKey(key)
}

type line struct {
	Entry json.RawMessage `json:"entry"`
	MAC   string          `json:"mac"`
}

func sign(key, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// Contents is a verified journal.
type Contents struct {
	DeploymentID string
	Entries      []Entry
	// MACs holds each entry's authenticator, in the same order as Entries.
	MACs []string
	Head Head
	// Size is the verified length in bytes.
	Size int64
}

// Read verifies a whole journal and returns it. It fails on a bad MAC, a broken
// chain, an out of order or repeated sequence number, a second deployment, an
// unknown field, an incomplete last line, or an entry that fails validation.
func Read(path string, key []byte) (*Contents, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("revocation journal: %w", err)
	}
	defer file.Close()
	return parse(file, key)
}

func parse(r io.Reader, key []byte) (*Contents, error) {
	reader := bufio.NewReaderSize(r, 64<<10)
	contents := &Contents{}
	prev := genesisPrev
	for number := 1; ; number++ {
		raw, err := reader.ReadBytes('\n')
		if err == io.EOF {
			if len(raw) > 0 {
				return nil, fmt.Errorf("revocation journal line %d is incomplete: the journal is truncated or torn", number)
			}
			break
		}
		if err != nil {
			return nil, fmt.Errorf("revocation journal: %w", err)
		}
		if len(raw) > maxLineBytes {
			return nil, fmt.Errorf("revocation journal line %d is too long", number)
		}
		var l line
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&l); err != nil || decoder.More() {
			return nil, fmt.Errorf("revocation journal line %d is not a journal record", number)
		}
		want := sign(key, l.Entry)
		if !hmac.Equal([]byte(want), []byte(l.MAC)) {
			return nil, fmt.Errorf("revocation journal line %d fails authentication: it was edited, or it was written under another key", number)
		}
		var entry Entry
		entryDecoder := json.NewDecoder(bytes.NewReader(l.Entry))
		entryDecoder.DisallowUnknownFields()
		if err := entryDecoder.Decode(&entry); err != nil {
			return nil, fmt.Errorf("revocation journal line %d: %w", number, err)
		}
		if err := entry.validate(); err != nil {
			return nil, fmt.Errorf("revocation journal line %d: %w", number, err)
		}
		if entry.Seq != uint64(number) {
			return nil, fmt.Errorf("revocation journal line %d has sequence %d: an entry was removed, repeated or reordered", number, entry.Seq)
		}
		if entry.Prev != prev {
			return nil, fmt.Errorf("revocation journal line %d does not follow line %d: the chain is broken", number, number-1)
		}
		if contents.DeploymentID == "" {
			contents.DeploymentID = entry.DeploymentID
		} else if entry.DeploymentID != contents.DeploymentID {
			return nil, fmt.Errorf("revocation journal line %d belongs to deployment %q, not %q", number, entry.DeploymentID, contents.DeploymentID)
		}
		prev = l.MAC
		contents.Entries = append(contents.Entries, entry)
		contents.MACs = append(contents.MACs, l.MAC)
		contents.Head = Head{Seq: entry.Seq, MAC: l.MAC, At: entry.At.UTC().Format(time.RFC3339)}
		contents.Size += int64(len(raw))
	}
	if len(contents.Entries) == 0 {
		return nil, errors.New("revocation journal is empty")
	}
	return contents, nil
}

func (e Entry) validate() error {
	if e.Version != EntryVersion {
		return fmt.Errorf("unsupported entry version %q", e.Version)
	}
	if e.At.IsZero() || e.DeploymentID == "" || len(e.Prev) != 64 {
		return errors.New("entry lacks a time, a deployment or a chain link")
	}
	switch e.Kind {
	case KindDeviceRevoked, KindDeviceRetired, KindDeviceRemoved:
		if e.DeviceID == "" || e.ActorIssuer == "" || e.ActorSubject == "" {
			return fmt.Errorf("%s entry lacks a device or an actor", e.Kind)
		}
		if e.Kind == KindDeviceRevoked && len(e.EnrollmentSHA256) != 64 {
			return errors.New("device_revoked entry lacks the enrollment digest")
		}
	case KindInstallerRevoked:
		if len(e.InstallerID) != 32 || e.ActorIssuer == "" || e.ActorSubject == "" {
			return errors.New("installer_revoked entry lacks an installer or an actor")
		}
	case KindConsoleRoleSet:
		if e.Issuer == "" || e.Subject == "" || e.Role == "" || e.ActorIssuer == "" || e.ActorSubject == "" {
			return errors.New("console_role_set entry lacks an issuer, subject, role or actor")
		}
	case KindCheckpoint:
	default:
		return fmt.Errorf("unknown entry kind %q", e.Kind)
	}
	return nil
}

// Journal appends entries to one journal file. It is safe for concurrent use.
type Journal struct {
	mu           sync.Mutex
	file         *os.File
	lock         *os.File
	key          []byte
	deploymentID string
	now          func() time.Time
	head         Head
	prev         string
	failed       error
}

// Options configures Open.
type Options struct {
	Dir          string
	Key          []byte
	DeploymentID string
	Now          func() time.Time
}

// Open opens or creates the journal in Dir for appending. It verifies the whole
// existing file first and refuses to append to one that fails verification or
// belongs to another deployment. A torn final line, left by a crash between a
// partial write and its fsync, is removed: its database change never committed.
func Open(options Options) (*Journal, error) {
	if options.Dir == "" || len(options.Key) == 0 || options.DeploymentID == "" {
		return nil, errors.New("revocation journal needs a directory, a key and a deployment ID")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if err := os.MkdirAll(options.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("revocation journal directory: %w", err)
	}
	lock, err := lockDir(options.Dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(options.Dir, FileName)
	if err := healTornTail(path); err != nil {
		lock.Close()
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		lock.Close()
		return nil, fmt.Errorf("revocation journal: %w", err)
	}
	j := &Journal{file: file, lock: lock, key: options.Key, deploymentID: options.DeploymentID, now: options.Now, prev: genesisPrev}
	info, err := file.Stat()
	if err != nil {
		j.Close()
		return nil, err
	}
	if info.Size() > 0 {
		contents, err := Read(path, options.Key)
		if err != nil {
			j.Close()
			return nil, err
		}
		if contents.DeploymentID != options.DeploymentID {
			j.Close()
			return nil, fmt.Errorf("revocation journal belongs to deployment %q, not %q", contents.DeploymentID, options.DeploymentID)
		}
		j.head, j.prev = contents.Head, contents.Head.MAC
	}
	return j, nil
}

// healTornTail removes bytes after the last newline.
func healTornTail(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("revocation journal: %w", err)
	}
	if len(data) == 0 || data[len(data)-1] == '\n' {
		return nil
	}
	cut := bytes.LastIndexByte(data, '\n') + 1
	return os.Truncate(path, int64(cut))
}

// Append writes one entry and fsyncs it before it returns. A failure poisons the
// journal: later appends fail until the controller restarts and re-verifies it,
// so a half-written record is never followed by a good one.
func (j *Journal) Append(entry Entry) (Head, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failed != nil {
		return Head{}, j.failed
	}
	entry.Version, entry.Seq, entry.Prev = EntryVersion, j.head.Seq+1, j.prev
	entry.DeploymentID = j.deploymentID
	if entry.At.IsZero() {
		entry.At = j.now()
	}
	entry.At = entry.At.UTC().Truncate(time.Microsecond)
	if !entry.CreatedAt.IsZero() {
		entry.CreatedAt = entry.CreatedAt.UTC().Truncate(time.Microsecond)
	}
	if err := entry.validate(); err != nil {
		return Head{}, err
	}
	body, err := json.Marshal(entry)
	if err != nil {
		return Head{}, err
	}
	mac := sign(j.key, body)
	record, err := json.Marshal(line{Entry: body, MAC: mac})
	if err != nil {
		return Head{}, err
	}
	record = append(record, '\n')
	if _, err := j.file.Write(record); err != nil {
		j.failed = fmt.Errorf("revocation journal write failed, restart the controller after fixing the disk: %w", err)
		return Head{}, j.failed
	}
	if err := j.file.Sync(); err != nil {
		j.failed = fmt.Errorf("revocation journal sync failed, restart the controller after fixing the disk: %w", err)
		return Head{}, j.failed
	}
	j.head = Head{Seq: entry.Seq, MAC: mac, At: entry.At.Format(time.RFC3339)}
	j.prev = mac
	return j.head, nil
}

// Head returns the last appended entry.
func (j *Journal) Head() Head {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.head
}

// Healthy reports the error that stopped appends, if any.
func (j *Journal) Healthy() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.failed
}

// Close releases the file and the directory lock.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	err := j.file.Close()
	if j.lock != nil {
		if lockErr := j.lock.Close(); err == nil {
			err = lockErr
		}
	}
	return err
}

// Covers reports whether the journal contains the entry a backup recorded as
// its head: the same sequence number with the same authenticator. A journal that
// is shorter, or from another history, does not.
func (c *Contents) Covers(head Head) bool {
	return head.Seq >= 1 && head.Seq <= uint64(len(c.MACs)) && hmac.Equal([]byte(c.MACs[head.Seq-1]), []byte(head.MAC))
}
