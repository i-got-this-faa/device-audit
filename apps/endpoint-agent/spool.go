package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	evidenceLogFile     = "signed-evidence.jsonl" // pre-spool service files
	maxSpoolRecordBytes = 400 << 10
	spoolLegacyTail     = "spool.legacy-tail"
	spoolImported       = "spool.imported"
	spoolPending        = "spool.pending"
	startupAttempt      = "spool.startup-attempt"
	spoolRetired        = "spool.acknowledged"
	defaultSpoolRecords = 4096
	maxSpoolRecords     = 65536
)

var errEvidenceFull = errors.New("signed evidence spool full; retained queued records and rejected new evidence")

type spoolRecord struct {
	sequence uint64
	size     int64
}

// The spool lock serializes disk mutations. The caller holds the identity lock so sequences are reserved by one process.
type evidenceSpool struct {
	mu                        sync.Mutex
	root                      *os.Root
	lock                      *os.File
	writeRecord               func(*os.File, []byte) (int, error)
	key                       ed25519.PublicKey
	receipt                   contracts.EnrollmentAcceptedV1
	queue                     []spoolRecord
	acknowledged              uint64
	archivedThrough           uint64
	archiveBytes              int64
	archiveRecords            int
	legacyMore, recoveredTail bool
	size, maxBytes            int64
	maxRecords                int
	failed                    bool
}

func recordName(seq uint64) string { return fmt.Sprintf("spool-%016d.json", seq) }

func spoolSequence(name, prefix string) (uint64, bool) {
	value, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return 0, false
	}
	value, ok = strings.CutSuffix(value, ".json")
	seq, err := strconv.ParseUint(value, 10, 64)
	return seq, ok && err == nil && name == fmt.Sprintf("%s%016d.json", prefix, seq)
}

func openEvidenceSpool(dir string, maxBytes int64, maxRecords int, key ed25519.PublicKey, receipt contracts.EnrollmentAcceptedV1) (*evidenceSpool, error) {
	if maxRecords == 0 {
		maxRecords = defaultSpoolRecords
	}
	if err := validateSpoolDirectory(dir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("open evidence spool directory")
	}
	s := &evidenceSpool{root: root, writeRecord: (*os.File).Write, key: key, receipt: receipt, maxBytes: maxBytes, maxRecords: maxRecords}
	s.lock, err = s.acquire()
	if err != nil {
		root.Close()
		return nil, err
	}
	if err := s.recover(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *evidenceSpool) close() {
	s.lock.Close()
	s.root.Close()
}

func (s *evidenceSpool) acquire() (*os.File, error) {
	const name = "spool.lock"
	if info, err := s.root.Lstat(name); (err == nil && !info.Mode().IsRegular()) || (err != nil && !errors.Is(err, os.ErrNotExist)) {
		return nil, errors.New("unsafe evidence spool lock")
	}
	file, err := s.root.OpenFile(name, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, errors.New("open evidence spool lock")
	}
	if validateSpoolFile(file) != nil || lockSpoolFile(file) != nil {
		file.Close()
		return nil, errors.New("unsafe or already locked evidence spool")
	}
	return file, nil
}

func (s *evidenceSpool) recover() error {
	if _, envelope, err := s.read(spoolRetired); err == nil {
		s.acknowledged = envelope.Sequence
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("corrupt acknowledged spool record")
	}
	dir, err := s.root.Open(".")
	if err != nil {
		return errors.New("list evidence spool")
	}
	defer dir.Close()
	for {
		names, err := dir.Readdirnames(128)
		for _, name := range names {
			if strings.HasPrefix(strings.ToLower(name), "expired-") {
				if err := s.recoverArchived(name); err != nil {
					return err
				}
				continue
			}
			if !strings.HasPrefix(strings.ToLower(name), "spool-") {
				continue
			}
			seq, ok := spoolSequence(name, "spool-")
			data, envelope, readErr := s.read(name)
			if !ok || readErr != nil || envelope.Sequence != seq {
				return fmt.Errorf("corrupt or out-of-order evidence spool record at sequence %d", seq)
			}
			s.size += int64(len(data))
			s.queue = append(s.queue, spoolRecord{seq, int64(len(data))})
			if len(s.queue) > maxSpoolRecords || s.size > maxEvidenceCap {
				return errors.New("spool exceeds supported recovery bounds")
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errors.New("list evidence spool records")
		}
	}
	slices.SortFunc(s.queue, func(a, b spoolRecord) int {
		return cmp.Compare(a.sequence, b.sequence)
	})
	if len(s.queue) > 0 && s.queue[0].sequence <= s.settledThrough() {
		return errors.New("spool record overlaps acknowledged or archived evidence")
	}
	if err := s.removeRecoverable(spoolPending); err != nil {
		return err
	}
	if err := s.importLegacy(); err != nil {
		return err
	}
	tail, err := s.openRegular(spoolLegacyTail)
	if err == nil {
		tail.Close()
		s.recoveredTail = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("unsafe preserved legacy tail")
	}
	return s.removeRecoverable(spoolImported)
}

func (s *evidenceSpool) recoverArchived(name string) error {
	seq, ok := spoolSequence(name, "expired-")
	data, envelope, err := s.read(name)
	if !ok || err != nil || envelope.Sequence != seq {
		return errors.New("corrupt archived evidence")
	}
	s.archiveBytes += int64(len(data))
	s.archiveRecords++
	if s.archiveRecords > maxSpoolRecords || s.archiveBytes > maxEvidenceCap {
		return errors.New("expired evidence archive exceeds recovery bounds")
	}
	s.archivedThrough = max(s.archivedThrough, seq)
	return nil
}

func (s *evidenceSpool) settledThrough() uint64 {
	return max(s.acknowledged, s.archivedThrough)
}

func (s *evidenceSpool) openRegular(name string) (*os.File, error) {
	info, err := s.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("spool record is not a regular file")
	}
	f, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}
	got, err := f.Stat()
	if err != nil || !os.SameFile(info, got) || validateSpoolFile(f) != nil {
		f.Close()
		return nil, errors.New("unsafe spool record")
	}
	return f, nil
}

func (s *evidenceSpool) verify(data []byte) (contracts.EvidenceEnvelopeV1, error) {
	var e contracts.EvidenceEnvelopeV1
	if json.Unmarshal(data, &e) != nil || e.VerifySignature(s.key) != nil ||
		e.DeviceID != s.receipt.DeviceID || e.DeploymentID != s.receipt.DeploymentID || e.SigningKeyID != s.receipt.SigningKeyID {
		return e, errors.New("invalid signed spool record")
	}
	return e, nil
}

func (s *evidenceSpool) read(name string) ([]byte, contracts.EvidenceEnvelopeV1, error) {
	f, err := s.openRegular(name)
	if err != nil {
		return nil, contracts.EvidenceEnvelopeV1{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSpoolRecordBytes+1))
	if err != nil || len(data) > maxSpoolRecordBytes {
		return nil, contracts.EvidenceEnvelopeV1{}, errors.New("read bounded spool record")
	}
	if !bytes.HasSuffix(data, []byte{'\n'}) {
		return nil, contracts.EvidenceEnvelopeV1{}, errors.New("committed spool record has no final newline")
	}
	e, err := s.verify(data)
	return data, e, err
}

// Migration preserves the entire legacy line as stored. A partial migration
// resumes by comparing already committed copies byte for byte.
func (s *evidenceSpool) importLegacy() error {
	s.legacyMore = false
	f, err := s.openRegular(evidenceLogFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("open legacy evidence for migration")
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, maxSpoolRecordBytes+1)
	last := uint64(0)
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, io.EOF) && len(line) <= maxSpoolRecordBytes {
			if len(line) > 0 {
				if err := s.preserveLegacyTail(line); err != nil {
					return err
				}
			}
			break
		}
		if err != nil || len(line) > maxSpoolRecordBytes {
			return errors.New("legacy evidence contains an unreadable or oversized record; preserve for recovery")
		}
		e, err := s.verify(line)
		if err != nil || e.Sequence <= last {
			return errors.New("legacy evidence contains a corrupt or out-of-order record")
		}
		last = e.Sequence
		if last <= s.settledThrough() {
			continue
		}
		if existing, _, err := s.read(recordName(last)); err == nil {
			if !bytes.Equal(existing, line) {
				return errors.New("legacy evidence differs from previously migrated bytes")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return errors.New("inspect migrated evidence")
		} else if len(s.queue) >= s.maxRecords || int64(len(line)) > s.maxBytes-s.size {
			s.legacyMore = true
			return nil
		} else if err := s.commitRecord(line, last); err != nil {
			return fmt.Errorf("import legacy evidence: %w", err)
		}
	}
	if err := f.Close(); err != nil {
		return errors.New("close legacy evidence before migration commit")
	}
	// Rename the source out of the active namespace before any dequeue.
	if err := commitSpoolRename(s.root, evidenceLogFile, spoolImported); err != nil {
		return errors.New("commit legacy evidence migration")
	}
	return s.removeRecoverable(spoolImported)
}

func (s *evidenceSpool) preserveLegacyTail(data []byte) error {
	file, err := s.openRegular(spoolLegacyTail)
	if err == nil {
		existing, readErr := io.ReadAll(io.LimitReader(file, maxSpoolRecordBytes+1))
		file.Close()
		if readErr != nil || !bytes.Equal(existing, data) {
			return errors.New("existing quarantine differs from torn legacy tail")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("open legacy quarantine")
	} else if s.stageRecord(data) != nil || commitSpoolRename(s.root, spoolPending, spoolLegacyTail) != nil {
		return errors.New("preserve torn legacy tail")
	}
	s.recoveredTail = true
	return nil
}

func (s *evidenceSpool) removeRecoverable(name string) error {
	info, err := s.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || s.root.Remove(name) != nil {
		return errors.New("unsafe spool staging file")
	}
	return nil
}

func (s *evidenceSpool) lastSequence() uint64 {
	if len(s.queue) == 0 {
		return s.settledThrough()
	}
	return s.queue[len(s.queue)-1].sequence
}

func (s *evidenceSpool) append(envelope contracts.EvidenceEnvelopeV1) error {
	data, err := json.Marshal(envelope)
	if err != nil {
		return errors.New("encode spool record")
	}
	if _, err := s.verify(data); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendBytes(append(data, '\n'), envelope.Sequence)
}

func (s *evidenceSpool) appendBytes(data []byte, seq uint64) error {
	if len(data) > maxSpoolRecordBytes {
		return errors.New("signed envelope exceeds spool record bound")
	}
	if s.legacyMore || len(s.queue) >= s.maxRecords || int64(len(data)) > s.maxBytes-s.size {
		return errEvidenceFull
	}
	return s.commitRecord(data, seq)
}

func (s *evidenceSpool) commitRecord(data []byte, seq uint64) error {
	if s.failed || seq <= s.lastSequence() {
		return errors.New("spool unavailable or sequence did not increase")
	}
	s.failed = true // an uncertain write requires recovery before further mutations
	if err := s.stageRecord(data); err != nil {
		return err
	}
	spoolStage("append-staged")
	if err := commitSpoolRename(s.root, spoolPending, recordName(seq)); err != nil {
		return fmt.Errorf("commit spool record: %w", err)
	}
	spoolStage("append-committed")
	s.queue = append(s.queue, spoolRecord{seq, int64(len(data))})
	s.size += int64(len(data))
	s.failed = false
	return nil
}

func (s *evidenceSpool) stageRecord(data []byte) error {
	file, err := s.root.OpenFile(spoolPending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("stage spool record: %w", err)
	}
	writeErr := validateSpoolFile(file)
	if writeErr == nil {
		_, writeErr = s.writeRecord(file, data)
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return fmt.Errorf("flush staged spool record: %w", err)
	}
	return nil
}

var spoolStage = func(string) {}

func (s *evidenceSpool) head() ([]byte, contracts.EvidenceEnvelopeV1, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.headLocked()
}

func (s *evidenceSpool) headLocked() ([]byte, contracts.EvidenceEnvelopeV1, error) {
	if s.failed {
		return nil, contracts.EvidenceEnvelopeV1{}, errors.New("spool needs recovery")
	}
	if len(s.queue) == 0 && s.legacyMore {
		if err := s.importLegacy(); err != nil {
			s.failed = true
			return nil, contracts.EvidenceEnvelopeV1{}, err
		}
	}
	if len(s.queue) == 0 {
		return nil, contracts.EvidenceEnvelopeV1{}, io.EOF
	}
	head := s.queue[0]
	data, envelope, err := s.read(recordName(head.sequence))
	if err != nil || envelope.Sequence != head.sequence || int64(len(data)) != head.size {
		return nil, contracts.EvidenceEnvelopeV1{}, fmt.Errorf("corrupt spool head at sequence %d", head.sequence)
	}
	return data, envelope, nil
}

func (s *evidenceSpool) acknowledge(key ed25519.PublicKey, ack contracts.AcknowledgementV1) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, envelope, err := s.headLocked()
	if err != nil {
		return err
	}
	if ack.Status != "accepted" || ack.VerifyForEvidence(key, envelope) != nil {
		return errors.New("a verified accepted acknowledgement for the spool head is required")
	}
	s.failed = true
	spoolStage("dequeue-staged")
	// This move both retires the record and advances the durable high-water
	// mark. Recovery sees either the intact head or the intact retired record.
	if err := commitSpoolRename(s.root, recordName(envelope.Sequence), spoolRetired); err != nil {
		return errors.New("commit spool acknowledgement")
	}
	spoolStage("dequeue-committed")
	s.acknowledged = envelope.Sequence
	s.size -= s.queue[0].size
	s.queue = s.queue[1:]
	s.failed = false
	return nil
}

func (s *evidenceSpool) archiveExpired(now time.Time) (string, error) {
	return s.archiveExpiredSequence(now, 0)
}

func (s *evidenceSpool) archiveExpiredSequence(now time.Time, expected uint64) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, envelope, err := s.headLocked()
	if err != nil {
		return "", err
	}
	if expected != 0 && envelope.Sequence != expected {
		return "", errors.New("expired spool head changed")
	}
	expiry, err := time.Parse(time.RFC3339, envelope.ExpiresAt)
	if err != nil || now.Before(expiry) {
		return "", errors.New("only an expired spool head may be archived")
	}
	if s.archiveRecords >= maxSpoolRecords || int64(len(data)) > maxEvidenceCap-s.archiveBytes {
		return "", errors.New("expired evidence archive is full; export older archives before retrying")
	}
	name := fmt.Sprintf("expired-%016d.json", envelope.Sequence)
	s.failed = true
	if err := commitSpoolRename(s.root, recordName(envelope.Sequence), name); err != nil {
		return "", errors.New("commit expired spool archive")
	}
	s.archivedThrough = envelope.Sequence
	s.archiveBytes += int64(len(data))
	s.archiveRecords++
	s.size -= s.queue[0].size
	s.queue = s.queue[1:]
	s.failed = false
	return name, nil
}

// discardHead deletes the head if it still has this sequence.
func (s *evidenceSpool) discardHead(seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return errors.New("spool needs recovery")
	}
	if len(s.queue) == 0 || s.queue[0].sequence != seq {
		return nil
	}
	s.failed = true
	if err := s.root.Remove(recordName(seq)); err != nil {
		return fmt.Errorf("discard spool head: %w", err)
	}
	if err := syncDirectory(s.root); err != nil {
		return fmt.Errorf("sync spool directory after discard: %w", err)
	}
	s.size -= s.queue[0].size
	s.queue = s.queue[1:]
	s.failed = false
	return nil
}

// passed reports whether the queue no longer holds this record. A full daemon
// queue can drop its head while that head is being sent.
func (s *evidenceSpool) passed(seq uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed && !s.legacyMore && (len(s.queue) == 0 || s.queue[0].sequence > seq)
}

// replaceIncompatibleHead durably enqueues a freshly signed downgrade
// replacement at the tail of the spool and removes the incompatible head that
// was rejected by a downgraded controller. Committing the replacement before
// removing the old head keeps crash recovery monotonic and lossless.
func (s *evidenceSpool) replaceIncompatibleHead(rejectedSeq uint64, replacement contracts.EvidenceEnvelopeV1) error {
	raw, err := json.Marshal(replacement)
	if err != nil {
		return errors.New("encode replacement spool record")
	}
	if _, err := s.verify(raw); err != nil {
		return err
	}
	data := append(raw, '\n')
	if len(data) > maxSpoolRecordBytes {
		return errors.New("replacement envelope exceeds spool record bound")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.legacyMore || len(s.queue) == 0 || s.queue[0].sequence != rejectedSeq {
		return errors.New("incompatible spool head is unavailable for replacement")
	}
	if replacement.Sequence <= s.lastSequence() {
		return errors.New("replacement sequence did not increase")
	}
	newSize := s.size - s.queue[0].size + int64(len(data))
	if newSize > s.maxBytes {
		return errEvidenceFull
	}
	s.failed = true
	if err := s.stageRecord(data); err != nil {
		return err
	}
	if err := commitSpoolRename(s.root, spoolPending, recordName(replacement.Sequence)); err != nil {
		return fmt.Errorf("commit replacement spool record: %w", err)
	}
	if err := s.root.Remove(recordName(rejectedSeq)); err != nil {
		return fmt.Errorf("remove incompatible spool head: %w", err)
	}
	if err := syncDirectory(s.root); err != nil {
		return fmt.Errorf("sync spool directory after head replacement: %w", err)
	}
	s.size = newSize
	s.queue = append(s.queue[1:], spoolRecord{replacement.Sequence, int64(len(data))})
	s.failed = false
	return nil
}

// Only the head can be in flight. Persist its sequence before exposing a
// startup sample to a sender. A crash before transmission is ambiguous too.
func (s *evidenceSpool) markStartupAttempt(e contracts.EvidenceEnvelopeV1) (bool, error) {
	raw, err := base64.StdEncoding.DecodeString(e.PayloadBase64)
	if err != nil {
		return false, err
	}
	var payload struct {
		Startup json.RawMessage `json:"startup"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || payload.Startup == nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || len(s.queue) == 0 || s.queue[0].sequence != e.Sequence {
		return false, errors.New("startup spool head changed")
	}
	f, err := s.openRegular(startupAttempt)
	if err == nil {
		b, err := io.ReadAll(io.LimitReader(f, 64))
		f.Close()
		body, valid := verifyChecksum(b)
		last, parseErr := strconv.ParseUint(string(body), 10, 64)
		if err != nil || !valid || parseErr != nil || last == 0 || last > e.Sequence {
			return false, errors.New("invalid startup attempt sequence")
		}
		if last == e.Sequence {
			return true, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	s.failed = true
	if err := s.stageRecord(checksummed([]byte(strconv.FormatUint(e.Sequence, 10)))); err != nil {
		return false, err
	}
	if err := commitSpoolRename(s.root, spoolPending, startupAttempt); err != nil {
		return false, err
	}
	s.failed = false
	return false, nil
}
