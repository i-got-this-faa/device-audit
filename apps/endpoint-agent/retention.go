package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// PKG04 #137: uninstall chooses one local retention policy and reinstall
// follows it. keep leaves device keys, the local model and queued evidence
// in place. purge removes those three classes and nothing else. Neither
// policy contacts the controller, so an offline uninstall can finish, and
// neither policy clears a server retirement. A revoked_key rejection is how
// the endpoint learns that admission has ended: retirement uses the same
// admission flag as revocation. The endpoint then refuses to sample or to
// present that identity again.

const (
	localRetentionSchema = "device-audit.local-retention.v1"
	admissionEndedSchema = "device-audit.admission-ended.v1"
	retentionFile        = "retention.json"
	admissionEndedFile   = "admission-ended.json"
	retentionKeep        = "keep"
	retentionPurge       = "purge"
	retentionRetained    = "retained"
	retentionPurged      = "purged"
	reinstallResume      = "resume_retained"
	reinstallEnroll      = "enroll_new"
	classKeys            = "keys"
	classModel           = "model"
	classQueued          = "queued_evidence"
	classOperational     = "operational"
)

var admissionEndedBody = []byte("{\"schema_version\":\"" + admissionEndedSchema + "\",\"reason\":\"revoked_key\"}\n")

var (
	slotFileRe       = regexp.MustCompile(`^inference-slot-[1-3]-(manifest|artifact|evaluation)\.json(\.tmp)?$`)
	queuedIdentityRe = regexp.MustCompile(`^(?:diagnostic-(?:active|acknowledged)\.json(?:\.tmp)?|diagnostic-[0-9a-f]{64}\.(?:evidence|claim)(?:\.tmp)?|diagnostic-authority-(?:[0-9a-f]{64}|ed25519:[0-9a-f]{64})\.sequence(?:\.tmp)?|federated-update-[0-9a-f]{64}\.json(?:\.tmp)?)$`)
)

// localRetentionRecord is the administrator-readable result of one uninstall.
// It names the policy and the three classes. It has no device identifier,
// key material, log line or evidence bytes.
type localRetentionRecord struct {
	SchemaVersion  string `json:"schema_version"`
	Policy         string `json:"policy"`
	Keys           string `json:"keys"`
	Model          string `json:"model"`
	QueuedEvidence string `json:"queued_evidence"`
	AppliedAt      string `json:"applied_at"`
}

func (r localRetentionRecord) validate() error {
	if r.SchemaVersion != localRetentionSchema || (r.Policy != retentionKeep && r.Policy != retentionPurge) {
		return errors.New("invalid local retention record")
	}
	for _, value := range []string{r.Keys, r.Model, r.QueuedEvidence} {
		if value != retentionRetained && value != retentionPurged {
			return errors.New("invalid local retention record")
		}
	}
	if _, err := time.Parse(time.RFC3339, r.AppliedAt); err != nil {
		return errors.New("invalid local retention record")
	}
	if r.Policy == retentionKeep && (r.Keys != retentionRetained || r.Model != retentionRetained || r.QueuedEvidence != retentionRetained) {
		return errors.New("invalid local retention record")
	}
	if r.Policy == retentionPurge && (r.Keys != retentionPurged || r.Model != retentionPurged || r.QueuedEvidence != retentionPurged) {
		return errors.New("invalid local retention record")
	}
	return nil
}

func retentionPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), retentionFile)
}

// applyLocalRetention stops nothing by itself. The caller has already stopped
// the service. This refuses to change files while the evidence spool lock is
// held, so a still-running worker cannot be declared uninstalled.
func applyLocalRetention(configPath, policy string) (localRetentionRecord, error) {
	var record localRetentionRecord
	if policy != retentionKeep && policy != retentionPurge {
		return record, errors.New("local retention must be keep or purge")
	}
	cfg, err := loadServiceConfig(configPath)
	if err != nil {
		return record, err
	}
	if err := requireWorkersStopped(cfg.EvidenceDir); err != nil {
		return record, err
	}
	existing, found, err := readLocalRetention(retentionPath(configPath))
	if err != nil {
		return record, err
	}
	if found && existing.Policy == retentionPurge && policy == retentionKeep {
		return record, errors.New("purged local identity cannot be restored by a later keep")
	}
	if policy == retentionPurge {
		if err := purgeLocalState(cfg); err != nil {
			return record, err
		}
	}
	record = localRetentionRecord{
		SchemaVersion: localRetentionSchema, Policy: policy, AppliedAt: time.Now().UTC().Format(time.RFC3339),
		Keys: retentionRetained, Model: retentionRetained, QueuedEvidence: retentionRetained,
	}
	if policy == retentionPurge {
		record.Keys, record.Model, record.QueuedEvidence = retentionPurged, retentionPurged, retentionPurged
	}
	if err := writeLocalRetention(retentionPath(configPath), record); err != nil {
		return record, err
	}
	return record, nil
}

// planReinstall reports whether a later install may resume the retained
// identity or must enroll a new one. A server-ended admission is refused.
// The plan does not enroll, start a worker, or write to the controller.
func planReinstall(configPath string) (string, error) {
	cfg, err := loadServiceConfig(configPath)
	if err != nil {
		return "", err
	}
	if err := refuseEndedAdmission(cfg.EvidenceDir); err != nil {
		return "", err
	}
	keys, err := keyMaterialPresent(filepath.Join(cfg.StateDir, keyFile))
	if err != nil {
		return "", err
	}
	existing, found, err := readLocalRetention(retentionPath(configPath))
	if err != nil {
		return "", err
	}
	if keys {
		if found && existing.Policy == retentionPurge {
			return "", errors.New("purged retention record still has local keys")
		}
		return reinstallResume, nil
	}
	if found && existing.Policy == retentionKeep {
		return "", errors.New("retained identity is missing")
	}
	return reinstallEnroll, nil
}

func keyMaterialPresent(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		// A private identity directory denies an administrator listing on
		// Windows. That is retained key material, not an absent identity.
		if errors.Is(err, os.ErrPermission) {
			return true, nil
		}
		return false, errors.New("inspect local identity keys")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, errors.New("local identity keys are not a regular file")
	}
	return true, nil
}

func requireWorkersStopped(evidenceDir string) error {
	info, err := os.Lstat(evidenceDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("open evidence directory")
	}
	lockPath := filepath.Join(evidenceDir, "spool.lock")
	info, err = os.Lstat(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("unsafe evidence spool lock")
	}
	file, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		return errors.New("open evidence spool lock")
	}
	defer file.Close()
	if lockSpoolFile(file) != nil {
		return errors.New("endpoint worker still running")
	}
	return nil
}

func purgeLocalState(cfg serviceConfig) error {
	identity, err := classifiedFiles(cfg.StateDir, identityClass)
	if err != nil {
		return err
	}
	evidence, err := classifiedFiles(cfg.EvidenceDir, evidenceClass)
	if err != nil {
		return err
	}
	models, err := modelFiles(cfg)
	if err != nil {
		return err
	}
	for _, path := range append(append(identity, evidence...), models...) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("remove local endpoint file")
		}
	}
	return nil
}

func classifiedFiles(dir string, class func(string) (string, bool)) ([]string, error) {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("open endpoint state directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("list endpoint state directory")
	}
	var remove []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to purge %s: %s is not an endpoint file", dir, name)
		}
		kind, ok := class(name)
		if !ok {
			return nil, fmt.Errorf("refusing to purge %s: %s is not an endpoint file", dir, name)
		}
		if kind == classOperational {
			continue
		}
		remove = append(remove, filepath.Join(dir, name))
	}
	return remove, nil
}

func identityClass(name string) (string, bool) {
	switch name {
	case keyFile, "scope.json", receiptFile, sequenceFile, sequenceTempFile:
		return classKeys, true
	case modelActivationFile, modelActivationFile + ".tmp", stagedModelFile, stagedModelFile + ".tmp",
		"federated-training.state", "federated-training.state.tmp":
		return classModel, true
	case "identity.lock", "mesh-address", errorPositionsFile, errorPositionsTempFile:
		return classOperational, true
	}
	if slotFileRe.MatchString(name) {
		return classModel, true
	}
	if queuedIdentityRe.MatchString(name) {
		return classQueued, true
	}
	return "", false
}

func evidenceClass(name string) (string, bool) {
	switch name {
	case "spool.pending", "spool.acknowledged", "spool.imported", "spool.legacy-tail", evidenceLogFile:
		return classQueued, true
	case admissionEndedFile:
		return classKeys, true
	case "spool.lock", serviceLogFile, serviceLogFile + ".previous":
		return classOperational, true
	}
	if strings.HasPrefix(name, "sampling-report-") && strings.HasSuffix(name, ".json") {
		return classOperational, true
	}
	if strings.HasPrefix(name, "spool-") && strings.HasSuffix(name, ".json") {
		return classQueued, true
	}
	if strings.HasPrefix(name, "expired-") && strings.HasSuffix(name, ".json") {
		return classQueued, true
	}
	return "", false
}

func modelFiles(cfg serviceConfig) ([]string, error) {
	if cfg.Inference == nil {
		return nil, nil
	}
	dirs := map[string]struct{}{}
	for _, path := range cfg.Inference.paths() {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("inspect local model file")
		}
		dir := filepath.Dir(path)
		if filepath.Base(dir) != "model" && !within(cfg.StateDir, path) {
			return nil, errors.New("refusing to purge a model path outside the endpoint model directory")
		}
		dirs[dir] = struct{}{}
	}
	var remove []string
	for dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, errors.New("list local model directory")
		}
		for _, entry := range entries {
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !knownModelFile(entry.Name()) {
				return nil, fmt.Errorf("refusing to purge %s: %s is not a local model file", dir, entry.Name())
			}
			remove = append(remove, filepath.Join(dir, entry.Name()))
		}
	}
	return remove, nil
}

func knownModelFile(name string) bool {
	switch name {
	case "manifest.json", "artifact.json", "publisher.pem", "evaluation.json", "staged-evaluation.json":
		return true
	}
	return false
}

func readLocalRetention(path string) (localRetentionRecord, bool, error) {
	var record localRetentionRecord
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return record, false, nil
	}
	if err != nil {
		return record, false, errors.New("open local retention record")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(data) > 4096 {
		return record, false, errors.New("local retention record is unreadable or too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&record) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF || record.validate() != nil {
		return record, false, errors.New("invalid local retention record")
	}
	return record, true, nil
}

func writeLocalRetention(path string, record localRetentionRecord) error {
	if record.validate() != nil {
		return errors.New("invalid local retention record")
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return errors.New("encode local retention record")
	}
	data = append(data, '\n')
	temp := path + ".tmp"
	file, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return errors.New("write local retention record")
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		os.Remove(temp)
		return errors.New("write local retention record")
	}
	if err := os.Rename(temp, path); err != nil {
		os.Remove(temp)
		return errors.New("commit local retention record")
	}
	return nil
}

func recordAdmissionEnded(evidenceDir string) error {
	path := filepath.Join(evidenceDir, admissionEndedFile)
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("admission ended record is not a regular file")
		}
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, admissionEndedBody) {
			return errors.New("admission ended record is damaged")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errors.New("inspect admission ended record")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("create admission ended record")
	}
	_, writeErr := file.Write(admissionEndedBody)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return errors.New("write admission ended record")
	}
	return nil
}

func refuseEndedAdmission(evidenceDir string) error {
	path := filepath.Join(evidenceDir, admissionEndedFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("admission ended record is unreadable")
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, admissionEndedBody) {
		return errors.New("admission ended record is damaged")
	}
	return errAdmissionEnded
}

// finishDelivery records a server-ended admission and lets any other blocked
// delivery stop without discarding the queue. The caller cancels sampling
// when the returned error is non-nil.
func finishDelivery(evidenceDir string, err error, logf func(string, ...any)) error {
	switch {
	case errors.Is(err, errAdmissionEnded):
		if recErr := recordAdmissionEnded(evidenceDir); recErr != nil {
			return recErr
		}
		logf("server admission ended; local collection will not resume this identity")
		return errAdmissionEnded
	case errors.Is(err, errDeliveryBlocked):
		logf("spool delivery stopped: %v", err)
		return nil
	default:
		return err
	}
}

func serviceShouldStopCleanly(err error) bool {
	return errors.Is(err, errAdmissionEnded)
}
