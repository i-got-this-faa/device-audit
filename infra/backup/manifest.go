package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/i-got-this-faa/device-audit/internal/revocationjournal"
)

const (
	// FormatVersion names the backup layout. A restore refuses any other.
	FormatVersion = "device-audit.backup.v1"
	manifestFile  = "manifest.json"
	macFile       = "manifest.json.mac"
)

// Component names, each stored as one sealed file.
const (
	componentDatabase = "database"
	componentSecrets  = "secrets"
	componentConfig   = "config"
	componentState    = "state"
)

var componentOrder = []string{componentDatabase, componentSecrets, componentConfig, componentState}

// requiredFiles must exist in each directory for a backup to be restorable
// into a controller that can start. Certificates are included when present but
// can be reissued, so they are not required.
var requiredFiles = map[string][]string{
	componentSecrets: {"ack.key", "audit.key", "diagnostic.key", "relay-node.key", "model-publisher.pub"},
	// chain-descriptor.json is backed up when present; anchoring is optional.
	componentConfig: {"derp-region.json", "relay-admission.json"},
}

// requiredDirs must exist and hold at least one file.
var requiredDirs = map[string][]string{
	componentState: {"mesh"},
}

// Component describes one sealed file in the backup.
type Component struct {
	Name             string      `json:"name"`
	File             string      `json:"file"`
	CiphertextSHA256 string      `json:"ciphertext_sha256"`
	CiphertextBytes  int64       `json:"ciphertext_bytes"`
	PlaintextSHA256  string      `json:"plaintext_sha256"`
	PlaintextBytes   int64       `json:"plaintext_bytes"`
	RootMode         uint32      `json:"root_mode,omitempty"`
	Files            []FileEntry `json:"files,omitempty"`
}

// Manifest lists everything a restore must find and everything the restored
// database must contain. It carries digests and counts only, no secret.
type Manifest struct {
	Format       string      `json:"format"`
	CreatedAt    string      `json:"created_at"`
	DeploymentID string      `json:"deployment_id"`
	KDF          KDF         `json:"kdf"`
	Components   []Component `json:"components"`
	Inventory    Inventory   `json:"inventory"`
	// Journal is the end of the revocation journal when the backup was taken.
	// A restore refuses a journal that does not contain it (SEC12 #311).
	Journal *revocationjournal.Head `json:"revocation_journal_head,omitempty"`
}

func (m Manifest) component(name string) (Component, bool) {
	for _, component := range m.Components {
		if component.Name == name {
			return component, true
		}
	}
	return Component{}, false
}

func sealedName(component string) string {
	if component == componentDatabase {
		return "database.dump.sealed"
	}
	return component + ".tar.sealed"
}

// checkRequired reports every required file or directory that is missing, so an
// operator fixes them in one pass.
func checkRequired(component, root string) error {
	var missing []string
	for _, name := range requiredFiles[component] {
		info, err := os.Stat(filepath.Join(root, name))
		if err != nil || !info.Mode().IsRegular() {
			missing = append(missing, name)
		}
	}
	for _, name := range requiredDirs[component] {
		entries, err := os.ReadDir(filepath.Join(root, name))
		if err != nil || len(entries) == 0 {
			missing = append(missing, name+"/ (a non-empty directory)")
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s directory %s is missing required entries: %s", component, root, strings.Join(missing, ", "))
	}
	return nil
}

// checkRequiredEntries is the restore-side counterpart, over a manifest listing.
func checkRequiredEntries(component string, files []FileEntry) error {
	index := make(map[string]FileEntry, len(files))
	for _, entry := range files {
		index[entry.Path] = entry
	}
	var missing []string
	for _, name := range requiredFiles[component] {
		if entry, ok := index[name]; !ok || entry.Type != "file" {
			missing = append(missing, name)
		}
	}
	for _, name := range requiredDirs[component] {
		found := false
		for _, entry := range files {
			if entry.Type == "file" && strings.HasPrefix(entry.Path, name+"/") {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, name+"/")
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("backup %s component is missing required entries: %s", component, strings.Join(missing, ", "))
	}
	return nil
}

func encodeManifest(manifest Manifest) ([]byte, error) {
	sort.Slice(manifest.Components, func(i, j int) bool { return manifest.Components[i].Name < manifest.Components[j].Name })
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(manifest); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func decodeManifest(data []byte) (Manifest, error) {
	var manifest Manifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return manifest, fmt.Errorf("manifest is not valid: %w", err)
	}
	if manifest.Format != FormatVersion {
		return manifest, fmt.Errorf("backup format %q is not supported (expected %s)", manifest.Format, FormatVersion)
	}
	if len(manifest.Components) != len(componentOrder) {
		return manifest, errors.New("manifest does not list exactly the database, secrets, config and state components")
	}
	for _, name := range componentOrder {
		component, ok := manifest.component(name)
		if !ok {
			return manifest, fmt.Errorf("manifest lacks the %s component", name)
		}
		if component.File != sealedName(name) {
			return manifest, fmt.Errorf("manifest names unexpected file %q for the %s component", component.File, name)
		}
	}
	return manifest, nil
}
