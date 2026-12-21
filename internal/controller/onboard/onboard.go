// Package onboard renders the Linux and macOS onboarding script that the
// controller serves at /v1/enrollment/install.sh and the console downloads.
package onboard

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

//go:embed onboard.sh
var template string

// Targets are the platform-arch pairs the script can install an agent for.
var Targets = []string{"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"}

// Agent is an endpoint-agent binary the controller serves to the script.
type Agent struct {
	Target string // one of Targets
	Path   string
	SHA256 string // lowercase hex
}

// AgentFile is the served and on-disk name of a target's binary.
func AgentFile(target string) string { return "endpoint-agent-" + target }

// LoadAgents hashes the agent binaries present in dir. Missing targets are
// skipped, so a controller can serve only the platforms it was built with.
func LoadAgents(dir string) ([]Agent, error) {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("agent directory %s is not readable", dir)
	}
	var agents []Agent
	for _, target := range Targets {
		path := filepath.Join(dir, AgentFile(target))
		file, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		digest := sha256.New()
		_, err = io.Copy(digest, file)
		file.Close()
		if err != nil {
			return nil, err
		}
		agents = append(agents, Agent{Target: target, Path: path, SHA256: hex.EncodeToString(digest.Sum(nil))})
	}
	return agents, nil
}

// ScriptName is the file name the console saves the script under.
func ScriptName(prefix string) string { return "device-audit-onboard-" + prefix + ".sh" }

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Render fills the script template. Every value lands in a shell comment,
// a single-quoted word or a quoted here-document, so each is checked against
// the characters that could end one early.
func Render(config contracts.EnrollmentConfigV1, label string, agents []Agent) (string, error) {
	if err := config.Validate(); err != nil {
		return "", err
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		return "", err
	}
	ca := ""
	if config.CAPEM != nil {
		ca = strings.TrimSpace(*config.CAPEM)
	}
	served := make([]string, 0, len(agents))
	for _, agent := range agents {
		if !hexDigest.MatchString(agent.SHA256) || !knownTarget(agent.Target) {
			return "", fmt.Errorf("invalid agent %q", agent.Target)
		}
		served = append(served, agent.Target+"="+agent.SHA256)
	}
	script := strings.NewReplacer(
		"@@LABEL@@", commentText(label),
		"@@EXPIRES_AT@@", config.ExpiresAt,
		"@@ORIGINS_LIST@@", strings.Join(config.Origins, ", "),
		"@@ORIGINS@@", strings.Join(config.Origins, " "),
		"@@SCRIPT_NAME@@", ScriptName(config.DevicePrefix),
		"@@PREFIX@@", config.DevicePrefix,
		"@@CONTROLLER_AGENTS@@", strings.Join(served, " "),
		"@@CA_PEM@@", ca,
		"@@CONFIG_JSON@@", string(configJSON),
	).Replace(template)
	return script, nil
}

func knownTarget(target string) bool {
	for _, known := range Targets {
		if target == known {
			return true
		}
	}
	return false
}

// commentText keeps a label on its comment line.
func commentText(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029 || r == 0x85 {
			return ' '
		}
		return r
	}, value)
}
