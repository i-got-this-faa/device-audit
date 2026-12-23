package contracts

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"regexp"
	"strconv"
)

// AgentReleaseV1Version names the signed list of endpoint agents in a release.
// See agent-release-v1.md.
const AgentReleaseV1Version = "device-audit.agent-release.v1"

// MaxAgentBytesV1 bounds one agent binary.
const MaxAgentBytesV1 = 64 << 20

var (
	ErrInvalidAgentRelease   = errors.New("invalid agent release")
	ErrUntrustedAgentRelease = errors.New("agent release is not signed by a trusted release key")

	// Only a tagged release can be signed: no commit count and no suffix.
	agentReleaseVersion = regexp.MustCompile(`^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)
	agentReleaseCommit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	agentReleaseTarget  = regexp.MustCompile(`^(linux|darwin|windows)-(amd64|arm64)$`)
)

// AgentReleaseV1 lists the agent binaries of one release. The signature binds
// every other field to the release key, which only the release workflow holds.
// A controller passes the list on and cannot make one.
type AgentReleaseV1 struct {
	SchemaVersion string               `json:"schema_version"`
	Version       string               `json:"version"`
	SourceCommit  string               `json:"source_commit"`
	Agents        []AgentReleaseFileV1 `json:"agents"`
	SigningKeyID  string               `json:"signing_key_id"`
	Signature     string               `json:"signature"`
}

type AgentReleaseFileV1 struct {
	Target string `json:"target"` // GOOS-GOARCH
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"` // bytes
}

func (r *AgentReleaseV1) UnmarshalJSON(data []byte) error {
	type wire AgentReleaseV1
	var v wire
	if err := decodeEnvelopeJSON(data, &v, []string{"schema_version", "version", "source_commit", "agents", "signing_key_id", "signature"}); err != nil {
		return err
	}
	*r = AgentReleaseV1(v)
	return nil
}

func (f *AgentReleaseFileV1) UnmarshalJSON(data []byte) error {
	type wire AgentReleaseFileV1
	var v wire
	if err := decodeEnvelopeJSON(data, &v, []string{"target", "sha256", "size"}); err != nil {
		return err
	}
	*f = AgentReleaseFileV1(v)
	return nil
}

func (r AgentReleaseV1) validateBody() error {
	if r.SchemaVersion != AgentReleaseV1Version || !agentReleaseVersion.MatchString(r.Version) ||
		!agentReleaseCommit.MatchString(r.SourceCommit) || !validEnvelopeKeyID(r.SigningKeyID) || len(r.Agents) < 1 || len(r.Agents) > 6 {
		return ErrInvalidAgentRelease
	}
	for i, f := range r.Agents {
		// Ascending targets leave one encoding and no duplicates.
		if !agentReleaseTarget.MatchString(f.Target) || (i > 0 && r.Agents[i-1].Target >= f.Target) ||
			!fixedEnvelopeHex(f.SHA256, sha256.Size) || f.Size < 1 || f.Size > MaxAgentBytesV1 {
			return ErrInvalidAgentRelease
		}
	}
	return nil
}

// SigningBytes uses the application signing format. The file count comes before
// the files, so no entry can shift a boundary.
func (r AgentReleaseV1) SigningBytes() ([]byte, error) {
	if err := r.validateBody(); err != nil {
		return nil, err
	}
	fields := []string{r.SchemaVersion, r.Version, r.SourceCommit, r.SigningKeyID, strconv.Itoa(len(r.Agents))}
	for _, f := range r.Agents {
		fields = append(fields, f.Target, f.SHA256, strconv.FormatInt(f.Size, 10))
	}
	return canonicalEnvelopeFields(fields), nil
}

// Verify checks the list against the release keys that this binary trusts.
func (r AgentReleaseV1) Verify(trusted []ed25519.PublicKey) error {
	message, err := r.SigningBytes()
	if err != nil {
		return err
	}
	if validateEnvelopeSignature(r.Signature) != nil {
		return ErrInvalidAgentRelease
	}
	for _, key := range trusted {
		if verifyEnvelopeSignature(key, r.SigningKeyID, r.Signature, message) == nil {
			return nil
		}
	}
	return ErrUntrustedAgentRelease
}

// File returns the agent for a GOOS-GOARCH target.
func (r AgentReleaseV1) File(target string) (AgentReleaseFileV1, bool) {
	for _, f := range r.Agents {
		if f.Target == target {
			return f, true
		}
	}
	return AgentReleaseFileV1{}, false
}
