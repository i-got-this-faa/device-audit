package contracts

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// The agent update exchange. A device asks, the controller answers with an
// approved signed release or with nothing. See agent-release-v1.md.
const (
	AgentUpdateCheckV1Version = "device-audit.agent-update-check.v1"
	AgentUpdateOfferV1Version = "device-audit.agent-update-offer.v1"

	AgentUpdatePathV1       = "/v1/agent-update"
	AgentUpdateBinaryPathV1 = "/v1/agent-update/agents/" // followed by the target
)

// Reasons for a failed update. There is no free text, so a device cannot send
// file contents or paths to the console.
const (
	AgentUpdateUntrusted   = "untrusted"    // the signature, version or checksum was refused
	AgentUpdateStorage     = "storage"      // the files could not be written
	AgentUpdateStartFailed = "start_failed" // the new agent did not start and was rolled back
	AgentUpdateInterrupted = "interrupted"  // the computer stopped during each try
)

var (
	ErrInvalidAgentUpdate = errors.New("invalid agent update message")

	agentUpdateAttempt = regexp.MustCompile(`^[0-9a-f]{32}$`)
	agentUpdateVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
	agentUpdateReasons = []string{AgentUpdateUntrusted, AgentUpdateStorage, AgentUpdateStartFailed, AgentUpdateInterrupted}
)

// AgentUpdateCheckV1 is what a device that can update itself sends. The
// controller takes the device from the mesh peer.
type AgentUpdateCheckV1 struct {
	SchemaVersion string `json:"schema_version"`
	Target        string `json:"target"`  // GOOS-GOARCH
	Version       string `json:"version"` // the running agent
	// Installing names the attempt whose verified files the device is about to
	// install. The device continues only if the answer repeats that attempt.
	Installing string                `json:"installing,omitempty"`
	Failure    *AgentUpdateFailureV1 `json:"failure,omitempty"`
}

type AgentUpdateFailureV1 struct {
	AttemptID string `json:"attempt_id"`
	Reason    string `json:"reason"`
}

// AgentUpdateOfferV1 lets one device try one release. The device trusts only
// the signed release in it.
type AgentUpdateOfferV1 struct {
	SchemaVersion string                `json:"schema_version"`
	AttemptID     string                `json:"attempt_id"`
	Release       AgentReleaseV1        `json:"release"`
	Permit        *AgentInstallPermitV1 `json:"permit,omitempty"`
}

func ValidAgentUpdateAttemptV1(id string) bool { return agentUpdateAttempt.MatchString(id) }

func (f AgentUpdateFailureV1) Valid() bool {
	return ValidAgentUpdateAttemptV1(f.AttemptID) && slices.Contains(agentUpdateReasons, f.Reason)
}

func (c AgentUpdateCheckV1) Validate() error {
	if c.SchemaVersion != AgentUpdateCheckV1Version || !agentReleaseTarget.MatchString(c.Target) || !agentUpdateVersion.MatchString(c.Version) ||
		c.Installing != "" && !ValidAgentUpdateAttemptV1(c.Installing) || c.Failure != nil && !c.Failure.Valid() {
		return ErrInvalidAgentUpdate
	}
	return nil
}

func (o AgentUpdateOfferV1) Validate() error {
	if o.SchemaVersion != AgentUpdateOfferV1Version || !ValidAgentUpdateAttemptV1(o.AttemptID) || o.Release.validateBody() != nil {
		return ErrInvalidAgentUpdate
	}
	return nil
}

// AgentInstallPermitV1 is issued only on final confirmation, under the
// controller acknowledgement key. The release signature commits to all files.
type AgentInstallPermitV1 struct {
	IssuedAt  int64  `json:"issued_at_unix"`
	Signature string `json:"signature"`
}

func (p AgentInstallPermitV1) message(deployment, device, target, current, attempt, releaseSignature string) []byte {
	return canonicalEnvelopeFields([]string{"device-audit.agent-install.v1", deployment, device, target, current, attempt, releaseSignature, strconv.FormatInt(p.IssuedAt, 10)})
}

func SignAgentInstall(key ed25519.PrivateKey, now time.Time, deployment, device, target, current, attempt, releaseSignature string) *AgentInstallPermitV1 {
	p := &AgentInstallPermitV1{IssuedAt: now.Unix()}
	p.Signature = hex.EncodeToString(ed25519.Sign(key, p.message(deployment, device, target, current, attempt, releaseSignature)))
	return p
}

func (p *AgentInstallPermitV1) Verify(key ed25519.PublicKey, now time.Time, deployment, device, target, current, attempt, releaseSignature string) error {
	if p == nil || len(key) != ed25519.PublicKeySize || p.IssuedAt <= now.Unix()-60 || p.IssuedAt > now.Unix()+10 {
		return ErrInvalidAgentUpdate
	}
	sig, err := hex.DecodeString(p.Signature)
	if err != nil || !ed25519.Verify(key, p.message(deployment, device, target, current, attempt, releaseSignature), sig) {
		return ErrInvalidAgentUpdate
	}
	return nil
}
