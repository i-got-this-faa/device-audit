package contracts

import (
	"errors"
	"regexp"
	"slices"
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
	SchemaVersion string         `json:"schema_version"`
	AttemptID     string         `json:"attempt_id"`
	Release       AgentReleaseV1 `json:"release"`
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
