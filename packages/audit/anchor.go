// Package audit defines the boundary between off-chain reports and contract receipts.
package audit

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// Anchorer is the application-facing chain boundary. It accepts only an
// opaque CT09 commitment and reports submission state. It never reports
// finality: receipt tracking is #126 and receipt verification is #127.
// DurableAnchorer is the implementation (CHAIN03 #52).
type Anchorer interface {
	Submit(ctx context.Context, commitment contracts.AuditCommitmentV1, by AnchorActor) (AnchorStatus, error)
	Resume(ctx context.Context) error
}

// AnchorActor is the authenticated operator who requested an anchor. It is
// stored off-chain with the request and never reaches the chain.
type AnchorActor struct {
	Issuer  string
	Subject string
}

func (a AnchorActor) valid() bool {
	return len(a.Issuer) > 0 && len(a.Issuer) <= 2048 && len(a.Subject) > 0 && len(a.Subject) <= 255
}

var _ Anchorer = (*DurableAnchorer)(nil)
