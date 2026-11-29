package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/audit"
)

// configureAnchoring wires CHAIN03 #52. The descriptor must be enabled and
// valid; the RPC and signer URLs come from the environment, never from the
// descriptor, manifests or requests, and are not logged.
func configureAnchoring(repository *controller.PostgresRepository, consoleAuth *auth.Service, descriptorFile, rpcURL, signerURL string) (*controller.AuditAnchorService, error) {
	data, err := os.ReadFile(descriptorFile)
	if err != nil {
		return nil, errors.New("read --chain-descriptor-file")
	}
	descriptor, err := policy.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("chain descriptor: %w", err)
	}
	deployment, err := audit.DeploymentFromDescriptor(descriptor)
	if err != nil {
		return nil, fmt.Errorf("chain descriptor: %w", err)
	}
	if rpcURL == "" || signerURL == "" || rpcURL == signerURL {
		return nil, errors.New("audit anchoring requires distinct DEVICE_AUDIT_CHAIN_RPC_URL and DEVICE_AUDIT_CHAIN_SIGNER_URL")
	}
	rpc, err := audit.NewJSONRPC(rpcURL, nil)
	if err != nil {
		return nil, fmt.Errorf("chain RPC: %w", err)
	}
	signerRPC, err := audit.NewJSONRPC(signerURL, nil)
	if err != nil {
		return nil, fmt.Errorf("chain signer: %w", err)
	}
	store, err := controller.NewAuditAnchorStore(repository, deployment.Domain)
	if err != nil {
		return nil, err
	}
	anchorer, err := audit.NewDurableAnchorer(deployment, store, audit.NewEVMChain(rpc, deployment.Domain.ChainID), audit.NewRPCSigner(signerRPC))
	if err != nil {
		return nil, err
	}
	return controller.NewAuditAnchorService(repository, store, anchorer, consoleAuth)
}
