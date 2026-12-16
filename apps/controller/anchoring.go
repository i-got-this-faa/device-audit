package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/audit"
)

// requireDescriptorForChainURLs refuses chain URLs without a descriptor. An
// anchored deployment upgraded from a release that always passed the
// descriptor keeps its URLs but has no DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE;
// starting would silently stop anchoring. A deployment with no chain leaves
// all four empty.
func requireDescriptorForChainURLs(descriptorFile string, urls ...string) error {
	if descriptorFile != "" {
		return nil
	}
	for _, u := range urls {
		if u != "" {
			return errors.New("chain URLs are set but DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE is empty: set it (for example /config/chain-descriptor.json) to keep anchoring, or clear the chain URLs to run without it")
		}
	}
	return nil
}

// loadChainDescriptor parses and validates the CHAIN01 descriptor JSON.
// Startup and --check-config share it so both report the same problem.
func loadChainDescriptor(descriptorFile string) (audit.AnchorDeployment, error) {
	data, err := os.ReadFile(descriptorFile)
	if err != nil {
		return audit.AnchorDeployment{}, errors.New("read --chain-descriptor-file")
	}
	descriptor, err := policy.Parse(data)
	if err != nil {
		return audit.AnchorDeployment{}, fmt.Errorf("chain descriptor: %w", err)
	}
	deployment, err := audit.DeploymentFromDescriptor(descriptor)
	if err != nil {
		return audit.AnchorDeployment{}, fmt.Errorf("chain descriptor: %w", err)
	}
	return deployment, nil
}

// chainEndpoints builds the RPC, signer and optional independent node
// clients. Startup and --check-config share it so both refuse the same URLs.
// Errors name the variable, never the URL, which may hold credentials.
func chainEndpoints(rpcURL, signerURL, independentURL string) (rpc, signer, independent *audit.JSONRPC, err error) {
	if rpcURL == "" || signerURL == "" || rpcURL == signerURL {
		return nil, nil, nil, errors.New("audit anchoring requires distinct DEVICE_AUDIT_CHAIN_RPC_URL and DEVICE_AUDIT_CHAIN_SIGNER_URL")
	}
	if independentURL != "" && (independentURL == rpcURL || independentURL == signerURL) {
		return nil, nil, nil, errors.New("DEVICE_AUDIT_CHAIN_INDEPENDENT_RPC_URL must name a different node from the RPC and signer URLs")
	}
	if rpc, err = audit.NewJSONRPC(rpcURL, nil); err != nil {
		return nil, nil, nil, fmt.Errorf("DEVICE_AUDIT_CHAIN_RPC_URL: %w", err)
	}
	if signer, err = audit.NewJSONRPC(signerURL, nil); err != nil {
		return nil, nil, nil, fmt.Errorf("DEVICE_AUDIT_CHAIN_SIGNER_URL: %w", err)
	}
	if independentURL != "" {
		if independent, err = audit.NewJSONRPC(independentURL, nil); err != nil {
			return nil, nil, nil, fmt.Errorf("DEVICE_AUDIT_CHAIN_INDEPENDENT_RPC_URL: %w", err)
		}
	}
	return rpc, signer, independent, nil
}

// configureAnchoring wires CHAIN03 #52. The descriptor must be enabled and
// valid; the RPC, signer and independent node URLs come from the environment, never from the
// descriptor, manifests or requests, and are not logged.
func configureAnchoring(repository *controller.PostgresRepository, consoleAuth *auth.Service, descriptorFile, rpcURL, signerURL, independentURL string) (*controller.AuditAnchorService, error) {
	deployment, err := loadChainDescriptor(descriptorFile)
	if err != nil {
		return nil, err
	}
	rpc, signerRPC, independentRPC, err := chainEndpoints(rpcURL, signerURL, independentURL)
	if err != nil {
		return nil, err
	}
	store, err := controller.NewAuditAnchorStore(repository, deployment.Domain)
	if err != nil {
		return nil, err
	}
	anchorer, err := audit.NewDurableAnchorer(deployment, store, audit.NewEVMChain(rpc, deployment.Domain.ChainID), audit.NewRPCSigner(signerRPC))
	if err != nil {
		return nil, err
	}
	trusted := audit.NewEVMChain(rpc, deployment.Domain.ChainID)
	var independent audit.ReceiptSource
	if independentRPC != nil {
		independent = audit.NewEVMChain(independentRPC, deployment.Domain.ChainID)
	}
	// CHAIN05 #126: without an independent node receipts stay pending.
	tracker, err := audit.NewReceiptTracker(deployment, store, trusted, independent, nil)
	if err != nil {
		return nil, err
	}
	service, err := controller.NewAuditAnchorService(repository, store, anchorer, consoleAuth)
	if err != nil {
		return nil, err
	}
	service.UseReceiptTracker(tracker)
	// OPS04 #135: the chain counts as available only when each configured node
	// answers as the pinned chain, not merely when a port is open.
	chainProbe := func(ctx context.Context) error {
		for _, source := range []audit.ReceiptSource{trusted, independent} {
			if source == nil {
				continue
			}
			id, err := source.ChainID(ctx)
			if err != nil {
				return err
			}
			if id != deployment.Domain.ChainID {
				return errors.New("chain node serves another chain")
			}
		}
		return nil
	}
	service.UseChainProbe(chainProbe)
	return service, nil
}
