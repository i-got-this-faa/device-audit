package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SEC12 #313: the operator path to rotate a device's keys.
//
// `endpoint-agent --rotate-identity signing|network --service-config <file>`
// is run by a local administrator on the device, with the service stopped. It
// is not a remote control: the agent has no listener and no command channel
// from the controller, the console cannot start it, and the request it sends
// is the signed #130 rotation request over the device's own admitted Tailcat
// session. The command does one rotation of one kind and exits. A failed or
// interrupted run leaves rotation.journal, and running the same command again
// resumes it.

const (
	rotateSigning = contracts.IdentityRotationKindSigning
	rotateNetwork = contracts.IdentityRotationKindNetwork
)

// rotationCommandTimeout bounds one run, including the relay preflight.
const rotationCommandTimeout = 3 * time.Minute

// rotateRequest is the service-config form of the trigger, for the packaged
// Windows install where the identity is private to the service account and an
// administrator's own process cannot open it. An administrator who can write
// the service config (not the service) adds it and restarts the service. The
// service rotates before it samples, and only while the device still holds
// the key named in from_key, so the request does nothing once applied and
// cannot repeat. Remove the field afterwards.
type rotateRequest struct {
	Kind string `json:"kind"`
	// FromKey is the current signing key id (ed25519:...) for a signing
	// rotation, or the current network public key for a network rotation, as
	// the console and the service log show them.
	FromKey string `json:"from_key"`
}

func (r rotateRequest) validate() error {
	if r.Kind != rotateSigning && r.Kind != rotateNetwork {
		return fmt.Errorf("rotate_identity.kind must be %s or %s", rotateSigning, rotateNetwork)
	}
	if r.FromKey == "" || len(r.FromKey) > 256 {
		return errors.New("rotate_identity.from_key must name the current key")
	}
	return nil
}

// applyConfiguredRotation runs a service-config rotation request at start. A
// rotation already in flight is resumed whatever from_key says, because the
// journal blocks signing until it finishes; a failure stops the start so the
// service manager retries and the journal is resumed.
func applyConfiguredRotation(ctx context.Context, cfg serviceConfig, store *identityStore, logf func(string, ...any)) (contracts.EnrollmentAcceptedV1, error) {
	req := cfg.RotateIdentity
	id, receipt, err := store.admitted()
	if err != nil {
		return receipt, err
	}
	journal, journalErr := store.readJournal()
	switch {
	case journalErr == nil:
		if journal.Kind != req.Kind {
			return receipt, fmt.Errorf("rotation of the %s key is in progress; the request names %s", journal.Kind, req.Kind)
		}
	case !errors.Is(journalErr, os.ErrNotExist):
		return receipt, journalErr
	default:
		current := receipt.SigningKeyID
		if req.Kind == rotateNetwork {
			current = receipt.NetworkPublicKey
		}
		if current != req.FromKey {
			logf("rotate_identity request for the %s key is already applied or names another key; remove it from the service config", req.Kind)
			return receipt, nil
		}
	}
	if req.Kind == rotateSigning {
		spool, err := openEvidenceSpool(cfg.EvidenceDir, cfg.MaxEvidenceBytes, cfg.MaxEvidenceRecords, id.signing.Public().(ed25519.PublicKey), receipt)
		if err != nil {
			return receipt, err
		}
		_, _, headErr := spool.head()
		spool.close()
		if headErr == nil {
			return receipt, errRotationQueuedEvidence
		}
		if !errors.Is(headErr, io.EOF) {
			return receipt, headErr
		}
	}
	if err := store.requireNoDiagnosticJob(); err != nil {
		return receipt, err
	}
	controllerKey, err := loadControllerPublicKey(cfg.Delivery.ControllerAckKeyFile)
	if err != nil {
		return receipt, err
	}
	ctx, cancel := context.WithTimeout(ctx, rotationCommandTimeout)
	defer cancel()
	logf("rotating the %s key on operator request", req.Kind)
	rotated, err := rotateOverMesh(ctx, store, id, cfg.Delivery, controllerKey, req.Kind, time.Now())
	if err != nil {
		return receipt, describeRotationFailure(err)
	}
	logf("identity rotated: signing key %s", rotated.SigningKeyID)
	return rotated, nil
}

var errRotationQueuedEvidence = errors.New("queued evidence is signed by the current signing key and would be rejected after rotation; run --spool-drain until the spool is empty, then rotate again")

func runRotateIdentity(ctx context.Context, configPath, kind string, now time.Time, output, warnings io.Writer) error {
	if kind != rotateSigning && kind != rotateNetwork {
		return fmt.Errorf("--rotate-identity must be %s or %s", rotateSigning, rotateNetwork)
	}
	ctx, cancel := context.WithTimeout(ctx, rotationCommandTimeout)
	defer cancel()
	return withEvidenceSpool(configPath, warnings, func(cfg serviceConfig, store *identityStore, id *identity, spool *evidenceSpool) error {
		if cfg.Delivery == nil {
			return errors.New("--rotate-identity requires delivery settings in the service config")
		}
		if err := store.requireNoDiagnosticJob(); err != nil {
			return err
		}
		if kind == rotateSigning {
			// Evidence already signed by the old key cannot be sent after the
			// controller supersedes it, and the spool refuses records that the
			// new key did not sign. Network rotation leaves signatures alone.
			switch _, _, err := spool.head(); {
			case err == nil:
				return errRotationQueuedEvidence
			case !errors.Is(err, io.EOF):
				return err
			}
		}
		controllerKey, err := loadControllerPublicKey(cfg.Delivery.ControllerAckKeyFile)
		if err != nil {
			return err
		}
		receipt, err := rotateOverMesh(ctx, store, id, cfg.Delivery, controllerKey, kind, now)
		if err != nil {
			return describeRotationFailure(err)
		}
		return json.NewEncoder(output).Encode(receipt)
	})
}

// rotateOverMesh opens a Tailcat session as the admitted device and runs the
// rotation on it. When a network rotation was signed but not confirmed, the
// replacement key is tried first and the stored key second, as for evidence.
func rotateOverMesh(ctx context.Context, store *identityStore, id *identity, d *deliveryConfig, controllerKey ed25519.PublicKey, kind string, now time.Time) (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	keys, err := store.meshNetworkKeys(id)
	if err != nil {
		return receipt, err
	}
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
	cfg, err := admittedMeshConfig(store, id, d.MeshServerKey, d.DERPRegionFile)
	if err != nil {
		return receipt, err
	}
	defer clear(cfg.NetworkPrivateKey)
	var last error
	for i, key := range keys {
		cfg.NetworkPrivateKey = key
		receipt, err = rotateOnSession(ctx, store, cfg, controllerKey, kind, now)
		if err == nil {
			return receipt, nil
		}
		last = err
		if i == len(keys)-1 || !errors.Is(err, errRotationUnknown) {
			break
		}
	}
	return receipt, last
}

func rotateOnSession(ctx context.Context, store *identityStore, cfg mesh.ClientConfig, controllerKey ed25519.PublicKey, kind string, now time.Time) (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	if err := mesh.CheckRelay(ctx, cfg.DERP, cfg.NetworkPrivateKey); err != nil {
		return receipt, fmt.Errorf("%w: relay unavailable: %v", errRotationUnknown, err)
	}
	client, err := mesh.NewClient(cfg)
	if err != nil {
		return receipt, fmt.Errorf("%w: mesh session failed: %v", errRotationUnknown, err)
	}
	defer client.Close()
	session := *client.HTTPClient()
	session.Timeout = 15 * time.Second
	session.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	store.rotationClient = &session
	defer func() { store.rotationClient = nil }()
	endpoint := "http://" + mesh.ApplicationHost
	if kind == rotateSigning {
		return store.rotateSigningIdentity(now, controllerKey, endpoint)
	}
	return store.rotateNetworkIdentity(now, controllerKey, endpoint)
}

func describeRotationFailure(err error) error {
	var denied *rotationDenied
	switch {
	case errors.As(err, &denied):
		return fmt.Errorf("the controller refused the rotation (%s); the current identity is unchanged: %w", denied.Reason, err)
	case errors.Is(err, errRotationUnknown):
		return fmt.Errorf("%w; the journal is kept, so run the same command again to resume", err)
	default:
		return err
	}
}
