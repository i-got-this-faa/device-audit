package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

var errInstallerDeployment = errors.New("installer belongs to another deployment. Download a replacement from Onboarding for the same deployment as this device and rerun Setup")

// discoveryTimeout bounds each origin probe, so an unreachable first origin
// does not hold up the next one for the full request timeout.
const discoveryTimeout = 5 * time.Second

// systemRootCAs returns nil in production so Go uses the native OS trust store.
// Tests override it to simulate a public CA without modifying OS roots.
var systemRootCAs = func() *x509.CertPool { return nil }

// readEnrollmentConfig reads one bounded enrollment-config.v1 document. The
// file holds an installer key; callers must keep it private.
func readEnrollmentConfig(path string) (contracts.EnrollmentConfigV1, error) {
	var cfg contracts.EnrollmentConfigV1
	f, err := os.Open(path)
	if err != nil {
		return cfg, errors.New("cannot open enrollment config. Grant the endpoint read access to the installer file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, contracts.MaxEnrollmentConfigBytesV1+1))
	if err != nil || len(data) > contracts.MaxEnrollmentConfigBytesV1 {
		return cfg, errors.New("enrollment config is unreadable or too large. Download a fresh config from Onboarding")
	}
	defer clear(data)
	if json.Unmarshal(data, &cfg) != nil || cfg.Validate() != nil {
		return cfg, errors.New("invalid enrollment config. Download a fresh config from Onboarding")
	}
	return cfg, nil
}

// installerDeviceID is the device ID this identity enrolls under: the
// installer prefix and the start of the signing key fingerprint.
func installerDeviceID(i *identity, prefix string) (string, error) {
	keyID, err := contracts.SigningKeyIDV1(i.signing.Public().(ed25519.PublicKey))
	if err != nil {
		return "", err
	}
	return contracts.InstallerDeviceIDV1(prefix, keyID)
}

// installerEnroll enrolls with an installer config. It probes the configured
// origins in order, uses the first live controller of the configured
// deployment, exchanges the installer key for a one-use bootstrap token and
// runs bootstrap admission. Rerunning it after admission returns the receipt.
func installerEnroll(ctx context.Context, s *identityStore, cfg contracts.EnrollmentConfigV1, logf func(string, ...any)) (contracts.EnrollmentAcceptedV1, error) {
	accepted, _, err := installerEnrollWithCapabilities(ctx, s, cfg, "", logf)
	return accepted, err
}

func installerEnrollWithCapabilities(ctx context.Context, s *identityStore, cfg contracts.EnrollmentConfigV1, suffix string, logf func(string, ...any)) (contracts.EnrollmentAcceptedV1, []string, error) {
	var accepted contracts.EnrollmentAcceptedV1
	if cfg.Validate() != nil {
		return accepted, nil, errors.New("invalid installer config. Download a fresh config from Onboarding")
	}
	var name string
	if suffix != "" {
		var err error
		name, err = contracts.InstallerDeviceNameV1(cfg.DevicePrefix, suffix)
		if err != nil {
			return accepted, nil, err
		}
	}
	i, err := s.pendingIdentity()
	if err != nil {
		return accepted, nil, err
	}
	var caPEM []byte
	if cfg.CAPEM != nil {
		caPEM = []byte(*cfg.CAPEM)
	}
	if _, err := s.root.Lstat(receiptFile); err == nil {
		receipt, err := s.status()
		if err != nil {
			return accepted, nil, errors.New("invalid stored receipt. Restore the matching admission state from backup")
		}
		if receipt.DeploymentID != cfg.DeploymentID {
			return accepted, nil, errInstallerDeployment
		}
		var caps []string
		// An identity admitted before the controller provisioned mesh delivery
		// has a receipt but no delivery files. Admission cannot run twice, so
		// fetch them separately with the installer key, which spends no use.
		if !s.hasMeshDelivery() {
			client, origin, discoveredCaps, err := discoverControllerWithCapabilities(ctx, cfg, caPEM, false, logf)
			if err != nil {
				return receipt, nil, &meshDeliveryPending{err: err}
			}
			err = provisionMeshDelivery(ctx, s, client, origin, cfg.InstallerKey, logf)
			client.CloseIdleConnections()
			if err != nil {
				return receipt, nil, err
			}
			caps = discoveredCaps
		}
		return receipt, caps, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return accepted, nil, errors.New("invalid stored receipt. Restore the matching admission state from backup")
	}
	deviceID, err := installerDeviceID(i, cfg.DevicePrefix)
	if err != nil {
		return accepted, nil, errors.New("invalid device prefix. Use Create installer in Onboarding with a valid prefix")
	}
	// Pin the scope before any network use, so a retry after an outage
	// resumes with the same keys and device ID.
	start := i.start(cfg.DeploymentID, deviceID)
	if err := s.pinScope(start); err != nil {
		return accepted, nil, err
	}
	client, origin, discoveredCaps, err := discoverControllerWithCapabilities(ctx, cfg, caPEM, true, logf)
	if err != nil {
		return accepted, nil, err
	}
	defer client.CloseIdleConnections()
	if name != "" && !slices.Contains(discoveredCaps, contracts.CapabilityInstallerDeviceNameV1) {
		return accepted, nil, errors.New("custom device names unavailable. Upgrade the controller and forward the X-Device-Audit-Capabilities discovery header")
	}
	logf("requesting a one-use enrollment token from %s for %s", origin, deviceID)
	request, err := contracts.NewNamedInstallerTokenRequestV2(start, cfg.InstallerID, name, i.signing)
	if err != nil {
		return accepted, nil, err
	}
	token, receipt, headers, err := postInstallerToken(ctx, client, origin, cfg.InstallerKey, request)
	if err != nil {
		return accepted, nil, err
	}
	if receipt != nil {
		accepted, err = s.saveAcceptance(start, *receipt)
	} else {
		accepted, headers, err = enrollIdentityWithHeaders(ctx, s, i, client, origin, token, true)
		// A retried admission can find the token already consumed. Only a
		// matching committed receipt, never a 403, establishes success.
		var rejected *enrollmentRejection
		if errors.As(err, &rejected) && rejected.reason == contracts.EnvelopeRejectionBootstrapInvalid {
			refreshed, receipt, recoveryHeaders, recoveryErr := postInstallerToken(ctx, client, origin, cfg.InstallerKey, request)
			if recoveryErr != nil {
				return accepted, nil, recoveryErr
			}
			if receipt != nil {
				headers = recoveryHeaders
				accepted, err = s.saveAcceptance(start, *receipt)
			} else {
				// The token expired before admission. Try its replacement once.
				accepted, headers, err = enrollIdentityWithHeaders(ctx, s, i, client, origin, refreshed, true)
			}
		}
	}
	if err != nil {
		return accepted, nil, err
	}
	if assigned := headers.Get(contracts.EnrolledDeviceNameHeader); contracts.ValidDeviceNameV1(assigned) {
		logf("Enrolled as %s", assigned)
	}
	if !s.hasMeshDelivery() {
		if err := provisionMeshDelivery(ctx, s, client, origin, cfg.InstallerKey, logf); err != nil {
			return accepted, nil, err
		}
	}
	caps := contracts.ParseCapabilitiesHeader(headers.Values(contracts.ControllerCapabilitiesHeader)...)
	if len(caps) == 0 {
		caps = discoveredCaps
	}
	return accepted, caps, nil
}

// hasMeshDelivery reports whether every file the daemon reads is in the store.
func (s *identityStore) hasMeshDelivery() bool {
	return loadProvisionedDelivery(s.root.Name()) != nil
}

// meshDeliveryPending means the identity is admitted but the controller's
// mesh delivery files could not be fetched. Keep the installer config: the
// next run fetches them with the installer key and spends no use.
type meshDeliveryPending struct{ err error }

func (e *meshDeliveryPending) Error() string {
	return "identity admitted, but mesh delivery could not be fetched (" + e.err.Error() + "). Run the installer again once the controller is reachable; it spends no installer use"
}

func (e *meshDeliveryPending) Unwrap() error { return e.err }

// provisionMeshDelivery fetches and saves the controller's mesh delivery
// files. A controller without a mesh server is not a failure: the endpoint
// then queues signed evidence locally. Any other failure returns
// *meshDeliveryPending, so a transient outage never leaves the device
// silently undelivered.
func provisionMeshDelivery(ctx context.Context, s *identityStore, client *http.Client, origin, installerKey string, logf func(string, ...any)) error {
	cfg, err := fetchMeshDelivery(ctx, client, origin, installerKey)
	var rejected *enrollmentRejection
	// Only the controller's own 404 means "no mesh server"; the same reason
	// under another status, such as from a proxy, is a failure to retry.
	if errors.As(err, &rejected) && rejected.status == http.StatusNotFound && rejected.reason == contracts.EnrollmentRejectionMeshDeliveryUnavailable {
		logf("mesh delivery was not provisioned: %s", err)
		return nil
	}
	if err == nil {
		err = s.saveMeshDelivery(cfg)
	}
	if err != nil {
		logf("mesh delivery was not provisioned: %s", err)
		return &meshDeliveryPending{err: err}
	}
	logf("mesh delivery provisioned from %s", origin)
	return nil
}

func fetchMeshDelivery(ctx context.Context, client *http.Client, origin, installerKey string) (contracts.MeshDeliveryConfigV1, error) {
	var cfg contracts.MeshDeliveryConfigV1
	status, body, _, err := enrollmentHTTP(ctx, client, origin+"/v1/enrollment/mesh-delivery", installerKey, nil, maxMeshEnrollmentResponseBytes)
	if err != nil {
		return cfg, err
	}
	defer clear(body)
	if status != http.StatusOK || json.Unmarshal(body, &cfg) != nil || cfg.Validate() != nil {
		return cfg, errors.New("invalid mesh delivery response. Verify the controller's mesh configuration")
	}
	return cfg, nil
}

// discoverController returns a client for the first origin that answers
// discovery over verified TLS with the configured deployment ID. When caPEM is
// set, each origin is verified against caPEM first and then against system
// roots if TLS verification fails, so mixed private-CA (LAN/localhost) and
// public-CA (domain/tunnel) priority lists work together.
func discoverController(ctx context.Context, cfg contracts.EnrollmentConfigV1, caPEM []byte, requireV2 bool, logf func(string, ...any)) (*http.Client, string, error) {
	client, origin, _, err := discoverControllerWithCapabilities(ctx, cfg, caPEM, requireV2, logf)
	return client, origin, err
}

func discoverControllerWithCapabilities(ctx context.Context, cfg contracts.EnrollmentConfigV1, caPEM []byte, requireV2 bool, logf func(string, ...any)) (*http.Client, string, []string, error) {
	var failures []error
	for _, candidate := range cfg.Origins {
		if ctx.Err() != nil {
			return nil, "", nil, fmt.Errorf("%w. Retry enrollment with the retained identity", ctx.Err())
		}
		client, origin, err := enrollmentClientPEM(candidate, caPEM)
		if err != nil {
			return nil, "", nil, err
		}
		caps, err := probeControllerWithCapabilities(ctx, client, origin, cfg.DeploymentID, requireV2)
		if err == nil {
			logf("controller %s is live", origin)
			return client, origin, caps, nil
		}
		client.CloseIdleConnections()
		if len(caPEM) > 0 && errors.Is(err, errUntrustedEnrollmentCA) {
			sysClient, sysOrigin, sysErr := enrollmentClientWithPool(candidate, systemRootCAs())
			if sysErr == nil {
				if sysCaps, probeErr := probeControllerWithCapabilities(ctx, sysClient, sysOrigin, cfg.DeploymentID, requireV2); probeErr == nil {
					logf("controller %s is live (verified via system roots)", sysOrigin)
					return sysClient, sysOrigin, sysCaps, nil
				} else {
					err = probeErr
				}
				sysClient.CloseIdleConnections()
			}
		}
		logf("controller %s not usable: %s", origin, err)
		failures = append(failures, fmt.Errorf("%s: %w", origin, err))
	}
	if len(failures) == 0 {
		return nil, "", nil, errors.New("no controller origins. Add an HTTPS address in Onboarding")
	}
	return nil, "", nil, errors.Join(failures...)
}

func probeController(ctx context.Context, client *http.Client, origin, deploymentID string, requireV2 bool) error {
	_, err := probeControllerWithCapabilities(ctx, client, origin, deploymentID, requireV2)
	return err
}

func probeControllerWithCapabilities(ctx context.Context, client *http.Client, origin, deploymentID string, requireV2 bool) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	status, body, headers, err := enrollmentHTTP(ctx, client, origin+"/v1/enrollment/discovery", "", nil, 4096)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	var discovery contracts.EnrollmentDiscoveryV1
	if status != http.StatusOK || json.Unmarshal(body, &discovery) != nil || discovery.Validate() != nil {
		return nil, fmt.Errorf("HTTP %d returned invalid discovery data. Route /v1/enrollment/discovery to the controller", status)
	}
	if discovery.DeploymentSHA256 != contracts.DeploymentDigestV1(deploymentID) {
		return nil, errors.New("controller serves another deployment. Download the installer from the intended controller's Onboarding page")
	}
	caps := contracts.ParseCapabilitiesHeader(headers.Values(contracts.ControllerCapabilitiesHeader)...)
	if requireV2 && !slices.Contains(caps, contracts.CapabilityInstallerTokenRequestV2) {
		return nil, errors.New("signed installer redemption unavailable. Upgrade the controller to support installer-token-request.v2 and forward the X-Device-Audit-Capabilities discovery header")
	}
	return caps, nil
}

func postInstallerToken(ctx context.Context, client *http.Client, origin, key string, request contracts.InstallerTokenRequestV2) (contracts.BootstrapTokenV1, *contracts.EnrollmentAcceptedV1, http.Header, error) {
	var token contracts.BootstrapTokenV1
	status, body, headers, err := enrollmentHTTP(ctx, client, origin+"/v1/enrollment/installer-tokens", key, request, maxMeshEnrollmentResponseBytes)
	if err != nil {
		return token, nil, nil, err
	}
	defer clear(body)
	if status == http.StatusOK {
		var receipt contracts.EnrollmentAcceptedV1
		if json.Unmarshal(body, &receipt) != nil || receipt.Validate() != nil {
			return token, nil, nil, errors.New("invalid recovery receipt. Reconcile the retained keys with the controller administrator")
		}
		return token, &receipt, headers, nil
	}
	if status != http.StatusCreated || len(body) > 16<<10 || json.Unmarshal(body, &token) != nil || token.Validate() != nil || token.DeploymentID != request.DeploymentID || token.DeviceID != request.DeviceID {
		return contracts.BootstrapTokenV1{}, nil, nil, errors.New("invalid or mismatched installer token. Verify the enrollment origin with the controller administrator")
	}
	if expires, _ := time.Parse(time.RFC3339, token.ExpiresAt); !expires.After(time.Now()) {
		return contracts.BootstrapTokenV1{}, nil, nil, errors.New("bootstrap token expired. Retry with the same installer and retained identity")
	}
	return token, nil, nil, nil
}
