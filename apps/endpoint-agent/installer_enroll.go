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
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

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
	var accepted contracts.EnrollmentAcceptedV1
	if cfg.Validate() != nil {
		return accepted, errors.New("invalid installer config. Download a fresh config from Onboarding")
	}
	i, err := s.pendingIdentity()
	if err != nil {
		return accepted, err
	}
	deviceID, err := installerDeviceID(i, cfg.DevicePrefix)
	if err != nil {
		return accepted, errors.New("invalid device prefix. Use Create installer in Onboarding with a valid prefix")
	}
	var caPEM []byte
	if cfg.CAPEM != nil {
		caPEM = []byte(*cfg.CAPEM)
	}
	if receipt, err := s.receipt(i, cfg.DeploymentID, deviceID); err == nil {
		// An identity admitted before the controller provisioned mesh delivery
		// has a receipt but no delivery files. Admission cannot run twice, so
		// fetch them separately with the installer key, which spends no use.
		if !s.hasMeshDelivery() {
			if client, origin, err := discoverController(ctx, cfg, caPEM, false, logf); err == nil {
				provisionMeshDelivery(ctx, s, client, origin, cfg.InstallerKey, logf)
				client.CloseIdleConnections()
			}
		}
		return receipt, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return accepted, errors.New("invalid stored receipt. Restore the matching admission state from backup")
	}
	// Pin the scope before any network use, so a retry after an outage
	// resumes with the same keys and device ID.
	start := i.start(cfg.DeploymentID, deviceID)
	if err := s.pinScope(start); err != nil {
		return accepted, err
	}
	client, origin, err := discoverController(ctx, cfg, caPEM, true, logf)
	if err != nil {
		return accepted, err
	}
	defer client.CloseIdleConnections()
	logf("requesting a one-use enrollment token from %s for %s", origin, deviceID)
	request, err := contracts.NewInstallerTokenRequestV2(start, cfg.InstallerID, i.signing)
	if err != nil {
		return accepted, err
	}
	token, receipt, err := postInstallerToken(ctx, client, origin, cfg.InstallerKey, request)
	if err != nil {
		return accepted, err
	}
	if receipt != nil {
		accepted, err = s.saveAcceptance(start, *receipt)
	} else {
		accepted, err = enrollIdentity(ctx, s, i, client, origin, token)
		// A retried admission can find the token already consumed. Only a
		// matching committed receipt, never a 403, establishes success.
		var rejected *enrollmentRejection
		if errors.As(err, &rejected) && rejected.reason == contracts.EnvelopeRejectionBootstrapInvalid {
			refreshed, receipt, recoveryErr := postInstallerToken(ctx, client, origin, cfg.InstallerKey, request)
			if recoveryErr != nil {
				return accepted, recoveryErr
			}
			if receipt != nil {
				accepted, err = s.saveAcceptance(start, *receipt)
			} else {
				// The token expired before admission. Try its replacement once.
				accepted, err = enrollIdentity(ctx, s, i, client, origin, refreshed)
			}
		}
	}
	if err == nil && !s.hasMeshDelivery() {
		provisionMeshDelivery(ctx, s, client, origin, cfg.InstallerKey, logf)
	}
	return accepted, err
}

// hasMeshDelivery reports whether every file the daemon reads is in the store.
func (s *identityStore) hasMeshDelivery() bool {
	return loadProvisionedDelivery(s.root.Name()) != nil
}

// provisionMeshDelivery fetches and saves the controller's mesh delivery
// files. Failure leaves the admitted identity intact and only logs: callers
// that need delivery, such as the daemon, refuse to start without the files.
func provisionMeshDelivery(ctx context.Context, s *identityStore, client *http.Client, origin, installerKey string, logf func(string, ...any)) {
	cfg, err := fetchMeshDelivery(ctx, client, origin, installerKey)
	if err == nil {
		err = s.saveMeshDelivery(cfg)
	}
	if err != nil {
		logf("mesh delivery was not provisioned: %s", err)
		return
	}
	logf("mesh delivery provisioned from %s", origin)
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
	var failures []error
	for _, candidate := range cfg.Origins {
		if ctx.Err() != nil {
			return nil, "", fmt.Errorf("%w. Retry enrollment with the retained identity", ctx.Err())
		}
		client, origin, err := enrollmentClientPEM(candidate, caPEM)
		if err != nil {
			return nil, "", err
		}
		err = probeController(ctx, client, origin, cfg.DeploymentID, requireV2)
		if err == nil {
			logf("controller %s is live", origin)
			return client, origin, nil
		}
		client.CloseIdleConnections()
		if len(caPEM) > 0 && errors.Is(err, errUntrustedEnrollmentCA) {
			sysClient, sysOrigin, sysErr := enrollmentClientWithPool(candidate, systemRootCAs())
			if sysErr == nil {
				if probeErr := probeController(ctx, sysClient, sysOrigin, cfg.DeploymentID, requireV2); probeErr == nil {
					logf("controller %s is live (verified via system roots)", sysOrigin)
					return sysClient, sysOrigin, nil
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
		return nil, "", errors.New("no controller origins. Add an HTTPS address in Onboarding")
	}
	return nil, "", errors.Join(failures...)
}

func probeController(ctx context.Context, client *http.Client, origin, deploymentID string, requireV2 bool) error {
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	status, body, headers, err := enrollmentHTTP(ctx, client, origin+"/v1/enrollment/discovery", "", nil, 4096)
	if err != nil {
		return err
	}
	defer clear(body)
	var discovery contracts.EnrollmentDiscoveryV1
	if status != http.StatusOK || json.Unmarshal(body, &discovery) != nil || discovery.Validate() != nil {
		return fmt.Errorf("HTTP %d returned invalid discovery data. Route /v1/enrollment/discovery to the controller", status)
	}
	if discovery.DeploymentSHA256 != contracts.DeploymentDigestV1(deploymentID) {
		return errors.New("controller serves another deployment. Download the installer from the intended controller's Onboarding page")
	}
	if requireV2 && headers.Get(contracts.InstallerTokenRequestHeader) != contracts.InstallerTokenRequestV2Version {
		return errors.New("signed installer redemption unavailable. Upgrade the controller to support installer-token-request.v2 and forward the Device-Audit-Installer-Token-Request discovery header")
	}
	return nil
}

func postInstallerToken(ctx context.Context, client *http.Client, origin, key string, request contracts.InstallerTokenRequestV2) (contracts.BootstrapTokenV1, *contracts.EnrollmentAcceptedV1, error) {
	var token contracts.BootstrapTokenV1
	status, body, _, err := enrollmentHTTP(ctx, client, origin+"/v1/enrollment/installer-tokens", key, request, maxMeshEnrollmentResponseBytes)
	if err != nil {
		return token, nil, err
	}
	defer clear(body)
	if status == http.StatusOK {
		var receipt contracts.EnrollmentAcceptedV1
		if json.Unmarshal(body, &receipt) != nil || receipt.Validate() != nil {
			return token, nil, errors.New("invalid recovery receipt. Reconcile the retained keys with the controller administrator")
		}
		return token, &receipt, nil
	}
	if status != http.StatusCreated || len(body) > 16<<10 || json.Unmarshal(body, &token) != nil || token.Validate() != nil || token.DeploymentID != request.DeploymentID || token.DeviceID != request.DeviceID {
		return contracts.BootstrapTokenV1{}, nil, errors.New("invalid or mismatched installer token. Verify the enrollment origin with the controller administrator")
	}
	if expires, _ := time.Parse(time.RFC3339, token.ExpiresAt); !expires.After(time.Now()) {
		return contracts.BootstrapTokenV1{}, nil, errors.New("bootstrap token expired. Retry with the same installer and retained identity")
	}
	return token, nil, nil
}
