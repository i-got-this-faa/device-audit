package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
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

// errDiscoveryTLSVerify marks a TLS certificate trust failure during discovery,
// so discoverController can retry a public-CA origin with system roots when a
// private CA is also configured.
var errDiscoveryTLSVerify = errors.New("TLS verification failed")

// systemRootCAs returns nil in production so Go uses the native OS trust store.
// Tests override it to simulate a public CA without modifying OS roots.
var systemRootCAs = func() *x509.CertPool { return nil }

// readEnrollmentConfig reads one bounded enrollment-config.v1 document. The
// file holds an installer key; callers must keep it private.
func readEnrollmentConfig(path string) (contracts.EnrollmentConfigV1, error) {
	var cfg contracts.EnrollmentConfigV1
	f, err := os.Open(path)
	if err != nil {
		return cfg, errors.New("open enrollment config")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, contracts.MaxEnrollmentConfigBytesV1+1))
	if err != nil || len(data) > contracts.MaxEnrollmentConfigBytesV1 {
		return cfg, errors.New("enrollment config is unreadable or too large")
	}
	defer clear(data)
	if json.Unmarshal(data, &cfg) != nil || cfg.Validate() != nil {
		return cfg, errors.New("invalid enrollment config")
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
	expires, _ := time.Parse(time.RFC3339, cfg.ExpiresAt)
	i, err := s.pendingIdentity()
	if err != nil {
		return accepted, err
	}
	deviceID, err := installerDeviceID(i, cfg.DevicePrefix)
	if err != nil {
		return accepted, err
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
			if client, origin, err := discoverController(ctx, cfg, caPEM, logf); err == nil {
				provisionMeshDelivery(ctx, s, client, origin, cfg.InstallerKey, logf)
				client.CloseIdleConnections()
			}
		}
		return receipt, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return accepted, err
	}
	// Pin the scope before any network use, so a retry after an outage
	// resumes with the same keys and device ID.
	if err := s.pinScope(i.start(cfg.DeploymentID, deviceID)); err != nil {
		return accepted, err
	}
	if !expires.After(time.Now()) {
		return accepted, errors.New("installer has expired; download a new one from the console")
	}
	client, origin, err := discoverController(ctx, cfg, caPEM, logf)
	if err != nil {
		return accepted, err
	}
	defer client.CloseIdleConnections()
	logf("requesting a one-use enrollment token from %s for %s", origin, deviceID)
	var token contracts.BootstrapTokenV1
	request := contracts.InstallerTokenRequestV1{SchemaVersion: contracts.InstallerTokenRequestV1Version, DeviceID: deviceID}
	if err := postInstallerToken(ctx, client, origin, cfg.InstallerKey, request, &token); err != nil {
		return accepted, err
	}
	tokenExpires, _ := time.Parse(time.RFC3339, token.ExpiresAt)
	if token.DeploymentID != cfg.DeploymentID || token.DeviceID != deviceID || !tokenExpires.After(time.Now()) {
		return accepted, errors.New("controller returned a token for another scope or an expired token")
	}
	accepted, err = enrollIdentity(ctx, s, i, client, origin, token)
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/enrollment/mesh-delivery", nil)
	if err != nil {
		return cfg, errors.New("create mesh delivery request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+installerKey)
	response, err := client.Do(req)
	if err != nil {
		return cfg, errors.New("mesh delivery request failed")
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return cfg, errors.New("the controller has no mesh server configured")
	case http.StatusForbidden:
		return cfg, errors.New("installer was rejected: it is revoked, expired or not for this controller")
	default:
		return cfg, fmt.Errorf("mesh delivery answered HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxMeshEnrollmentResponseBytes+1))
	if err != nil || len(body) > maxMeshEnrollmentResponseBytes || json.Unmarshal(body, &cfg) != nil || cfg.Validate() != nil {
		return cfg, errors.New("invalid mesh delivery response")
	}
	return cfg, nil
}

// discoverController returns a client for the first origin that answers
// discovery over verified TLS with the configured deployment ID. When caPEM is
// set, each origin is verified against caPEM first and then against system
// roots if TLS verification fails, so mixed private-CA (LAN/localhost) and
// public-CA (domain/tunnel) priority lists work together.
func discoverController(ctx context.Context, cfg contracts.EnrollmentConfigV1, caPEM []byte, logf func(string, ...any)) (*http.Client, string, error) {
	for _, candidate := range cfg.Origins {
		client, origin, err := enrollmentClientPEM(candidate, caPEM)
		if err != nil {
			return nil, "", err
		}
		err = probeController(ctx, client, origin, cfg.DeploymentID)
		if err == nil {
			logf("controller %s is live", origin)
			return client, origin, nil
		}
		client.CloseIdleConnections()
		if len(caPEM) > 0 && errors.Is(err, errDiscoveryTLSVerify) {
			sysClient, sysOrigin, sysErr := enrollmentClientWithPool(candidate, systemRootCAs())
			if sysErr == nil {
				if probeErr := probeController(ctx, sysClient, sysOrigin, cfg.DeploymentID); probeErr == nil {
					logf("controller %s is live (verified via system roots)", sysOrigin)
					return sysClient, sysOrigin, nil
				} else {
					err = probeErr
				}
				sysClient.CloseIdleConnections()
			}
		}
		logf("controller %s not usable: %s", origin, err)
	}
	return nil, "", errors.New("no configured controller origin answered; check the network and the console's controller addresses")
}

func probeController(ctx context.Context, client *http.Client, origin, deploymentID string) error {
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/enrollment/discovery", nil)
	if err != nil {
		return errors.New("create discovery request")
	}
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		var verifyErr *tls.CertificateVerificationError
		var unknownAuth x509.UnknownAuthorityError
		var certInvalid x509.CertificateInvalidError
		if errors.As(err, &verifyErr) || errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) {
			return errDiscoveryTLSVerify
		}
		return errors.New("unreachable or TLS verification failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("discovery answered HTTP %d", response.StatusCode)
	}
	var discovery contracts.EnrollmentDiscoveryV1
	body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(body) > 4096 || json.Unmarshal(body, &discovery) != nil || discovery.Validate() != nil {
		return errors.New("invalid discovery response")
	}
	if discovery.DeploymentSHA256 != contracts.DeploymentDigestV1(deploymentID) {
		return errors.New("controller serves another deployment")
	}
	return nil
}

// postInstallerToken exchanges the installer key. Unlike admission, a lost
// response here only spends one installer use; the next run asks again.
func postInstallerToken(ctx context.Context, client *http.Client, origin, key string, request contracts.InstallerTokenRequestV1, token *contracts.BootstrapTokenV1) error {
	err := postEnrollment(ctx, client, origin+"/v1/enrollment/installer-tokens", key, http.StatusCreated, request, token)
	var rejected *enrollmentRejection
	switch {
	case err == nil:
		return nil
	case errors.As(err, &rejected) && rejected.status == http.StatusConflict:
		return errors.New("this device is already enrolled under another identity; use the console to retire it first")
	case errors.As(err, &rejected):
		return errors.New("installer was rejected: it is revoked, expired, used up or not for this controller")
	default:
		return errors.New("installer token request failed; retry later")
	}
}
