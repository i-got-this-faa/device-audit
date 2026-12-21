package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	enrollmentAttempts = 3
	maxEnrollmentWait  = 5 * time.Second
	clockFix           = "synchronize this machine's clock (w32tm /resync or timedatectl set-ntp true)"
)

// The agent trusts only the controller's CA, so an HTTPS-inspecting proxy
// shows up as an untrusted certificate; the fix names both causes.
var errUntrustedEnrollmentCA = errors.New("TLS certificate untrusted. If this network inspects HTTPS, exempt the controller address from inspection. Otherwise create a new installer in Onboarding: it includes this controller's CA. If the controller uses another certificate, add its CA under Additional CA certificate first")

// Return fixed diagnostics only. Transport errors can contain URLs, headers,
// certificate contents or text supplied by the remote peer.
func enrollmentTransportError(err error) (error, bool) {
	var dns *net.DNSError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	var verify *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var op *net.OpError
	switch {
	case errors.As(err, &dns):
		return errors.New("DNS lookup failed. Correct the controller's DNS record"), dns.IsTemporary || dns.IsTimeout
	case errors.As(err, &host):
		return errors.New("TLS hostname mismatch. Use a controller address listed on its certificate in Onboarding"), false
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		if invalid.Cert != nil && time.Now().Before(invalid.Cert.NotBefore) {
			return errors.New("TLS certificate is not yet valid. " + clockFix), false
		}
		return errors.New("TLS certificate expired. Renew the controller certificate chain"), false
	case errors.As(err, &unknown):
		return errUntrustedEnrollmentCA, false
	case errors.As(err, &verify) || errors.As(err, &invalid) || errors.As(err, &record) || errors.As(err, &alert):
		return errors.New("TLS handshake failed. If this network inspects or blocks HTTPS, exempt the controller address. Otherwise configure TLS 1.3 with a valid certificate on the controller listener"), false
	case errors.As(err, &op) && op.Op == "dial":
		return errors.New("TCP connection failed. The agent connects directly, not through a proxy: allow direct HTTPS from this device to the controller's port"), true
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("controller request timed out. Allow direct HTTPS from this device to the controller (the agent does not use a proxy) and check the controller's HTTPS listener, then retry"), true
	default:
		return errors.New("controller connection interrupted, admission uncertain. Retry with the same identity"), true
	}
}

type enrollmentRejection struct {
	status            int
	reason            string
	installerExchange bool
}

func (e *enrollmentRejection) Error() string {
	var fix string
	switch e.reason {
	case contracts.EnrollmentRejectionInstallerExpired:
		fix = "installer expired. In Onboarding, use Create installer with a new lifetime"
	case contracts.EnrollmentRejectionInstallerRevoked:
		fix = "installer revoked. In Onboarding, use Create installer to issue a replacement"
	case contracts.EnrollmentRejectionInstallerExhausted:
		fix = "installer exhausted. In Onboarding, use Create installer with enough device slots"
	case contracts.EnvelopeRejectionBootstrapInvalid:
		fix = "credential rejected. Have the operator verify the retained identity and admission status before retrying"
	case contracts.EnvelopeRejectionDeploymentMismatch:
		fix = "wrong deployment. Download the installer from the intended controller's Onboarding page"
	case contracts.EnvelopeRejectionInvalidSignature:
		fix = "signature rejected. Restore the original endpoint signing key"
	case contracts.EnvelopeRejectionEnrollmentConflict, contracts.EnvelopeRejectionChallengeReused:
		fix = "identity conflict. Have the operator reconcile the retained identity with the console device record"
	case contracts.EnvelopeRejectionKeyMismatch:
		fix = "key mismatch. Check the device ID in Devices and restore its original signing key"
	case contracts.EnvelopeRejectionChallengeExpired:
		fix = "challenge expired. Restart enrollment with the same identity to request a fresh challenge"
	case contracts.EnvelopeRejectionStorageUnavailable:
		fix = "storage unavailable. Run controller --check-config and restore database access before retrying"
	case contracts.EnvelopeRejectionInvalidPayload:
		fix = "invalid enrollment request. Download a matching installer from Onboarding"
	case contracts.EnrollmentRejectionSettingsRequired:
		fix = "missing enrollment settings. Save the controller addresses in Onboarding"
	case contracts.EnrollmentRejectionCAPEMTooLarge:
		fix = "controller CA bundle exceeds 16 KiB. Shorten the additional CA in Onboarding and create a new installer"
	case "tls_required":
		fix = "HTTPS required. Use the HTTPS controller address from Onboarding"
	case contracts.EnvelopeRejectionExpired, contracts.EnvelopeRejectionFutureTimestamp:
		fix = clockFix
	case contracts.EnrollmentRejectionMeshDeliveryUnavailable:
		fix = "no mesh server configured. Enable mesh delivery on the controller"
	case contracts.EnrollmentRejectionDeviceNameTaken:
		fix = "device name taken. Choose another ID or leave it blank for automatic numbering."
	default:
		switch {
		case e.status >= 500 || e.status == 408 || e.status == 429:
			fix = "admission uncertain. Retry later with the same identity"
		case e.status == 400:
			fix = "request rejected. Install matching controller and endpoint versions"
		case e.status == 403 || e.status == 401:
			fix = "credential rejected. Verify the enrollment credential with the controller administrator"
		case e.status == 409:
			fix = "identity conflict. Have the operator reconcile the retained identity with the console device record"
		default:
			fix = "check that the controller proxy routes /v1/enrollment to the controller"
		}
	}
	return fmt.Sprintf("HTTP %d: %s", e.status, fix)
}

// A server asking for a longer wait ends this bounded run. Retrying early
// would violate Retry-After. Never convert an unbounded integer to a duration.
func enrollmentRetryDelay(header string, attempt int, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(header, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		if seconds > uint64(maxEnrollmentWait/time.Second) {
			return maxEnrollmentWait + 1
		}
		return time.Duration(seconds) * time.Second
	}
	if until, err := http.ParseTime(header); err == nil {
		return max(0, until.Sub(now))
	}
	return (100 * time.Millisecond) << attempt
}

// enrollmentHTTP retries identical wire bytes, including the signed admission.
// A nil input selects GET. Callers validate the success status and wire type.
func enrollmentHTTP(ctx context.Context, client *http.Client, endpoint, token string, input any, limit int64) (int, []byte, http.Header, error) {
	var data []byte
	method := http.MethodGet
	if input != nil {
		method = http.MethodPost
		var err error
		data, err = json.Marshal(input)
		if err != nil {
			return 0, nil, nil, errors.New("cannot encode enrollment. Reinstall the endpoint agent")
		}
	}
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return 0, nil, nil, fmt.Errorf("%w. Retry enrollment with the retained identity", ctx.Err())
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(data))
		if err != nil {
			return 0, nil, nil, errors.New("invalid enrollment address. Correct the controller origin in Onboarding")
		}
		req.Header.Set("Accept", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if input != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		status, body, headers, retry, err := enrollmentAttempt(client, req, limit)
		if ctx.Err() != nil {
			clear(body)
			return 0, nil, nil, fmt.Errorf("%w. Retry enrollment with the retained identity", ctx.Err())
		}
		if !retry || attempt+1 >= enrollmentAttempts {
			return status, body, headers, err
		}
		delay := enrollmentRetryDelay(headers.Get("Retry-After"), attempt, time.Now())
		if delay > maxEnrollmentWait {
			return status, nil, headers, err
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= delay {
			return status, nil, headers, err
		}
		select {
		case <-ctx.Done():
			continue
		case <-time.After(delay):
		}
	}
}

func enrollmentAttempt(client *http.Client, req *http.Request, limit int64) (status int, body []byte, headers http.Header, retry bool, err error) {
	resp, err := client.Do(req)
	if err != nil {
		failure, temporary := enrollmentTransportError(err)
		return 0, nil, nil, temporary, failure
	}
	defer resp.Body.Close()
	if server, parseErr := http.ParseTime(resp.Header.Get("Date")); parseErr == nil && time.Since(server).Abs() > contracts.EnvelopeMaxFutureSkewV1 {
		return resp.StatusCode, nil, nil, false, errors.New("controller Date differs by more than five minutes. " + clockFix)
	}
	status = resp.StatusCode
	body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if status != http.StatusOK && status != http.StatusCreated {
		defer clear(body)
		rejected := &enrollmentRejection{status: status, installerExchange: req.URL.Path == "/v1/enrollment/installer-tokens"}
		var failure contracts.EnrollmentErrorV1
		if status >= 400 && status < 500 && err == nil && int64(len(body)) <= limit && json.Unmarshal(body, &failure) == nil && failure.Validate() == nil {
			rejected.reason = failure.Reason
		}
		return status, nil, resp.Header, status == 408 || status == 429 || status >= 500, rejected
	}
	if err != nil || int64(len(body)) > limit || len(body) == 0 {
		clear(body)
		return status, nil, resp.Header, err != nil || len(body) == 0, errors.New("incomplete enrollment response, admission uncertain. Retry with the same identity")
	}
	return status, body, resp.Header, false, nil
}
