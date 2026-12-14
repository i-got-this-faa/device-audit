package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestEnrollmentTransportDiagnostics(t *testing.T) {
	const marker = "private-server-marker"
	for _, tc := range []struct {
		cause          error
		diagnosis, fix string
	}{
		{&net.DNSError{Name: marker}, "DNS", "Correct"},
		{&net.OpError{Op: "dial", Err: errors.New(marker)}, "TCP", "Allow"},
		{&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, "untrusted", "Add"},
		{&tls.CertificateVerificationError{Err: x509.HostnameError{Host: marker}}, "hostname mismatch", "Use"},
		{&tls.CertificateVerificationError{Err: x509.CertificateInvalidError{Reason: x509.Expired}}, "expired", "Renew"},
		{tls.RecordHeaderError{Msg: marker}, "TLS handshake", "Configure"},
	} {
		err, _ := enrollmentTransportError(&url.Error{Op: "Post", URL: "https://" + marker, Err: tc.cause})
		if !strings.Contains(err.Error(), tc.diagnosis) || !strings.Contains(err.Error(), tc.fix) || strings.Contains(err.Error(), marker) {
			t.Errorf("unsafe or incomplete diagnostic %q", err)
		}
	}
}

func TestEnrollmentHTTPRejections(t *testing.T) {
	key := strings.Repeat("ab", 32)
	for reason, want := range map[string]string{
		contracts.EnrollmentRejectionInstallerRevoked:   "installer revoked",
		contracts.EnrollmentRejectionInstallerExpired:   "installer expired",
		contracts.EnrollmentRejectionInstallerExhausted: "installer exhausted",
		key: "credential rejected",
	} {
		t.Run(want, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.WriteHeader(403)
				json.NewEncoder(w).Encode(contracts.EnrollmentErrorV1{SchemaVersion: contracts.EnrollmentErrorV1Version, Reason: reason})
			}))
			defer server.Close()
			_, _, err := postInstallerToken(t.Context(), server.Client(), server.URL, key, contracts.InstallerTokenRequestV2{})
			if err == nil || !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), key) || requests.Load() != 1 {
				t.Fatalf("unexpected error %v, requests=%d", err, requests.Load())
			}
			if reason != key && !strings.Contains(err.Error(), "Create installer") {
				t.Fatal("missing console action")
			}
		})
	}
}

func TestEnrollmentDiscoverySkewHTTPAndRedaction(t *testing.T) {
	const marker = "secret-body-marker"
	for _, offset := range []time.Duration{time.Hour, -time.Hour, 0} {
		server, _, ca := distinctTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				t.Error("discovery sent a credential")
			}
			w.Header().Set("Date", time.Now().UTC().Add(offset).Format(http.TimeFormat))
			w.WriteHeader(404)
			fmt.Fprint(w, marker)
		}))
		cfg := contracts.EnrollmentConfigV1{Origins: []string{closedOrigin(t), server.URL}}
		log := &testLog{}
		_, _, err := discoverController(t.Context(), cfg, ca, true, log.logf)
		want := clockFix
		if offset == 0 {
			want = "HTTP 404"
		}
		if err == nil {
			t.Fatal("unexpected discovery success")
		}
		for _, msg := range []string{err.Error(), log.String()} {
			if strings.Contains(msg, marker) || !strings.Contains(msg, cfg.Origins[0]) || !strings.Contains(msg, "TCP") || !strings.Contains(msg, server.URL) || !strings.Contains(msg, want) {
				t.Fatalf("diagnostic %q", msg)
			}
		}
	}
}

func TestEnrollmentRetryAfter(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	if enrollmentRetryDelay("3", 0, now) != 3*time.Second || enrollmentRetryDelay(now.Add(2*time.Second).Format(http.TimeFormat), 0, now) != 2*time.Second || enrollmentRetryDelay("bad", 1, now) != 200*time.Millisecond || enrollmentRetryDelay(strings.Repeat("9", 32), 0, now) <= maxEnrollmentWait {
		t.Fatal("Retry-After parsing")
	}
	for _, test := range []struct {
		header       string
		status, want int
	}{{"0", 429, enrollmentAttempts}, {"0", 503, enrollmentAttempts}, {"60", 503, 1}, {"0", 400, 1}} {
		var count atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			w.Header().Set("Retry-After", test.header)
			w.WriteHeader(test.status)
		}))
		_, _, _, err := enrollmentHTTP(t.Context(), server.Client(), server.URL, "", nil, 4096)
		server.Close()
		if err == nil || int(count.Load()) != test.want {
			t.Errorf("HTTP %d: attempts=%d err=%v", test.status, count.Load(), err)
		}
	}
}

func TestEnrollmentRetryCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var count atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Retry-After", "4")
		w.WriteHeader(429)
		time.AfterFunc(100*time.Millisecond, cancel)
	}))
	defer server.Close()
	start := time.Now()
	_, _, _, err := enrollmentHTTP(ctx, server.Client(), server.URL, "", nil, 4096)
	if !errors.Is(err, context.Canceled) || count.Load() != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("cancellation failed: %v", err)
	}
}
