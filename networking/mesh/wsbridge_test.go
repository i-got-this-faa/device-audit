package mesh

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/i-got-this-faa/device-audit/networking/relay"
	"github.com/i-got-this-faa/device-audit/networking/relay/relaytest"
	"tailscale.com/types/key"
)

// TestDERPBridgeFallsBackToWebSocket simulates an HTTP proxy such as Cloudflare
// Tunnel that rejects Upgrade: DERP with HTTP 400 and only passes Upgrade:
// websocket. CheckRelay must automatically fall back to WebSocket-DERP over
// verified TLS while preserving relay admission checks.
func TestDERPBridgeFallsBackToWebSocket(t *testing.T) {
	dir := t.TempDir()
	admitted, denied := key.NewNode(), key.NewNode()
	ca := relaytest.NewCA(t, dir)
	certFile, keyFile := ca.Valid(t, dir, relaytest.Hostname)
	nodeKey := filepath.Join(dir, "relay.key")
	admission := filepath.Join(dir, "admission.json")
	if err := relay.InitializeNodeKey(nodeKey); err != nil {
		t.Fatal(err)
	}
	relaytest.WriteAdmission(t, admission, admitted.Public().UntypedHexString())

	r, err := relay.New(relay.Config{
		Hostname:      relaytest.Hostname,
		CertFile:      certFile,
		KeyFile:       keyFile,
		NodeKeyFile:   nodeKey,
		AdmissionFile: admission,
	})
	if err != nil {
		t.Fatal(err)
	}
	relayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayPort := relayLn.Addr().(*net.TCPAddr).Port
	go func() { _ = r.Serve(relayLn) }()
	t.Cleanup(func() { _ = r.Close() })

	// Proxy that rejects Upgrade: DERP (HTTP 400) and forwards WebSocket upgrades.
	target, _ := url.Parse("https://" + relayLn.Addr().String())
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	var nativeRejected, wsForwarded atomic.Int32
	proxyCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if strings.EqualFold(req.Header.Get("Upgrade"), "derp") {
				nativeRejected.Add(1)
				http.Error(w, "non-websocket upgrade blocked", http.StatusBadRequest)
				return
			}
			if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
				wsForwarded.Add(1)
			}
			rp.ServeHTTP(w, req)
		}),
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{proxyCert},
			NextProtos:   []string{"http/1.1"},
		},
	}
	go func() { _ = proxySrv.ServeTLS(proxyLn, "", "") }()
	t.Cleanup(func() { _ = proxySrv.Close() })

	// Pin the proxy's leaf certificate via sha256-raw:<hex> so TLS verification
	// is strictly enforced without InsecureForTests.
	sum := sha256.Sum256(proxyCert.Certificate[0])
	pin := "sha256-raw:" + hex.EncodeToString(sum[:])
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port
	_ = relayPort

	region := relay.Region(900, relaytest.Hostname, "127.0.0.1", proxyPort, pin)
	ctx := context.Background()

	admittedRaw := rawNodeKey(admitted)
	deniedRaw := rawNodeKey(denied)

	if err := CheckRelay(ctx, DERPConfig{Region: region}, admittedRaw); err != nil {
		t.Fatalf("CheckRelay over WebSocket fallback failed: %v", err)
	}
	if nativeRejected.Load() == 0 || wsForwarded.Load() == 0 {
		t.Fatalf("expected native DERP rejection then WebSocket fallback; nativeRejected=%d wsForwarded=%d",
			nativeRejected.Load(), wsForwarded.Load())
	}
	if err := CheckRelay(ctx, DERPConfig{Region: region}, deniedRaw); !errors.Is(err, ErrRelayUnavailable) {
		t.Fatalf("unadmitted key over WebSocket fallback should fail with ErrRelayUnavailable, got: %v", err)
	}

	// Wrong certificate pin must fail TLS verification without connecting.
	badPinRegion := relay.Region(900, relaytest.Hostname, "127.0.0.1", proxyPort, "sha256-raw:"+strings.Repeat("0", 64))
	if err := CheckRelay(ctx, DERPConfig{Region: badPinRegion}, admittedRaw); !errors.Is(err, ErrRelayUnavailable) {
		t.Fatalf("mismatched cert pin should fail, got: %v", err)
	}
}

func rawNodeKey(k key.NodePrivate) []byte {
	text, _ := k.MarshalText()
	b, _ := hex.DecodeString(strings.TrimPrefix(string(text), "privkey:"))
	return b
}

var _ io.Closer = (*derpBridge)(nil)
