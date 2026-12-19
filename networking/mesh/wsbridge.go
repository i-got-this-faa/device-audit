package mesh

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/net/tlsdial"
	"tailscale.com/net/wsconn"
	"tailscale.com/tailcfg"
)

// derpBridge is a local loopback-only HTTP/1.1 DERP shim that lets tailcat
// connect to a self-hosted relay over either native Upgrade: DERP or
// WebSocket-DERP (Upgrade: websocket, Sec-WebSocket-Protocol: derp) on every
// OS, including Windows. Native DERP is tried first; if an HTTP proxy such as
// Cloudflare Tunnel rejects Upgrade: DERP with a non-101 status, the bridge
// immediately dials WebSocket-DERP using the same verified TLS configuration.
type derpBridge struct {
	orig    *tailcfg.DERPRegion
	local   *tailcfg.DERPRegion
	server  *http.Server
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	conns   map[io.Closer]struct{}
	dialErr error
	closed  bool
	closeWG sync.WaitGroup
}

func newDERPBridge(orig *tailcfg.DERPRegion) (*derpBridge, error) {
	if orig == nil || len(orig.Nodes) == 0 || orig.Nodes[0] == nil {
		return nil, errors.New("DERP region has no nodes")
	}
	cert, err := ephemeralLoopbackCert()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback DERP bridge: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	b := &derpBridge{
		orig: orig,
		local: &tailcfg.DERPRegion{
			RegionID:   orig.RegionID,
			RegionCode: orig.RegionCode,
			RegionName: orig.RegionName,
			Nodes: []*tailcfg.DERPNode{{
				Name:             orig.Nodes[0].Name,
				RegionID:         orig.RegionID,
				HostName:         "127.0.0.1",
				IPv4:             "127.0.0.1",
				IPv6:             "none",
				DERPPort:         port,
				STUNPort:         -1,
				InsecureForTests: true,
			}},
		},
		ctx:    ctx,
		cancel: cancel,
		conns:  make(map[io.Closer]struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/derp", b.handleDERP)
	mux.HandleFunc("/derp/probe", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/derp/latency-check", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	b.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	b.closeWG.Add(1)
	go func() {
		defer b.closeWG.Done()
		_ = b.server.ServeTLS(ln, "", "")
	}()
	return b, nil
}

func (b *derpBridge) region() *tailcfg.DERPRegion { return b.local }

func (b *derpBridge) track(c io.Closer) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	b.conns[c] = struct{}{}
	return true
}

func (b *derpBridge) untrack(c io.Closer) {
	b.mu.Lock()
	delete(b.conns, c)
	b.mu.Unlock()
}

func (b *derpBridge) setDialErr(err error) {
	b.mu.Lock()
	b.dialErr = err
	b.mu.Unlock()
}

func (b *derpBridge) lastDialErr() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dialErr
}

func (b *derpBridge) Close() error {
	b.cancel()
	b.mu.Lock()
	b.closed = true
	active := make([]io.Closer, 0, len(b.conns))
	for c := range b.conns {
		active = append(active, c)
	}
	b.conns = nil
	b.mu.Unlock()
	for _, c := range active {
		_ = c.Close()
	}
	err := b.server.Close()
	b.closeWG.Wait()
	return err
}

func (b *derpBridge) handleDERP(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "derp") {
		http.Error(w, "DERP upgrade required", http.StatusUpgradeRequired)
		return
	}
	upConn, err := b.dialUpstream(r.Context(), b.orig.Nodes[0])
	if err != nil {
		b.setDialErr(err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	b.setDialErr(nil)
	if !b.track(upConn) {
		_ = upConn.Close()
		http.Error(w, "bridge closed", http.StatusServiceUnavailable)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		b.untrack(upConn)
		_ = upConn.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	localConn, brw, err := hj.Hijack()
	if err != nil {
		b.untrack(upConn)
		_ = upConn.Close()
		return
	}
	if !b.track(localConn) {
		b.untrack(upConn)
		_ = upConn.Close()
		_ = localConn.Close()
		return
	}
	if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"); err != nil || brw.Flush() != nil {
		b.untrack(localConn)
		b.untrack(upConn)
		_ = localConn.Close()
		_ = upConn.Close()
		return
	}

	b.closeWG.Add(1)
	go func() {
		defer b.closeWG.Done()
		defer func() {
			b.untrack(localConn)
			b.untrack(upConn)
			_ = localConn.Close()
			_ = upConn.Close()
		}()
		done := make(chan struct{}, 1)
		go func() {
			_, _ = io.Copy(upConn, brw)
			_ = upConn.Close()
			done <- struct{}{}
		}()
		_, _ = io.Copy(localConn, upConn)
		_ = localConn.Close()
		<-done
	}()
}

// dialUpstream tries native Upgrade: DERP first. If the upstream HTTP endpoint
// rejects the upgrade with a non-101 status (for example an HTTP reverse proxy
// or Cloudflare Tunnel that only permits WebSocket upgrades), it retries with
// WebSocket-DERP over the exact same verified TLS configuration.
func (b *derpBridge) dialUpstream(ctx context.Context, node *tailcfg.DERPNode) (net.Conn, error) {
	conn, statusRejected, err := dialNativeDERP(ctx, node)
	if err == nil {
		return conn, nil
	}
	if !statusRejected {
		return nil, err
	}
	wsConn, wsErr := dialWebSocketDERP(b.ctx, ctx, node)
	if wsErr != nil {
		return nil, fmt.Errorf("native DERP rejected (%v); websocket DERP failed: %w", err, wsErr)
	}
	return wsConn, nil
}

func upstreamTLSConfig(node *tailcfg.DERPNode) *tls.Config {
	tlsConf := tlsdial.Config(nil, &tls.Config{MinVersion: tls.VersionTLS12})
	tlsConf.ServerName = node.HostName
	if node.CertName != "" {
		if suf, ok := strings.CutPrefix(node.CertName, "sha256-raw:"); ok {
			tlsdial.SetConfigExpectedCertHash(tlsConf, suf)
			verify := tlsConf.VerifyConnection
			tlsConf.VerifyConnection = func(cs tls.ConnectionState) error {
				err := verify(cs)
				if err == nil {
					return nil
				}
				return classifyPinnedCertError(err)
			}
		} else {
			tlsConf.ServerName = node.CertName
			tlsdial.SetConfigExpectedCert(tlsConf, node.CertName)
		}
	}
	if node.InsecureForTests {
		tlsConf.InsecureSkipVerify = true
		tlsConf.VerifyConnection = nil
	}
	tlsConf.NextProtos = []string{"http/1.1"}
	return tlsConf
}

func upstreamDialAddr(node *tailcfg.DERPNode) string {
	host := node.HostName
	if node.IPv4 != "" && node.IPv4 != "none" {
		host = node.IPv4
	}
	return net.JoinHostPort(host, strconv.Itoa(node.DERPPort))
}

func dialNativeDERP(ctx context.Context, node *tailcfg.DERPNode) (net.Conn, bool, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config:    upstreamTLSConfig(node),
	}
	conn, err := dialer.DialContext(ctx, "tcp", upstreamDialAddr(node))
	if err != nil {
		return nil, false, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+node.HostName+"/derp", nil)
	if err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	req.Host = node.HostName
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "DERP")
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, true, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, false, nil
}

func dialWebSocketDERP(lifetimeCtx, dialCtx context.Context, node *tailcfg.DERPNode) (net.Conn, error) {
	addr := upstreamDialAddr(node)
	transport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: upstreamTLSConfig(node),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	urlStr := fmt.Sprintf("wss://%s/derp", net.JoinHostPort(node.HostName, strconv.Itoa(node.DERPPort)))
	ws, _, err := websocket.Dial(dialCtx, urlStr, &websocket.DialOptions{
		HTTPClient:   httpClient,
		Subprotocols: []string{"derp"},
	})
	if err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	return wsconn.NetConn(lifetimeCtx, ws, websocket.MessageBinary, urlStr), nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func ephemeralLoopbackCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
