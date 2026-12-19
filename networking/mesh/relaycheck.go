package mesh

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var (
	// ErrRelayUnavailable wraps every CheckRelay failure so callers can report it.
	ErrRelayUnavailable = errors.New("self-hosted DERP relay unavailable")
	// ErrRelayCertPinMismatch reports a sha256-raw relay certificate pin mismatch.
	ErrRelayCertPinMismatch = errors.New("relay certificate pin mismatch")
	// ErrRelayTLS reports a non-pin TLS verification or handshake failure against the relay.
	ErrRelayTLS = errors.New("relay TLS verification failed")
	// ErrRelayUnreachable reports a TCP, DNS, timeout, or DERP upgrade failure reaching the relay.
	ErrRelayUnreachable = errors.New("relay unreachable")
	// ErrRelayAdmissionDenied reports that the relay closed the session after receiving the client's network key.
	ErrRelayAdmissionDenied = errors.New("relay closed session after handshake")
)

// Tailcat discovers the controller through the configured relay, so a cold
// mesh session needs it even when the data path later goes direct.
const relayCheckTimeout = 10 * time.Second

// CheckRelay connects to the configured self-hosted relay with an admitted
// network key using the same pinned DERP client and TLS verification as the
// mesh, then requires a DERP ping reply. This fails on an unreachable endpoint,
// an untrusted or mismatched certificate, or relay admission denial. It never
// weakens TLS, consults public relays, or affects peer authentication.
func CheckRelay(ctx context.Context, cfg DERPConfig, networkPrivateKey []byte) error {
	if err := validateDERP(cfg); err != nil {
		return err
	}
	if len(networkPrivateKey) != 32 {
		return errors.New("admitted network private key required")
	}
	nodeKey := key.NodePrivateFromRaw32(mem.B(networkPrivateKey))
	if nodeKey.IsZero() {
		return errors.New("invalid network identity")
	}
	return checkRelay(ctx, cfg, nodeKey)
}

// CheckServerRelay runs CheckRelay with the controller's persisted node key.
// Call it before NewServer: it briefly takes the state lock.
func CheckServerRelay(ctx context.Context, stateDir string, cfg DERPConfig) error {
	if err := validateDERP(cfg); err != nil {
		return err
	}
	state, release, err := loadServerState(stateDir)
	if err != nil {
		return err
	}
	nodeKey := state.Node
	release()
	return checkRelay(ctx, cfg, nodeKey)
}

func checkRelay(ctx context.Context, cfg DERPConfig, nodeKey key.NodePrivate) error {
	ctx, cancel := context.WithTimeout(ctx, relayCheckTimeout)
	defer cancel()
	node := cfg.Region.Nodes[0]
	where := fmt.Sprintf("region %d host %s port %d", cfg.Region.RegionID, node.HostName, node.DERPPort)
	bridge, err := newDERPBridge(cfg.Region)
	if err != nil {
		return fmt.Errorf("%w: %s: bridge: %v", ErrRelayUnavailable, where, err)
	}
	defer bridge.Close()
	c := derphttp.NewRegionClient(nodeKey, discardLog, netmon.NewStatic(), func() *tailcfg.DERPRegion { return bridge.region() })
	defer c.Close()
	if err := c.Connect(ctx); err != nil {
		cause := classifyRelayDialError(bridge.lastDialErr())
		return fmt.Errorf("%w: %w: %s: connect: %v", ErrRelayUnavailable, cause, where, err)
	}
	var ping [8]byte
	if _, err := rand.Read(ping[:]); err != nil {
		return errors.New("generate relay ping")
	}
	if err := c.SendPing(ping); err != nil {
		return fmt.Errorf("%w: %w: %s: ping: %v", ErrRelayUnavailable, ErrRelayAdmissionDenied, where, err)
	}
	result := make(chan error, 1)
	go func() {
		for {
			m, err := c.Recv()
			if err != nil {
				result <- fmt.Errorf("connection closed (relay admission denied or relay failed): %v", err)
				return
			}
			if pong, ok := m.(derp.PongMessage); ok && pong == derp.PongMessage(ping) {
				result <- nil
				return
			}
		}
	}()
	select {
	case err := <-result:
		if err != nil {
			return fmt.Errorf("%w: %w: %s: %v", ErrRelayUnavailable, ErrRelayAdmissionDenied, where, err)
		}
		return nil
	case <-ctx.Done():
		c.Close()
		return fmt.Errorf("%w: %w: %s: no ping reply before deadline", ErrRelayUnavailable, ErrRelayUnreachable, where)
	}
}

func classifyPinnedCertError(err error) error {
	msg := err.Error()
	if strings.Contains(msg, "cert hash does not match expected cert hash") ||
		strings.Contains(msg, "expected cert not presented") ||
		strings.Contains(msg, "unexpected multiple certs presented") {
		return fmt.Errorf("%w: %w", ErrRelayCertPinMismatch, err)
	}
	return fmt.Errorf("%w: %w", ErrRelayTLS, err)
}

func classifyRelayDialError(err error) error {
	if err == nil {
		return ErrRelayUnreachable
	}
	if errors.Is(err, ErrRelayCertPinMismatch) {
		return ErrRelayCertPinMismatch
	}
	if errors.Is(err, ErrRelayTLS) {
		return ErrRelayTLS
	}
	if isRelayTLSError(err) {
		return ErrRelayTLS
	}
	return ErrRelayUnreachable
}

func isRelayTLSError(err error) bool {
	var certVerify *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var sysRoots x509.SystemRootsError
	var recordHdr tls.RecordHeaderError
	var alertErr tls.AlertError
	if errors.As(err, &certVerify) || errors.As(err, &unknownAuth) || errors.As(err, &hostnameErr) ||
		errors.As(err, &certInvalid) || errors.As(err, &sysRoots) || errors.As(err, &recordHdr) ||
		errors.As(err, &alertErr) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:")
}
