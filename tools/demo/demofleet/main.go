// Command demofleet enrolls the committed demo catalog and delivers fixture
// telemetry through the real endpoint-agent. Enrollment, signatures, sequence
// numbers and mesh delivery are the agent's. Every payload sets source to
// "fixture".
//
//	demofleet --catalog tools/demo/fleet-seed/nodes.json --agent bin/endpoint-agent \
//	  --endpoints-dir demo/endpoints --origin https://localhost --ca-file demo/controller-ca.pem \
//	  --session-file demo/session.env --mesh-server-key <key> --ack-key-file demo/controller-ack.pub \
//	  --derp-region-file demo/endpoint-region.json --mesh-address-file demo/state/mesh/mesh-address
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const sessionCookie = "__Host-device-audit-session"

type config struct {
	agent, catalogPath, endpointsDir, origin, caFile, sessionFile string
	meshServerKey, ackKeyFile, regionFile, meshAddressFile        string
	workers                                                       int
	refresh                                                       time.Duration
}

func main() {
	var c config
	flag.StringVar(&c.agent, "agent", "", "v1.0.1 endpoint-agent binary")
	flag.StringVar(&c.catalogPath, "catalog", "", "demo fleet catalog JSON")
	flag.StringVar(&c.endpointsDir, "endpoints-dir", "", "directory of per-device agent state")
	flag.StringVar(&c.origin, "origin", "", "controller HTTPS origin")
	flag.StringVar(&c.caFile, "ca-file", "", "controller CA certificate")
	flag.StringVar(&c.sessionFile, "session-file", "", "file with cookie= and csrf= lines for a local demo admin session")
	flag.StringVar(&c.meshServerKey, "mesh-server-key", "", "controller mesh public key")
	flag.StringVar(&c.ackKeyFile, "ack-key-file", "", "controller acknowledgement public key")
	flag.StringVar(&c.regionFile, "derp-region-file", "", "DERP region JSON")
	flag.StringVar(&c.meshAddressFile, "mesh-address-file", "", "controller mesh address to copy after enrollment")
	flag.IntVar(&c.workers, "workers", 4, "devices seeded at once")
	flag.DurationVar(&c.refresh, "refresh", 0, "after seeding, keep current and stale nodes at their catalog ages (0 refreshes once, then exits)")
	flag.Parse()
	if c.agent == "" || c.catalogPath == "" || c.endpointsDir == "" || c.origin == "" || c.caFile == "" || c.sessionFile == "" ||
		c.meshServerKey == "" || c.ackKeyFile == "" || c.regionFile == "" || c.meshAddressFile == "" || c.workers < 1 {
		fmt.Fprintln(os.Stderr, "demofleet: agent, catalog, endpoints-dir, origin, ca-file, session-file, mesh-server-key, ack-key-file, derp-region-file and mesh-address-file are required")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, c); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("demo fleet seed failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, c config) error {
	cat, err := loadCatalog(c.catalogPath)
	if err != nil {
		return err
	}
	cookie, csrf, err := readSession(c.sessionFile)
	if err != nil {
		return err
	}
	client, err := httpClient(c.caFile)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.endpointsDir, 0o700); err != nil {
		return err
	}
	meshAddress, err := os.ReadFile(c.meshAddressFile)
	if err != nil {
		return fmt.Errorf("read mesh address: %w", err)
	}
	pending := make([]node, 0, len(cat.Nodes))
	for _, n := range cat.Nodes {
		if seeded(c, n) {
			slog.Info("already seeded", "device_id", n.DeviceID)
			continue
		}
		pending = append(pending, n)
	}
	tokens := map[string][]byte{}
	defer func() {
		for _, token := range tokens {
			clear(token)
		}
	}()
	for _, n := range pending {
		enrolled, err := alreadyEnrolled(ctx, c, n)
		if err != nil {
			return err
		}
		if enrolled {
			continue
		}
		token, err := issueToken(ctx, client, c.origin, cookie, csrf, n.DeviceID)
		if err != nil {
			return fmt.Errorf("%s: %w", n.DeviceID, err)
		}
		tokens[n.DeviceID] = token
	}
	// Enroll before the history send. History is the slow part, and the
	// inventory write below has to land while the demo admin session is still fresh.
	if err := parallel(ctx, c.workers, pending, func(n node) error {
		return enrollOne(ctx, c, n, tokens[n.DeviceID], meshAddress)
	}); err != nil {
		return err
	}
	if err := publishInventory(ctx, client, c.origin, cookie, csrf, cat.Nodes); err != nil {
		return err
	}
	if err := parallel(ctx, c.workers, pending, func(n node) error {
		return deliverHistory(ctx, c, n)
	}); err != nil {
		return err
	}
	// The seed can take longer than the 3-minute current window. One pass
	// restamps current and stale nodes, then an optional loop holds that mix.
	if err := refreshAges(ctx, c, cat.Nodes); err != nil {
		return err
	}
	slog.Info("demo fleet ready", "nodes", len(cat.Nodes), "seeded_this_run", len(pending))
	if c.refresh <= 0 {
		return nil
	}
	ticker := time.NewTicker(c.refresh)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := refreshAges(ctx, c, cat.Nodes); err != nil {
				slog.Warn("refresh failed; the next round retries", "error", err)
			}
		}
	}
}

// refreshAges sends one new fixture sample whose collected time is the
// catalog age. Offline samples stay offline as the clock moves, and nodes
// with no sample are left untouched.
func refreshAges(ctx context.Context, c config, nodes []node) error {
	var due []node
	for _, n := range nodes {
		if n.Freshness == "current" || n.Freshness == "stale" {
			due = append(due, n)
		}
	}
	return parallel(ctx, c.workers, due, func(n node) error {
		at := time.Now().UTC().Add(-n.lastAge()).Truncate(time.Second)
		return deliver(ctx, c, n, at, historySamples-1)
	})
}

func enrollOne(ctx context.Context, c config, n node, token, meshAddress []byte) error {
	dir := filepath.Join(c.endpointsDir, n.DeviceID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	enrolled, err := alreadyEnrolled(ctx, c, n)
	if err != nil {
		return err
	}
	if !enrolled {
		if len(token) == 0 {
			return errors.New("missing enrollment credential")
		}
		if _, err := agent(ctx, c, token, "--enroll", "--state-dir", dir, "--enrollment-origin", c.origin, "--ca-file", c.caFile); err != nil {
			return fmt.Errorf("enroll: %w", err)
		}
		slog.Info("enrolled", "device_id", n.DeviceID)
	}
	// Rewrite the address even when enrollment already succeeded. A failed write
	// on an earlier run would otherwise leave the device unable to deliver.
	if err := os.WriteFile(filepath.Join(dir, "mesh-address"), meshAddress, 0o600); err != nil {
		return err
	}
	return nil
}

func deliverHistory(ctx context.Context, c config, n node) error {
	dir := filepath.Join(c.endpointsDir, n.DeviceID)
	if n.hasTelemetry() {
		times := n.sampleTimes(time.Now().UTC())
		for i, at := range times {
			if i == len(times)-1 {
				at = time.Now().UTC().Add(-n.lastAge()).Truncate(time.Second)
			}
			if err := deliver(ctx, c, n, at, i); err != nil {
				return fmt.Errorf("sample %d: %w", i+1, err)
			}
		}
		slog.Info("history delivered", "device_id", n.DeviceID, "samples", historySamples, "condition", n.Condition, "freshness", n.Freshness)
	} else {
		slog.Info("enrolled without samples", "device_id", n.DeviceID)
	}
	return os.WriteFile(filepath.Join(dir, "demo-fleet-seeded"), []byte("fixture\n"), 0o600)
}

func publishInventory(ctx context.Context, client *http.Client, origin, cookie, csrf string, nodes []node) error {
	for _, n := range nodes {
		status, _, err := consoleJSON(ctx, client, http.MethodGet, origin+"/console/api/devices/"+n.DeviceID+"/inventory", cookie, csrf, nil)
		if err != nil {
			return err
		}
		if status == http.StatusOK {
			continue
		}
		if status != http.StatusNotFound {
			return fmt.Errorf("%s: inventory read returned %d", n.DeviceID, status)
		}
		body, err := json.Marshal(contracts.InventoryUpdateV1{
			SchemaVersion: contracts.InventoryUpdateV1Version, DeviceID: n.DeviceID, ExpectedRevision: 0,
			ObservedAt:      time.Now().UTC().Add(-time.Minute).Truncate(time.Second),
			SourceReference: "demo:fixture-catalog", Inventory: n.inventory(),
		})
		if err != nil {
			return err
		}
		status, _, err = consoleJSON(ctx, client, http.MethodPut, origin+"/console/api/devices/"+n.DeviceID+"/inventory", cookie, csrf, body)
		if err != nil {
			return err
		}
		if status != http.StatusCreated {
			return fmt.Errorf("%s: inventory update returned %d", n.DeviceID, status)
		}
		slog.Info("inventory recorded", "device_id", n.DeviceID, "source", "demo:fixture-catalog")
	}
	return nil
}

func consoleJSON(ctx context.Context, client *http.Client, method, url, cookie, csrf string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", originOf(url))
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Cookie", sessionCookie+"="+cookie)
	response, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, payload, err
}

func originOf(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			return raw[:i+3+slash]
		}
	}
	return raw
}

func deliver(ctx context.Context, c config, n node, at time.Time, index int) error {
	sample, err := n.sample(at, index)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	dir := filepath.Join(c.endpointsDir, n.DeviceID)
	envelope, err := agent(ctx, c, payload, "--sign-evidence", "--state-dir", dir)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	if _, err := agent(ctx, c, envelope, "--transport", "mesh", "--state-dir", dir,
		"--mesh-server-key", c.meshServerKey, "--controller-ack-key-file", c.ackKeyFile,
		"--derp-region-file", c.regionFile); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	return nil
}

func parallel(ctx context.Context, workers int, nodes []node, fn func(node) error) error {
	jobs := make(chan node)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first error
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				if err := fn(n); err != nil && ctx.Err() == nil {
					slog.Error("device failed", "device_id", n.DeviceID, "error", err)
					mu.Lock()
					if first == nil {
						first = fmt.Errorf("%s: %w", n.DeviceID, err)
					}
					mu.Unlock()
				}
			}
		}()
	}
	for _, n := range nodes {
		mu.Lock()
		failed := first != nil
		mu.Unlock()
		if failed || ctx.Err() != nil {
			break
		}
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	return first
}

func seeded(c config, n node) bool {
	_, err := os.Stat(filepath.Join(c.endpointsDir, n.DeviceID, "demo-fleet-seeded"))
	return err == nil
}

func alreadyEnrolled(ctx context.Context, c config, n node) (bool, error) {
	dir := filepath.Join(c.endpointsDir, n.DeviceID)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	out, err := agent(ctx, c, nil, "--identity-status", "--state-dir", dir)
	if err != nil {
		return false, nil
	}
	var receipt contracts.EnrollmentAcceptedV1
	if json.Unmarshal(out, &receipt) != nil || receipt.DeviceID != n.DeviceID {
		return false, nil
	}
	return true, nil
}

func issueToken(ctx context.Context, client *http.Client, origin, cookie, csrf, deviceID string) ([]byte, error) {
	body, err := json.Marshal(contracts.BootstrapTokenRequestV1{
		SchemaVersion: contracts.BootstrapTokenRequestV1Version, DeviceID: deviceID,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/admin/bootstrap-tokens", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Cookie", sessionCookie+"="+cookie)
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("bootstrap token: %s", response.Status)
	}
	var token contracts.BootstrapTokenV1
	if json.Unmarshal(payload, &token) != nil || token.Validate() != nil || token.DeviceID != deviceID {
		return nil, errors.New("controller returned an invalid bootstrap credential")
	}
	return payload, nil
}

func readSession(path string) (cookie, csrf string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "cookie":
			cookie = value
		case "csrf":
			csrf = value
		}
	}
	if cookie == "" || csrf == "" {
		return "", "", errors.New("session file needs cookie= and csrf= lines")
	}
	return cookie, csrf, nil
}

func httpClient(caFile string) (*http.Client, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid controller CA")
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: pool,
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func agent(ctx context.Context, c config, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.agent, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}
