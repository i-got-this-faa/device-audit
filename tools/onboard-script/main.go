// Command onboard-script renders the Linux and macOS onboarding script from an
// enrollment config on stdin, the way the controller serves it. The installer
// script tests run it, and an operator can use it to rebuild a lost script.
//
//	go run ./tools/onboard-script [-label L] [-agent-dir DIR] < device-audit-enrollment.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/i-got-this-faa/device-audit/internal/controller/onboard"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func main() {
	label := flag.String("label", "Device Audit", "installer name shown in the script header")
	agentDir := flag.String("agent-dir", "", "optional directory of endpoint-agent-<os>-<arch> binaries the controller serves")
	flag.Parse()
	if err := run(os.Stdin, os.Stdout, *label, *agentDir); err != nil {
		fmt.Fprintln(os.Stderr, "onboard-script:", err)
		os.Exit(1)
	}
}

func run(in io.Reader, out io.Writer, label, agentDir string) error {
	var config contracts.EnrollmentConfigV1
	if err := json.NewDecoder(io.LimitReader(in, contracts.MaxEnrollmentConfigBytesV1)).Decode(&config); err != nil {
		return err
	}
	var agents []onboard.Agent
	if agentDir != "" {
		var err error
		if agents, err = onboard.LoadAgents(agentDir); err != nil {
			return err
		}
	}
	script, err := onboard.Render(config, label, agents)
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, script)
	return err
}
