//go:build unix

package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/i-got-this-faa/device-audit/internal/releasekeys"
	"github.com/i-got-this-faa/device-audit/internal/version"
)

// The agent carries its own systemd units, so an update can change them.
//
//go:embed units
var unitFiles embed.FS

const endpointUnit = "device-audit-endpoint.service"

// linuxInstall names where onboard.sh installed the agent.
type linuxInstall struct {
	agent    string // the binary that the service runs
	stateDir string // private to the service user
	unitDir  string
	user     string
	group    int
}

var (
	installPath = regexp.MustCompile(`^(/[A-Za-z0-9_-][A-Za-z0-9._-]*)+$`)
	installUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

func parseLinuxInstall(args []string) (linuxInstall, error) {
	var l linuxInstall
	flags := flag.NewFlagSet("install", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&l.agent, "agent", "", "")
	flags.StringVar(&l.stateDir, "state-dir", "", "")
	flags.StringVar(&l.unitDir, "unit-dir", "", "")
	flags.StringVar(&l.user, "user", "", "")
	flags.IntVar(&l.group, "group", 0, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !installUser.MatchString(l.user) || l.group < 1 {
		return l, errors.New("requires --agent, --state-dir, --unit-dir, --user and --group")
	}
	for _, path := range []string{l.agent, l.stateDir, l.unitDir} {
		if !installPath.MatchString(path) {
			return l, fmt.Errorf("unsupported path %q", path)
		}
	}
	return l, nil
}

func (l linuxInstall) arguments() []string {
	return []string{"--agent", l.agent, "--state-dir", l.stateDir, "--unit-dir", l.unitDir, "--user", l.user, "--group", strconv.Itoa(l.group)}
}

// updater is the copy of the last agent that worked.
func (l linuxInstall) updater() string {
	return filepath.Join(filepath.Dir(l.agent), "device-audit-updater")
}

// updateDir belongs to root; the service user can read it.
func (l linuxInstall) updateDir() string { return updateResultDir(l.stateDir) }

func (l linuxInstall) installUnits(ctx context.Context, run commandRunner) error {
	if err := os.MkdirAll(l.updateDir(), 0o755); err != nil {
		return err
	}
	if err := os.Chmod(l.updateDir(), 0o755); err != nil {
		return err
	}
	if len(releasekeys.Trusted()) > 0 {
		if err := l.pinUpdateAuthority(); err != nil {
			return fmt.Errorf("pin update authority: %w", err)
		}
	}
	protectHome := "yes"
	for _, home := range []string{"/home/", "/root/", "/run/user/"} {
		if strings.HasPrefix(l.stateDir, home) {
			protectHome = "read-only"
		}
	}
	systemd := filepath.Dir(l.unitDir)
	fill := strings.NewReplacer("@@AGENT@@", l.agent, "@@AGENT_DIR@@", filepath.Dir(l.agent), "@@UPDATER@@", l.updater(),
		"@@STATE_DIR@@", l.stateDir, "@@UPDATE_DIR@@", l.updateDir(), "@@SYSTEMD_DIR@@", systemd,
		"@@USER@@", l.user, "@@GROUP@@", strconv.Itoa(l.group), "@@PROTECT_HOME@@", protectHome,
		"@@ARGUMENTS@@", strings.Join(l.arguments(), " "))
	err := fs.WalkDir(unitFiles, "units", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := unitFiles.ReadFile(path)
		if err != nil {
			return err
		}
		target := filepath.Join(l.unitDir, entry.Name())
		if filepath.Base(filepath.Dir(path)) == "user" {
			target = filepath.Join(systemd, "user", entry.Name())
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return replaceFile(target, strings.NewReader(fill.Replace(string(data))), 0o644)
	})
	if err != nil {
		return fmt.Errorf("write systemd units: %w", err)
	}
	// Every login starts the prompt timer.
	const timer = "device-audit-prompt.timer"
	wants := filepath.Join(systemd, "user", "timers.target.wants")
	if err := os.MkdirAll(wants, 0o755); err != nil {
		return err
	}
	link := filepath.Join(wants, timer)
	if current, _ := os.Readlink(link); current != "../"+timer {
		_ = os.Remove(link)
		if err := os.Symlink("../"+timer, link); err != nil {
			return err
		}
	}
	return run(ctx, "systemctl", "daemon-reload")
}

// replaceFile writes beside path and renames, so a power cut leaves the old or
// the new file, never a part of one.
func replaceFile(path string, from io.Reader, mode os.FileMode) error {
	stage := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".new")
	if err := writeStage(stage, from, mode); err != nil {
		_ = os.Remove(stage)
		return err
	}
	return renameDurable(stage, path)
}

func writeStage(stage string, from io.Reader, mode os.FileMode) error {
	if err := os.Remove(stage); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := io.Copy(file, from); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	return file.Close()
}

func renameDurable(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(to))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

type commandRunner func(ctx context.Context, name string, args ...string) error

func runCommand(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", filepath.Base(name), args[0], err, strings.TrimSpace(string(out[max(0, len(out)-500):])))
	}
	return nil
}

// runInstallCommand handles the two commands that onboard.sh and the update
// service run as root.
func runInstallCommand(args []string) (handled bool, err error) {
	if len(args) == 0 || args[0] != "--install-units" && args[0] != "--apply-update" {
		return false, nil
	}
	install, err := parseLinuxInstall(args[1:])
	if err != nil {
		return true, fmt.Errorf("%s %w", args[0], err)
	}
	if args[0] == "--install-units" {
		return true, install.installUnits(context.Background(), runCommand)
	}
	u := updateInstaller{linuxInstall: install, trusted: releasekeys.Trusted(), current: version.Current(), run: runCommand,
		logf: func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return true, u.apply(ctx)
}
