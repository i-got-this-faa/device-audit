//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/i-got-this-faa/device-audit/packages/telemetry"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// Service-specific exit codes. A non-zero code triggers the SCM recovery
// actions the installer configures, so a failed pipeline is restarted.
const (
	exitConfig   = 1
	exitAccount  = 2
	exitPipeline = 3
	exitShutdown = 4
	// stopTimeout bounds how long Stop waits for the workers.
	stopTimeout = 25 * time.Second
)

// allowedServicePrivileges is the documented privilege set. The installer
// restricts the service to it with `sc.exe privs`; the service refuses to run
// with any other privilege present, enabled or not.
var allowedServicePrivileges = []string{"SeChangeNotifyPrivilege"}

// runService hands control to the SCM. It refuses an interactive session.
func runService(configPath, upgradeToken string) error {
	inService, err := svc.IsWindowsService()
	if err != nil {
		return errors.New("cannot determine the Windows session type")
	}
	if !inService {
		return errors.New("--service runs only under the Windows service control manager; install it with tools/service/Install-EndpointService.ps1")
	}
	return svc.Run(serviceName, &endpointService{configPath: configPath, upgradeToken: upgradeToken})
}

type endpointService struct{ configPath, upgradeToken string }

func (h *endpointService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	cfg, err := loadServiceConfig(h.configPath)
	if err != nil {
		// No trusted log location exists yet; the SCM records the exit code.
		return true, exitConfig
	}
	log := &serviceLog{path: filepath.Join(cfg.EvidenceDir, serviceLogFile)}
	token, err := checkServiceToken()
	if err != nil {
		log.printf("refusing to start: %s", err)
		return true, exitAccount
	}
	if h.upgradeToken != "" {
		if err := checkEndpointState(h.configPath, true); err != nil {
			log.printf("refusing upgrade trial: %s", err)
			return true, exitConfig
		}
		cfg.upgradeToken = h.upgradeToken
	}
	if err := checkEvidenceACL(cfg.EvidenceDir); err != nil {
		log.printf("refusing to start: %s", err)
		return true, exitConfig
	}
	programs, folderErr := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	cfg.upgradePending = folderErr != nil || upgradeJournalPending(filepath.Join(programs, "DeviceAudit"))
	cfg.startUpdates = startWindowsUpdates
	log.printf("starting: %s", token)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runServicePipeline(ctx, cfg, telemetry.NewScheduler, log.printf) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			// A server-ended admission is a clean stop. A non-zero exit would
			// make the SCM start the worker again and retry the same identity.
			if serviceShouldStopCleanly(err) {
				log.printf("server admission ended; service will not resume this identity")
				return false, 0
			}
			// The pipeline only returns on its own when it fails.
			log.printf("pipeline failed: %s", errorText(err))
			return true, exitPipeline
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: uint32((stopTimeout + 5*time.Second).Milliseconds())}
				cancel()
				select {
				case err := <-done:
					if err != nil && !serviceShouldStopCleanly(err) {
						log.printf("pipeline failed while stopping: %s", err)
						return true, exitPipeline
					}
					log.printf("stopped cleanly")
					return false, 0
				case <-time.After(stopTimeout):
					// No log write here: a worker stuck in log I/O holds its
					// lock. The SCM records the exit code.
					return true, exitShutdown
				}
			}
		}
	}
}

func errorText(err error) string {
	if err == nil {
		return "pipeline ended without a stop request"
	}
	return err.Error()
}

// checkServiceToken requires NT AUTHORITY\\SYSTEM (LocalSystem), an enabled
// per-service SID and no privilege outside the documented set. LocalSystem
// opens the storage and battery devices that the condition collectors read.
// The privilege restriction removes SeDebug, SeTcb, SeBackup and the other
// LocalSystem defaults from the token. A LocalSystem token is always
// elevated, so elevation is not checked. It returns a one-line description
// for the service log.
func checkServiceToken() (string, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", errors.New("read service account")
	}
	switch sid := user.User.Sid.String(); sid {
	case "S-1-5-18":
	case "S-1-5-19":
		return "", errors.New("service mode refuses LocalService; run as LocalSystem")
	case "S-1-5-20":
		return "", errors.New("service mode refuses NetworkService; run as LocalSystem")
	default:
		return "", errors.New("service mode requires LocalSystem")
	}
	privileges, err := tokenPrivileges(token)
	if err != nil {
		return "", err
	}
	for _, p := range privileges {
		if name, _, _ := strings.Cut(p, "("); !slices.Contains(allowedServicePrivileges, name) {
			return "", fmt.Errorf("service token holds %s outside the documented privileges; reinstall with sc.exe privs", name)
		}
	}
	serviceSID, err := storagePrincipal()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("account=LocalSystem service_sid=%s privileges=%s", serviceSID, strings.Join(privileges, ",")), nil
}

// checkEvidenceACL refuses an evidence directory, or an existing evidence
// file, whose DACL allows anyone but SYSTEM, Administrators and this service.
// Signed telemetry is private device data and only the service appends to it.
// Deny entries only narrow access and are accepted.
func checkEvidenceACL(dir string) error {
	serviceSID, err := storagePrincipal()
	if err != nil {
		return err
	}
	for _, path := range []string{dir, filepath.Join(dir, evidenceLogFile)} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && path != dir {
			continue
		}
		if err != nil {
			return errors.New("read evidence ACL")
		}
		if err := validateEvidenceDACL(sd, serviceSID); err != nil {
			return err
		}
	}
	return nil
}

func validateEvidenceDACL(sd *windows.SECURITY_DESCRIPTOR, serviceSID string) error {
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("evidence storage requires a DACL")
	}
	ownerRights := false
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil {
			return errors.New("read evidence ACL entry")
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			switch (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() {
			case "S-1-3-4":
				const readControl = 0x00020000
				if ace.Mask == readControl && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
					ownerRights = true
					continue
				}
			case "S-1-5-18", "S-1-5-32-544", serviceSID:
				continue
			}
		}
		return errors.New("evidence storage grants access beyond SYSTEM, Administrators and the service; reinstall to reset it")
	}
	if !ownerRights {
		return errors.New("evidence storage requires an OWNER RIGHTS read-control entry; reinstall to reset it")
	}
	return nil
}

// tokenPrivileges lists each privilege as Name(enabled) or Name(disabled).
func tokenPrivileges(token windows.Token) ([]string, error) {
	size := uint32(1024)
	for range 4 {
		buf := make([]byte, size)
		err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buf[0], size, &size)
		if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if err != nil {
			return nil, errors.New("read service privileges")
		}
		privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
		out := make([]string, 0, privileges.PrivilegeCount)
		for _, p := range privileges.AllPrivileges() {
			name, err := privilegeName(p.Luid)
			if err != nil {
				return nil, err
			}
			state := "disabled"
			if p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0 {
				state = "enabled"
			}
			out = append(out, name+"("+state+")")
		}
		return out, nil
	}
	return nil, errors.New("service privileges did not fit")
}

var procLookupPrivilegeNameW = windows.NewLazySystemDLL("advapi32.dll").NewProc("LookupPrivilegeNameW")

func privilegeName(luid windows.LUID) (string, error) {
	n := uint32(64)
	buf := make([]uint16, n)
	if r, _, _ := procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r == 0 {
		return "", errors.New("look up privilege name")
	}
	return windows.UTF16ToString(buf[:n]), nil
}
