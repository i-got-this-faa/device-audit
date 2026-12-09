; Inno Setup 6 script for DeviceAuditSetup.exe, the one-click Windows installer.
;
; The EXE is generic and holds no secret. It wraps the signed release package
; and the reviewed Install-DeviceAudit.ps1, and enrolls with an installer
; config (device-audit-enrollment.json) downloaded from the console's
; Onboarding page. Put the config next to the EXE, or pass /CONFIG="path".
; Building a per-download EXE would embed the installer key and void the
; Authenticode signature, so the key always travels in the separate file.
;
; Build on Windows from a reviewed checkout, after build.py and the CMS signing
; step in README.md:
;
;   iscc /DPackageDir=C:\release\dist /DSignerSHA256=<64 hex> ^
;        /DSourceCommit=<40 hex> /DAppVersion=<version> packaging\windows\DeviceAuditSetup.iss
;
; Sign the output with the publisher's Authenticode certificate before
; distribution, for example by adding /S"signtool=signtool sign /fd sha256 /tr <tsa> /td sha256 $f"
; and the SignTool directive below.

#ifndef PackageDir
  #error Define PackageDir: the directory with the release ZIP, provenance.json and provenance.p7s
#endif
#ifndef SignerSHA256
  #error Define SignerSHA256: the SHA-256 of the DER release certificate
#endif
#ifndef SourceCommit
  #error Define SourceCommit: the reviewed 40-character source commit
#endif
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{6F1C3C3E-6E0B-4C77-9D53-2D4C1B6A0E41}
AppName=Device Audit endpoint
AppVersion={#AppVersion}
AppPublisher=Device Audit
DefaultDirName={autopf}\DeviceAudit
DisableDirPage=yes
DisableProgramGroupPage=yes
CreateAppDir=no
Uninstallable=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.26100
OutputBaseFilename=DeviceAuditSetup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; SignTool=signtool

[Files]
Source: "{#PackageDir}\device-audit-windows-amd64.zip"; DestDir: "{tmp}\package"; Flags: deleteafterinstall
Source: "{#PackageDir}\provenance.json"; DestDir: "{tmp}\package"; Flags: deleteafterinstall
Source: "{#PackageDir}\provenance.p7s"; DestDir: "{tmp}\package"; Flags: deleteafterinstall
Source: "Install-DeviceAudit.ps1"; DestDir: "{tmp}"; Flags: deleteafterinstall
Source: "Distribution.ps1"; DestDir: "{tmp}"; Flags: deleteafterinstall

[Code]
var
  ConfigPath: String;
  PwshPath: String;

function FindPwsh(): String;
var
  Candidate: String;
begin
  Result := '';
  Candidate := ExpandConstant('{commonpf64}\PowerShell\7\pwsh.exe');
  if FileExists(Candidate) then
    Result := Candidate;
end;

function InitializeSetup(): Boolean;
begin
  Result := False;
  ConfigPath := ExpandConstant('{param:CONFIG|}');
  if ConfigPath = '' then
    ConfigPath := ExpandConstant('{src}\device-audit-enrollment.json');
  if not FileExists(ConfigPath) then begin
    SuppressibleMsgBox('No installer config was found at ' + ConfigPath + '.' + #13#10 +
      'Download device-audit-enrollment.json from the console''s Onboarding page and put it next to this setup program, or run it with /CONFIG="path".',
      mbCriticalError, MB_OK, IDOK);
    Exit;
  end;
  PwshPath := FindPwsh();
  if PwshPath = '' then begin
    SuppressibleMsgBox('PowerShell 7.4 or later (x64) is required. Install it, then run this setup again.', mbCriticalError, MB_OK, IDOK);
    Exit;
  end;
  Result := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Params: String;
  ResultCode: Integer;
begin
  if CurStep <> ssPostInstall then
    Exit;
  WizardForm.StatusLabel.Caption := 'Verifying the release, enrolling this device and starting the service...';
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{tmp}\Install-DeviceAudit.ps1') + '"' +
    ' -PackageDir "' + ExpandConstant('{tmp}\package') + '"' +
    ' -SignerSHA256 {#SignerSHA256} -SourceCommit {#SourceCommit}' +
    ' -EnrollmentConfig "' + ConfigPath + '"';
  if not Exec(PwshPath, Params, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    RaiseException('Device Audit could not install or enroll (exit code ' + IntToStr(ResultCode) + '). ' +
      'Check the controller addresses in the console and that the installer is not revoked, expired or used up. ' +
      'Run Install-DeviceAudit.ps1 -EnrollmentConfig from an elevated PowerShell 7 session to see the full error.');
end;
