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
; Add /DModelPublisherSHA256=<64 hex> when the package bundles a model;
; Install-DeviceAudit.ps1 refuses a model-bearing package without that pin.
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
; dontcopy: PrepareToInstall extracts these and runs the installer before Setup
; copies anything, so a failure stops Setup instead of reaching Finished.
Source: "{#PackageDir}\device-audit-windows-amd64.zip"; DestDir: "{tmp}"; Flags: dontcopy
Source: "{#PackageDir}\provenance.json"; DestDir: "{tmp}"; Flags: dontcopy
Source: "{#PackageDir}\provenance.p7s"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Install-DeviceAudit.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Distribution.ps1"; DestDir: "{tmp}"; Flags: dontcopy

[Code]
var
  ConfigPath: String;
  PwshPath: String;
  Progress: TOutputProgressWizardPage;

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
  { PowerShell runs in {tmp}, so a relative /CONFIG must be resolved here. }
  ConfigPath := ExpandFileName(ConfigPath);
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

procedure InitializeWizard();
begin
  Progress := CreateOutputProgressPage('Installing Device Audit', 'Verifying the release, enrolling this device and starting the service.');
end;

function PackageFile(Name: String): Boolean;
var
  Target: String;
begin
  Target := ExpandConstant('{tmp}\package\' + Name);
  { Back then Install after a failure runs PrepareToInstall again; replace
    the earlier copy, which RenameFile would not overwrite. }
  if FileExists(Target) and not DeleteFile(Target) then begin
    Result := False;
    Exit;
  end;
  ExtractTemporaryFile(Name);
  Result := RenameFile(ExpandConstant('{tmp}\' + Name), Target);
end;

{ A non-empty result stops Setup with exit code 7 and no Finished page, so a
  rejected release or enrollment is never reported as a success.
  Install-DeviceAudit.ps1 rolls back its own changes. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Params: String;
  ResultCode: Integer;
begin
  Result := '';
  ExtractTemporaryFile('Install-DeviceAudit.ps1');
  ExtractTemporaryFile('Distribution.ps1');
  if not ForceDirectories(ExpandConstant('{tmp}\package')) or not PackageFile('device-audit-windows-amd64.zip') or
     not PackageFile('provenance.json') or not PackageFile('provenance.p7s') then begin
    Result := 'Setup could not unpack the release package.';
    Exit;
  end;
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{tmp}\Install-DeviceAudit.ps1') + '"' +
    ' -PackageDir "' + ExpandConstant('{tmp}\package') + '"' +
    ' -SignerSHA256 {#SignerSHA256} -SourceCommit {#SourceCommit}' +
#ifdef ModelPublisherSHA256
    ' -ModelPublisherSHA256 {#ModelPublisherSHA256}' +
#endif
    ' -EnrollmentConfig "' + ConfigPath + '"';
  Progress.Show;
  try
    if not Exec(PwshPath, Params, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      Result := 'Device Audit could not install or enroll (exit code ' + IntToStr(ResultCode) + '). ' +
        'Check the controller addresses in the console and that the installer is not revoked, expired or used up. ' +
        'Run Install-DeviceAudit.ps1 -EnrollmentConfig from an elevated PowerShell 7 session to see the full error.';
  finally
    Progress.Hide;
  end;
end;
