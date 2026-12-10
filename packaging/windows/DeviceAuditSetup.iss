; Inno Setup 6 script for DeviceAuditSetup.exe, the one-click Windows installer.
;
; The EXE is generic and holds no secret. It wraps the signed release package
; and the reviewed Install-DeviceAudit.ps1, and enrolls with an installer
; config (device-audit-enrollment.json) downloaded from the console's
; Onboarding page. Put the config next to the EXE, pass /CONFIG="path", or
; browse to it in the setup wizard.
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
; Optionally pass /DMeshServerKey=<hex>, /DDERPRegionFile=<path>,
; /DControllerAckKeyFile=<path> (and /DDiagnosticControllerKeyFile=<path>) to
; configure mesh telemetry delivery during install.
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
#ifdef DERPRegionFile
Source: "{#DERPRegionFile}"; DestDir: "{tmp}"; DestName: "derp-region.json"; Flags: dontcopy
#endif
#ifdef ControllerAckKeyFile
Source: "{#ControllerAckKeyFile}"; DestDir: "{tmp}"; DestName: "controller-ack.pem"; Flags: dontcopy
#endif
#ifdef DiagnosticControllerKeyFile
Source: "{#DiagnosticControllerKeyFile}"; DestDir: "{tmp}"; DestName: "diagnostic-controller.pem"; Flags: dontcopy
#endif

[Code]
var
  ConfigPath: String;
  PwshPath: String;
  ConfigPage: TInputFileWizardPage;
  Progress: TOutputProgressWizardPage;

function FindPwsh(): String;
var
  Candidate: String;
begin
  Result := '';
  Candidate := ExpandConstant('{commonpf64}\PowerShell\7\pwsh.exe');
  if FileExists(Candidate) then begin
    Result := Candidate;
    Exit;
  end;
  Candidate := FileSearch('pwsh.exe', GetEnv('PATH'));
  if (Candidate <> '') and FileExists(Candidate) then
    Result := Candidate;
end;

function FindWinget(): String;
var
  Candidate: String;
begin
  Result := FileSearch('winget.exe', GetEnv('PATH'));
  if (Result <> '') and FileExists(Result) then
    Exit;
  Candidate := ExpandConstant('{localappdata}\Microsoft\WindowsApps\winget.exe');
  if FileExists(Candidate) then
    Result := Candidate
  else
    Result := '';
end;

function FindDefaultConfig(): String;
var
  Exact: String;
  FindRec: TFindRec;
begin
  Exact := ExpandConstant('{src}\device-audit-enrollment.json');
  if FileExists(Exact) then begin
    Result := Exact;
    Exit;
  end;
  { Browsers append " (1)" on repeat downloads; pick up a matching file next to Setup. }
  Result := '';
  if FindFirst(ExpandConstant('{src}\device-audit-enrollment*.json'), FindRec) then begin
    try
      Result := ExpandConstant('{src}\') + FindRec.Name;
    finally
      FindClose(FindRec);
    end;
  end;
end;

function InitializeSetup(): Boolean;
var
  WingetPath: String;
  ResultCode: Integer;
begin
  Result := False;
  if RegKeyExists(HKEY_LOCAL_MACHINE, 'SYSTEM\CurrentControlSet\Services\DeviceAuditEndpoint') then begin
    SuppressibleMsgBox('Device Audit is already installed on this machine. Nothing to change.', mbInformation, MB_OK, IDOK);
    Exit;
  end;

  ConfigPath := ExpandConstant('{param:CONFIG|}');
  if ConfigPath <> '' then begin
    { PowerShell runs in {tmp}, so a relative /CONFIG must be resolved here. }
    ConfigPath := ExpandFileName(ConfigPath);
    if not FileExists(ConfigPath) then begin
      SuppressibleMsgBox('No installer config was found at ' + ConfigPath + '.', mbCriticalError, MB_OK, IDOK);
      Exit;
    end;
  end else begin
    ConfigPath := FindDefaultConfig();
    if (ConfigPath = '') and WizardSilent then begin
      SuppressibleMsgBox('No installer config was found next to this setup program. Pass /CONFIG="path" for silent installs.', mbCriticalError, MB_OK, IDOK);
      Exit;
    end;
  end;

  PwshPath := FindPwsh();
  if PwshPath = '' then begin
    WingetPath := FindWinget();
    if (WingetPath <> '') and
       (WizardSilent or (MsgBox('PowerShell 7 is required to install Device Audit. Install it automatically with winget now?', mbConfirmation, MB_YESNO) = IDYES)) then begin
      Exec(WingetPath, 'install --id Microsoft.PowerShell --exact --silent --accept-package-agreements --accept-source-agreements', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      PwshPath := FindPwsh();
    end;
  end;
  if PwshPath = '' then begin
    SuppressibleMsgBox('PowerShell 7.4 or later (x64) is required. Install it, then run this setup again.', mbCriticalError, MB_OK, IDOK);
    Exit;
  end;
  Result := True;
end;

procedure InitializeWizard();
begin
  if ConfigPath = '' then begin
    ConfigPage := CreateInputFilePage(wpWelcome,
      'Select enrollment config',
      'Choose the device-audit-enrollment.json file downloaded from the console''s Onboarding page.',
      'Select the JSON file, then click Next to install and enroll this machine.');
    ConfigPage.Add('Enrollment config file:', 'JSON files (*.json)|*.json|All files (*.*)|*.*', '.json');
  end;
  Progress := CreateOutputProgressPage('Installing Device Audit', 'Verifying the release, enrolling this device and starting the service.');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (ConfigPage <> nil) and (CurPageID = ConfigPage.ID) then begin
    ConfigPath := Trim(ConfigPage.Values[0]);
    if (ConfigPath = '') or not FileExists(ConfigPath) then begin
      MsgBox('Select an existing device-audit-enrollment.json file to continue.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    ConfigPath := ExpandFileName(ConfigPath);
  end;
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
  ErrorLogPath: String;
  ErrorDetail: AnsiString;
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
  ErrorLogPath := ExpandConstant('{tmp}\install-error.txt');
  DeleteFile(ErrorLogPath);
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{tmp}\Install-DeviceAudit.ps1') + '"' +
    ' -PackageDir "' + ExpandConstant('{tmp}\package') + '"' +
    ' -SignerSHA256 {#SignerSHA256} -SourceCommit {#SourceCommit}' +
#ifdef ModelPublisherSHA256
    ' -ModelPublisherSHA256 {#ModelPublisherSHA256}' +
#endif
#ifdef MeshServerKey
    ' -MeshServerKey {#MeshServerKey}' +
#endif
#ifdef DERPRegionFile
    ' -DERPRegionFile "' + ExpandConstant('{tmp}\derp-region.json') + '"' +
#endif
#ifdef ControllerAckKeyFile
    ' -ControllerAckKeyFile "' + ExpandConstant('{tmp}\controller-ack.pem') + '"' +
#endif
#ifdef DiagnosticControllerKeyFile
    ' -DiagnosticControllerKeyFile "' + ExpandConstant('{tmp}\diagnostic-controller.pem') + '"' +
#endif
    ' -EnrollmentConfig "' + ConfigPath + '"' +
    ' -ErrorLog "' + ErrorLogPath + '"';
#ifdef DERPRegionFile
  ExtractTemporaryFile('derp-region.json');
#endif
#ifdef ControllerAckKeyFile
  ExtractTemporaryFile('controller-ack.pem');
#endif
#ifdef DiagnosticControllerKeyFile
  ExtractTemporaryFile('diagnostic-controller.pem');
#endif
  Progress.Show;
  try
    if not Exec(PwshPath, Params, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then begin
      if FileExists(ErrorLogPath) and LoadStringFromFile(ErrorLogPath, ErrorDetail) and (Trim(String(ErrorDetail)) <> '') then
        Result := 'Device Audit could not install or enroll: ' + Trim(String(ErrorDetail))
      else
        Result := 'Device Audit could not install or enroll (exit code ' + IntToStr(ResultCode) + '). ' +
          'Check the controller addresses in the console and that the installer is not revoked, expired or used up.';
    end;
  finally
    Progress.Hide;
  end;
end;
