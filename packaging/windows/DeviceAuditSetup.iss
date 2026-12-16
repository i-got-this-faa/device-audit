; Inno Setup 6 script for DeviceAuditSetup.exe, the one-click Windows installer.
;
; The EXE is generic and holds no secret. It wraps the signed release package
; and the reviewed Install-DeviceAudit.ps1, and enrolls with an installer
; config (device-audit-enrollment*.json, newest by LastWriteTime) downloaded
; from the console's Onboarding page. Put the config next to the EXE, pass
; /CONFIG="path", or browse to it in the setup wizard.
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
Source: "Distribution.ps1"; DestDir: "{tmp}"; Flags: dontcopy
; dontcopy: PrepareToInstall extracts these and runs the installer before Setup
; copies anything, so a failure stops Setup instead of reaching Finished.
Source: "{#PackageDir}\device-audit-windows-amd64.zip"; DestDir: "{tmp}"; Flags: dontcopy
Source: "{#PackageDir}\provenance.json"; DestDir: "{tmp}"; Flags: dontcopy
Source: "{#PackageDir}\provenance.p7s"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Reinstall-DeviceAudit.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "Install-DeviceAudit.ps1"; DestDir: "{tmp}"; Flags: dontcopy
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
const
  AlreadyInstalled = 'Device Audit is already installed on this machine. Nothing to change.';
var
  Repair, Pending: Boolean;
  Report: String;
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

function IsNewerFileTime(A, B: TFileTime): Boolean;
begin
  Result := (A.dwHighDateTime > B.dwHighDateTime) or
    ((A.dwHighDateTime = B.dwHighDateTime) and (A.dwLowDateTime > B.dwLowDateTime));
end;

function FindDefaultConfig(): String;
var
  FindRec: TFindRec;
  BestName: String;
  BestTime: TFileTime;
  Found: Boolean;
begin
  { Browsers append " (1)" on repeat downloads. Always pick the newest
    matching file by LastWriteTime instead of short-circuiting on the
    exact filename. }
  Result := '';
  Found := False;
  if FindFirst(ExpandConstant('{src}\device-audit-enrollment*.json'), FindRec) then begin
    try
      repeat
        if (FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0 then begin
          if (not Found) or IsNewerFileTime(FindRec.LastWriteTime, BestTime) then begin
            BestName := FindRec.Name;
            BestTime := FindRec.LastWriteTime;
            Found := True;
          end;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
  if Found then
    Result := ExpandConstant('{src}\') + BestName;
end;

function DetectInstallation(): String;
var
  State: Integer;
begin
  Result := 'Setup could not inspect the service. Check administrator access and run Setup again.';
  if not Exec(PwshPath, '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
     '$ErrorActionPreference = ''Stop''; . .\Distribution.ps1; switch (Get-EndpointSetupState) ' +
     '{ fresh { exit 10 } retained { exit 11 } healthy { exit 12 } damaged { exit 13 } ' +
     'incomplete { exit 14 } upgrade { exit 15 } ended { exit 16 } }"',
     ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, State) then Exit;
  case State of
    10, 11: begin
      Repair := State = 11;
      Result := '';
    end;
    12: Result := AlreadyInstalled;
    13: Result := 'The Device Audit service needs repair. Check ProgramData\DeviceAudit\Endpoint\evidence\service.log. Run the trusted Uninstall-EndpointService.ps1 -Retention keep as administrator, then rerun Setup.';
    14: Result := 'Device Audit files are incomplete. Check C:\ProgramData\DeviceAudit and C:\Program Files\DeviceAudit. If the service remains, run .\Uninstall-EndpointService.ps1 -Retention keep in elevated PowerShell from a trusted release. Restore missing files from backup or remove only empty installation directories, then retry Setup.';
    15: Result := 'An upgrade was interrupted. Run Update-DeviceAudit.ps1 -Recover as administrator before retrying Setup.';
    16: Result := 'This admission has ended. Ask the controller administrator to arrange a new enrollment.';
  end;
end;

function InitializeSetup(): Boolean;
var
  WingetPath, Problem: String;
  ResultCode: Integer;
begin
  Result := False;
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
  ExtractTemporaryFile('Distribution.ps1');
  Problem := DetectInstallation();
  if Problem <> '' then begin
    if Problem = AlreadyInstalled then
      SuppressibleMsgBox(Problem, mbInformation, MB_OK, IDOK)
    else
      SuppressibleMsgBox(Problem, mbCriticalError, MB_OK, IDOK);
    Exit;
  end;
  ConfigPath := ExpandConstant('{param:CONFIG|}');
  if ConfigPath <> '' then begin
    // PowerShell runs in {tmp}, so a relative /CONFIG must be resolved here.
    ConfigPath := ExpandFileName(ConfigPath);
    if not FileExists(ConfigPath) then begin
      SuppressibleMsgBox('No installer config was found at ' + ConfigPath + '. Pass /CONFIG="path" with an existing file.', mbCriticalError, MB_OK, IDOK);
      Exit;
    end;
  end else if not Repair then begin
    ConfigPath := FindDefaultConfig();
    if (ConfigPath = '') and WizardSilent then begin
      SuppressibleMsgBox('No installer config was found next to this setup program. Pass /CONFIG="path" for silent installs.', mbCriticalError, MB_OK, IDOK);
      Exit;
    end;
  end;

  Result := True;
end;

procedure InitializeWizard();
var
  SubCaption: String;
begin
  if not WizardSilent then begin
    if Repair then
      SubCaption := 'Leave blank to resume with the retained identity. If the installer expired during mesh delivery, select a new config from the same deployment.'
    else if ConfigPath <> '' then
      SubCaption := 'Confirm the preselected enrollment config file or browse to another one, then click Next.'
    else
      SubCaption := 'Select the JSON file, then click Next to install and enroll this machine.';
    ConfigPage := CreateInputFilePage(wpWelcome,
      'Select enrollment config',
      'Choose the device-audit-enrollment.json file downloaded from the console''s Onboarding page.',
      SubCaption);
    ConfigPage.Add('Enrollment config file:', 'JSON files (*.json)|*.json|All files (*.*)|*.*', '.json');
    if ConfigPath <> '' then
      ConfigPage.Values[0] := ConfigPath;
  end;
  if Repair then
    Progress := CreateOutputProgressPage('Repairing Device Audit', 'Verifying the release and resuming the enrolled device.')
  else
    Progress := CreateOutputProgressPage('Installing Device Audit', 'Verifying the release, enrolling this device and starting the service.');
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := '';
  if Repair then begin
    Result := 'Action:' + NewLine + Space + 'Repair existing Device Audit service with retained identity';
    if ConfigPath <> '' then
      Result := Result + NewLine + 'Replacement config:' + NewLine + Space + ConfigPath;
  end else if ConfigPath <> '' then
    Result := 'Enrollment config:' + NewLine + Space + ConfigPath;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (ConfigPage <> nil) and (CurPageID = ConfigPage.ID) then begin
    ConfigPath := Trim(ConfigPage.Values[0]);
    if Repair and (ConfigPath = '') then Exit;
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
  Params, ScriptName, ReportPath: String;
  ErrorLogPath: String;
  ErrorDetail: AnsiString;
  ResultCode: Integer;
begin
  { Back and Install can follow a rollback in this same wizard. }
  Result := DetectInstallation();
  if Result <> '' then Exit;
  if not Repair and (ConfigPath = '') then begin
    Result := 'The retained installation is missing. Restart Setup with the enrollment config.';
    Exit;
  end;
  if Repair then ScriptName := 'Reinstall-DeviceAudit.ps1'
  else ScriptName := 'Install-DeviceAudit.ps1';
  ExtractTemporaryFile(ScriptName);
  if not ForceDirectories(ExpandConstant('{tmp}\package')) or not PackageFile('device-audit-windows-amd64.zip') or
     not PackageFile('provenance.json') or not PackageFile('provenance.p7s') then begin
    Result := 'Setup could not unpack the release package. Check available disk space and download Setup again.';
    Exit;
  end;
  ErrorLogPath := ExpandConstant('{tmp}\install-error.txt');
  DeleteFile(ErrorLogPath);
  ReportPath := ExpandConstant('{tmp}\report.txt');
  DeleteFile(ReportPath);
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{tmp}\' + ScriptName) + '"' +
    ' -PackageDir "' + ExpandConstant('{tmp}\package') + '"' +
    ' -SignerSHA256 {#SignerSHA256} -SourceCommit {#SourceCommit}' +
#ifdef ModelPublisherSHA256
    ' -ModelPublisherSHA256 {#ModelPublisherSHA256}' +
#endif
    ' -ErrorLog "' + ErrorLogPath + '" -ReportFile "' + ReportPath + '"';
  if Repair then begin
    Params := Params + ' -ConfirmReport';
    if ConfigPath <> '' then
      Params := Params + ' -EnrollmentConfig "' + ConfigPath + '"';
  end else begin
    Params := Params +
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
    ' -EnrollmentConfig "' + ConfigPath + '"';
#ifdef DERPRegionFile
  ExtractTemporaryFile('derp-region.json');
#endif
#ifdef ControllerAckKeyFile
  ExtractTemporaryFile('controller-ack.pem');
#endif
#ifdef DiagnosticControllerKeyFile
  ExtractTemporaryFile('diagnostic-controller.pem');
#endif
  end;
  Progress.Show;
  try
    if not Exec(PwshPath, Params, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then begin
      if FileExists(ErrorLogPath) and LoadStringFromFile(ErrorLogPath, ErrorDetail) and (Trim(String(ErrorDetail)) <> '') then
        Result := Trim(String(ErrorDetail))
      else if Repair then
        Result := 'Repair failed. Check evidence\service.log and restore the retained installation before retrying Setup.'
      else
        Result := 'Device Audit could not install or enroll (exit code ' + IntToStr(ResultCode) + '). ' +
          'Check the controller addresses in the console and that the installer is not revoked, expired or used up.';
    end else begin
      Report := '';
      if LoadStringFromFile(ReportPath, ErrorDetail) then
        Report := Trim(String(ErrorDetail));
      { Exit code 10 means the agent explicitly reported a queued, unconfirmed report. }
      Pending := Pos('Installed and enrolled.', Report) = 1;
      if Report = '' then
        Report := 'Installed. Report status unavailable. Check evidence\service.log and the console.';
      Log(Report);
    end;
  finally
    Progress.Hide;
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and (Report <> '') then begin
    if Pending then WizardForm.FinishedHeadingLabel.Caption := 'Report confirmation pending';
    WizardForm.FinishedLabel.Caption := Report;
  end;
end;

function GetCustomSetupExitCode(): Integer;
begin
  if Pending then Result := 10 else Result := 0;
end;
