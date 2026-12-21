; Inno Setup 6 script for DeviceAuditSetup.exe, the one-click Windows installer.
;
; The EXE is generic and holds no secret. It wraps the signed release package
; and the reviewed Install-DeviceAudit.ps1, and enrolls with an installer
; config (device-audit-enrollment*.json) downloaded from the console's
; Onboarding page. Put the config next to the EXE, pass /CONFIG="path", or
; browse to it in the setup wizard. When multiple configs for different
; deployments or installers sit next to the EXE, interactive Setup asks the
; administrator to pick one and silent Setup requires /CONFIG="path".
; Supply /NAMESUFFIX=front-desk or omit it for automatic numbering.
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
; Restores an interrupted upgrade (state 15) without asking the admin to find the script.
Source: "Update-DeviceAudit.ps1"; DestDir: "{tmp}"; Flags: dontcopy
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
  UpgradeInterrupted = 'An earlier Device Audit upgrade was interrupted. Rerun Setup to restore the previous version, or in elevated PowerShell 7 run ' +
    'Update-DeviceAudit.ps1 -Recover from the same release. Keep C:\Program Files\DeviceAudit\upgrade-pending.json until it succeeds.';
  // Setup installs the pinned x64 MSI of PowerShell 7.6 LTS itself. WinGet
  // offers only MSIX from 7.7, which does not install to Program Files, and
  // WinGet does not run as SYSTEM under Intune or SCCM.
  PwshMsiUrl = 'https://github.com/PowerShell/PowerShell/releases/download/v7.6.11/PowerShell-7.6.11-win-x64.msi';
  PwshMsiSHA256 = '630c66f5d33cc658b30a3d1df597da9a02324a8704f4a912d20a99a09ab9db87';
  PwshHelp = 'Install x64 PowerShell 7.4 or later: download and run ' + PwshMsiUrl + ' (PowerShell 7.6 LTS), then run this setup again.';
var
  Repair, Pending: Boolean;
  Report: String;
  ConfigPath: String;
  ConfigSummary: String;
  CandidateStatus: String;
  CandidatePaths: TArrayOfString;
  CandidateLabels: TArrayOfString;
  PwshPath, OldPwsh: String;
  ChoicePage: TInputOptionWizardPage;
  ConfigPage: TInputFileWizardPage;
  NamePage: TInputQueryWizardPage;
  NameHeading, NamePreview, NameHelp: TNewStaticText;
  DevicePrefix, NameSuffix: String;
  Progress: TOutputProgressWizardPage;

// PwshVersionOK reports whether Path is PowerShell 7.4 or later.
// Install-DeviceAudit.ps1 requires it and would otherwise fail mid-install.
function PwshVersionOK(Path: String): Boolean;
var
  MS, LS: Cardinal;
begin
  Result := GetVersionNumbers(Path, MS, LS) and
    (((MS shr 16) > 7) or (((MS shr 16) = 7) and ((MS and $FFFF) >= 4)));
end;

// IsX64Exe reads the PE header: only an x64 pwsh.exe passes the install
// script's architecture check, whatever folder it is in.
function IsX64Exe(Path: String): Boolean;
var
  Stream: TFileStream;
  Buf: AnsiString;
  Offset: Integer;
begin
  Result := False;
  try
    Stream := TFileStream.Create(Path, fmOpenRead or fmShareDenyWrite);
    try
      SetLength(Buf, 4);
      Stream.Seek($3C, soFromBeginning);
      Stream.ReadBuffer(Buf, 4);
      Offset := Ord(Buf[1]) + Ord(Buf[2]) * $100 + Ord(Buf[3]) * $10000 + Ord(Buf[4]) * $1000000;
      Stream.Seek(Offset, soFromBeginning);
      Stream.ReadBuffer(Buf, 4);
      if Buf <> 'PE'#0#0 then
        Exit;
      SetLength(Buf, 2);
      Stream.ReadBuffer(Buf, 2);
      Result := (Ord(Buf[1]) = $64) and (Ord(Buf[2]) = $86);
    finally
      Stream.Free;
    end;
  except
    Result := False;
  end;
end;

// FindPwsh returns a usable x64 pwsh.exe, or '' and sets OldPwsh to an
// installed copy that is too old (or x86) so Setup can offer an upgrade.
function FindPwsh(): String;
var
  Candidate: String;
begin
  Result := '';
  OldPwsh := '';
  Candidate := ExpandConstant('{commonpf64}\PowerShell\7\pwsh.exe');
  if FileExists(Candidate) then begin
    if PwshVersionOK(Candidate) and IsX64Exe(Candidate) then begin
      Result := Candidate;
      Exit;
    end;
    OldPwsh := Candidate;
  end;
  Candidate := FileSearch('pwsh.exe', GetEnv('PATH'));
  if (Candidate <> '') and FileExists(Candidate) then begin
    if PwshVersionOK(Candidate) and IsX64Exe(Candidate) then
      Result := Candidate
    else if OldPwsh = '' then
      OldPwsh := Candidate;
  end;
end;

// InstallPwsh downloads the pinned PowerShell MSI, checks its SHA-256 and
// installs it silently. It returns '' on success or the problem to report.
function InstallPwsh(): String;
var
  ResultCode: Integer;
begin
  Result := '';
  try
    DownloadTemporaryFile(PwshMsiUrl, 'PowerShell-x64.msi', PwshMsiSHA256, nil);
  except
    Result := 'PowerShell could not be downloaded (' + GetExceptionMessage + '). Check that this machine can reach github.com over HTTPS.';
    Exit;
  end;
  if not Exec(ExpandConstant('{sys}\msiexec.exe'), '/i "' + ExpandConstant('{tmp}\PowerShell-x64.msi') + '" /qn /norestart ADD_PATH=1',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := 'The PowerShell installer could not start: ' + SysErrorMessage(ResultCode) + '.'
  else if (ResultCode <> 0) and (ResultCode <> 3010) then
    Result := 'The PowerShell installer exited with code ' + IntToStr(ResultCode) + '.';
end;

function FindDefaultConfig(var ErrorMessage: String): Boolean;
var
  DirFile, OutFile: String;
  DirLines, Lines: TArrayOfString;
  ResultCode, I, TabPos, Count: Integer;
  Line: String;
begin
  { Inspect all device-audit-enrollment*.json files next to Setup through
    Distribution.ps1 so copies of the same config collapse to the newest one,
    while different deployments or installers surface their metadata. }
  Result := False;
  ErrorMessage := '';
  CandidateStatus := 'none';
  SetArrayLength(CandidatePaths, 0);
  SetArrayLength(CandidateLabels, 0);
  DirFile := ExpandConstant('{tmp}\config-dir.txt');
  OutFile := ExpandConstant('{tmp}\config-candidates.txt');
  DeleteFile(DirFile);
  DeleteFile(OutFile);
  SetArrayLength(DirLines, 1);
  DirLines[0] := ExpandConstant('{src}');
  if not SaveStringsToUTF8File(DirFile, DirLines, False) then begin
    ErrorMessage := 'Setup could not prepare enrollment config discovery. Pass /CONFIG="path" and rerun Setup.';
    Exit;
  end;
  if not Exec(PwshPath, '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
     '$ErrorActionPreference = ''Stop''; . .\Distribution.ps1; ' +
     'Write-EnrollmentConfigCandidatesFile -DirectoryFile .\config-dir.txt -OutputFile .\config-candidates.txt"',
     ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then begin
    ErrorMessage := 'Setup could not inspect enrollment configs next to this setup program. Pass /CONFIG="path" and rerun Setup.';
    Exit;
  end;
  if not LoadStringsFromFile(OutFile, Lines) or (GetArrayLength(Lines) = 0) then begin
    ErrorMessage := 'Setup could not read enrollment config choices. Pass /CONFIG="path" and rerun Setup.';
    Exit;
  end;
  CandidateStatus := Trim(Lines[0]);
  Count := GetArrayLength(Lines) - 1;
  if Count > 0 then begin
    SetArrayLength(CandidatePaths, Count);
    SetArrayLength(CandidateLabels, Count);
    for I := 0 to Count - 1 do begin
      Line := Lines[I + 1];
      TabPos := Pos(#9, Line);
      if TabPos > 1 then begin
        CandidatePaths[I] := Copy(Line, 1, TabPos - 1);
        CandidateLabels[I] := Copy(Line, TabPos + 1, Length(Line) - TabPos);
      end else begin
        CandidatePaths[I] := Line;
        CandidateLabels[I] := ExtractFileName(Line);
      end;
    end;
  end;
  if ((CandidateStatus <> 'none') and (CandidateStatus <> 'single') and (CandidateStatus <> 'multiple')) or
     ((CandidateStatus = 'single') and (GetArrayLength(CandidatePaths) <> 1)) or
     ((CandidateStatus = 'multiple') and (GetArrayLength(CandidatePaths) < 2)) then begin
    ErrorMessage := 'Setup received invalid enrollment config choices. Pass /CONFIG="path" and rerun Setup.';
    Exit;
  end;
  Result := True;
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
    15: Result := UpgradeInterrupted;
    16: Result := 'This device''s previous admission was revoked or retired by the controller (evidence\admission-ended.json), so Setup will not reuse its identity.' + #13#10 + #13#10 +
      'To enroll this machine as a new device (this purges the previous identity, local model, and any undelivered local evidence):' + #13#10 +
      '1. In elevated PowerShell 7, run: & "C:\Program Files\DeviceAudit\Uninstall-EndpointService.ps1" -PurgeState' + #13#10 +
      '2. After it succeeds, confirm no other files remain and remove the leftover C:\ProgramData\DeviceAudit and C:\Program Files\DeviceAudit folders.' + #13#10 +
      '3. Rerun DeviceAuditSetup.exe with a new enrollment config from Onboarding.';
  end;
end;

// RecoverUpgrade runs the bundled Update-DeviceAudit.ps1 -Recover, which
// restores the prior service image and keeps the live endpoint state.
function RecoverUpgrade(): String;
var
  ResultCode: Integer;
begin
  Result := UpgradeInterrupted;
  if not WizardSilent and
     (MsgBox('An earlier Device Audit upgrade was interrupted. Restore the previous working version now? The device keeps its enrollment and collected evidence.', mbConfirmation, MB_YESNO) <> IDYES) then
    Exit;
  ExtractTemporaryFile('Update-DeviceAudit.ps1');
  if Exec(PwshPath, '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{tmp}\Update-DeviceAudit.ps1') + '" -Recover',
       ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
    Result := DetectInstallation();
end;

function ValidNameSuffix(Value: String): Boolean;
var
  I: Integer;
begin
  Result := Value = '';
  if Result then Exit;
  if (Length(Value) > 31) or (Value[1] = '-') or (Value[Length(Value)] = '-') then Exit;
  for I := 1 to Length(Value) do
    if Pos(Value[I], 'abcdefghijklmnopqrstuvwxyz0123456789-') = 0 then Exit;
  Result := True;
end;

function InitializeSetup(): Boolean;
var
  PwshProblem, Prompt, Problem: String;
begin
  Result := False;
  PwshProblem := '';
  PwshPath := FindPwsh();
  if PwshPath = '' then begin
    if OldPwsh <> '' then
      Prompt := 'Device Audit needs x64 PowerShell 7.4 or later, and ' + OldPwsh + ' is older or not x64. Download PowerShell 7.6 LTS (x64) from Microsoft''s GitHub release and install it now?'
    else
      Prompt := 'PowerShell 7 is required to install Device Audit. Download PowerShell 7.6 LTS (x64) from Microsoft''s GitHub release and install it now?';
    if WizardSilent or (MsgBox(Prompt, mbConfirmation, MB_YESNO) = IDYES) then begin
      PwshProblem := InstallPwsh();
      PwshPath := FindPwsh();
    end;
  end;
  if PwshPath = '' then begin
    SuppressibleMsgBox(Trim(PwshProblem + ' ' + PwshHelp), mbCriticalError, MB_OK, IDOK);
    Exit;
  end;
  ExtractTemporaryFile('Distribution.ps1');
  Problem := DetectInstallation();
  if Problem = UpgradeInterrupted then
    Problem := RecoverUpgrade();
  if Problem <> '' then begin
    if Problem = AlreadyInstalled then
      SuppressibleMsgBox(Problem, mbInformation, MB_OK, IDOK)
    else
      SuppressibleMsgBox(Problem, mbCriticalError, MB_OK, IDOK);
    Exit;
  end;
  NameSuffix := Lowercase(Trim(ExpandConstant('{param:NAMESUFFIX|}')));
  if not Repair and not ValidNameSuffix(NameSuffix) then begin
    SuppressibleMsgBox('Use 1 to 31 lowercase letters, digits or inner hyphens for /NAMESUFFIX, or omit it for automatic numbering.', mbCriticalError, MB_OK, IDOK);
    Exit;
  end;
  ConfigPath := ExpandConstant('{param:CONFIG|}');
  ConfigSummary := '';
  CandidateStatus := 'none';
  SetArrayLength(CandidatePaths, 0);
  SetArrayLength(CandidateLabels, 0);
  if ConfigPath <> '' then begin
    // PowerShell runs in {tmp}, so a relative /CONFIG must be resolved here.
    ConfigPath := ExpandFileName(ConfigPath);
    if not FileExists(ConfigPath) then begin
      SuppressibleMsgBox('No installer config was found at ' + ConfigPath + '. Pass /CONFIG="path" with an existing file.', mbCriticalError, MB_OK, IDOK);
      Exit;
    end;
  end else if not Repair then begin
    if not FindDefaultConfig(Problem) then begin
      SuppressibleMsgBox(Problem, mbCriticalError, MB_OK, IDOK);
      Exit;
    end;
    if CandidateStatus = 'single' then begin
      ConfigPath := CandidatePaths[0];
      ConfigSummary := CandidateLabels[0];
    end else if CandidateStatus = 'multiple' then begin
      if WizardSilent then begin
        SuppressibleMsgBox('Multiple enrollment configs for different deployments or installers were found next to this setup program. Pass /CONFIG="path" to select one for silent installs.', mbCriticalError, MB_OK, IDOK);
        Exit;
      end;
    end else if WizardSilent then begin
      SuppressibleMsgBox('No installer config was found next to this setup program. Pass /CONFIG="path" for silent installs.', mbCriticalError, MB_OK, IDOK);
      Exit;
    end;
  end;

  Result := True;
end;

function ReadDevicePrefix(): Boolean;
var
  Lines: TArrayOfString;
  Output: String;
  ResultCode: Integer;
begin
  Result := False;
  Output := ExpandConstant('{tmp}\device-prefix.txt');
  DeleteFile(Output);
  SetArrayLength(Lines, 1);
  Lines[0] := ConfigPath;
  if not SaveStringsToUTF8File(ExpandConstant('{tmp}\selected-config.txt'), Lines, False) then Exit;
  if not Exec(PwshPath, '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
     '$ErrorActionPreference = ''Stop''; . .\Distribution.ps1; ' +
     'Write-EnrollmentPrefixFile -PathFile .\selected-config.txt -OutputFile .\device-prefix.txt"',
     ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then Exit;
  if not LoadStringsFromFile(Output, Lines) or (GetArrayLength(Lines) <> 1) then Exit;
  DevicePrefix := Lines[0];
  Result := DevicePrefix <> '';
end;

function PreviewName(): String;
begin
  if NameSuffix = '' then
    Result := DevicePrefix + '-[next number]'
  else
    Result := DevicePrefix + '-' + NameSuffix;
end;

procedure UpdateNamePreview(Sender: TObject);
var
  Caret: Integer;
begin
  // Lowercasing keeps the length, so the caret can stay where it was.
  if NamePage.Edits[0].Text <> Lowercase(NamePage.Edits[0].Text) then begin
    Caret := NamePage.Edits[0].SelStart;
    NamePage.Edits[0].Text := Lowercase(NamePage.Edits[0].Text);
    NamePage.Edits[0].SelStart := Caret;
  end;
  NameSuffix := Trim(NamePage.Values[0]);
  WizardForm.NextButton.Enabled := ValidNameSuffix(NameSuffix);
  if not WizardForm.NextButton.Enabled then begin
    NameHeading.Caption := 'Device name';
    NamePreview.Caption := 'Check the ID';
    if Length(NameSuffix) > 31 then
      NameHelp.Caption := 'Shorten the ID to 31 characters or fewer.'
    else
      NameHelp.Caption := 'Use letters and digits without spaces. Hyphens can only go between them.';
  end else if NameSuffix = '' then begin
    NameHeading.Caption := 'Example with automatic numbering';
    NamePreview.Caption := DevicePrefix + '-001';
    NameHelp.Caption := 'The controller assigns the next number when this device enrolls.';
  end else begin
    NameHeading.Caption := 'Device name';
    NamePreview.Caption := PreviewName();
    // Windows does not wrap an unbroken identifier. Keep both parts visible.
    if NamePreview.Width > NamePage.SurfaceWidth then
      NamePreview.Caption := DevicePrefix + '-' + #13#10 + NameSuffix;
    NameHelp.Caption := 'Clear the ID to use automatic numbering.';
  end;
end;

procedure InitializeWizard();
var
  SubCaption: String;
  AfterID, I: Integer;
begin
  if not WizardSilent then begin
    AfterID := wpWelcome;
    if not Repair and (CandidateStatus = 'multiple') and (GetArrayLength(CandidatePaths) > 1) then begin
      ChoicePage := CreateInputOptionPage(wpWelcome,
        'Choose enrollment config',
        'Multiple enrollment configs were found next to this setup program.',
        'Select the deployment and installer for this machine, then click Next.',
        True, True);
      for I := 0 to GetArrayLength(CandidateLabels) - 1 do
        ChoicePage.Add(CandidateLabels[I]);
      ChoicePage.Add('Browse for another enrollment config file...');
      ChoicePage.SelectedValueIndex := -1;
      AfterID := ChoicePage.ID;
    end;
    if Repair then
      SubCaption := 'Leave blank to resume with the retained identity. If the installer expired during mesh delivery, select a new config from the same deployment.'
    else if ConfigPath <> '' then begin
      if ConfigSummary <> '' then
        SubCaption := 'Preselected: ' + ConfigSummary + #13#10 + 'Click Next to use this file, or browse to another one.'
      else
        SubCaption := 'Confirm the preselected enrollment config file or browse to another one, then click Next.';
    end else
      SubCaption := 'Select the JSON file, then click Next to name this device.';
    ConfigPage := CreateInputFilePage(AfterID,
      'Select enrollment config',
      'Choose the device-audit-enrollment.json file downloaded from the console''s Onboarding page.',
      SubCaption);
    ConfigPage.Add('Enrollment config file:', 'JSON files (*.json)|*.json|All files (*.*)|*.*', '.json');
    if ConfigPath <> '' then
      ConfigPage.Values[0] := ConfigPath;
    if not Repair then begin
      NamePage := CreateInputQueryPage(ConfigPage.ID,
        'Name this device', 'This name appears in the dashboard. An administrator can change it later.',
        'Leave the ID blank for automatic numbering, or enter a short ID like front-desk. Setup adds the prefix from your enrollment config.');
      NamePage.Add('Custom &ID (optional)', False);
      NamePage.Values[0] := NameSuffix;
      NamePage.Edits[0].OnChange := @UpdateNamePreview;
      NameHeading := TNewStaticText.Create(NamePage);
      NameHeading.Parent := NamePage.Surface;
      NameHeading.Top := NamePage.Edits[0].Top + NamePage.Edits[0].Height + ScaleY(24);
      NamePreview := TNewStaticText.Create(NamePage);
      NamePreview.Parent := NamePage.Surface;
      NamePreview.Top := NameHeading.Top + ScaleY(20);
      NamePreview.AutoSize := True;
      NamePreview.Font.Style := [fsBold];
      NamePreview.Font.Size := NamePage.Edits[0].Font.Size + 4;
      NameHelp := TNewStaticText.Create(NamePage);
      NameHelp.Parent := NamePage.Surface;
      NameHelp.Top := NamePreview.Top + ScaleY(48);
      NameHelp.AutoSize := False;
      NameHelp.Width := NamePage.SurfaceWidth;
      NameHelp.Height := ScaleY(42);
      NameHelp.WordWrap := True;
    end;
  end;
  if Repair then
    Progress := CreateOutputProgressPage('Repairing Device Audit', 'Verifying the release and resuming the enrolled device.')
  else
    Progress := CreateOutputProgressPage('Installing Device Audit', 'Verifying the release, enrolling this device and starting the service.');
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if (ChoicePage <> nil) and (ConfigPage <> nil) and (PageID = ConfigPage.ID) and
     (ChoicePage.SelectedValueIndex >= 0) and (ChoicePage.SelectedValueIndex < GetArrayLength(CandidatePaths)) then
    Result := True;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := '';
  if Repair then begin
    Result := 'Action:' + NewLine + Space + 'Repair existing Device Audit service with retained identity';
    if ConfigPath <> '' then
      Result := Result + NewLine + 'Replacement config:' + NewLine + Space + ConfigPath;
  end else if ConfigPath <> '' then begin
    if ConfigSummary <> '' then
      Result := 'Enrollment config:' + NewLine + Space + ConfigSummary + NewLine + Space + ConfigPath
    else
      Result := 'Enrollment config:' + NewLine + Space + ConfigPath;
    if DevicePrefix <> '' then
      Result := 'Device name:' + NewLine + Space + PreviewName() + NewLine + NewLine + Result;
  end;
end;

// Leaving the name page with an invalid ID must not leave Next disabled on
// the page Back returns to.
function BackButtonClick(CurPageID: Integer): Boolean;
begin
  if (NamePage <> nil) and (CurPageID = NamePage.ID) then
    WizardForm.NextButton.Enabled := True;
  Result := True;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  SelectedPath: String;
begin
  Result := True;
  if (ChoicePage <> nil) and (CurPageID = ChoicePage.ID) then begin
    if ChoicePage.SelectedValueIndex < 0 then begin
      MsgBox('Select an enrollment config to continue.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if ChoicePage.SelectedValueIndex < GetArrayLength(CandidatePaths) then begin
      SelectedPath := CandidatePaths[ChoicePage.SelectedValueIndex];
      if not FileExists(SelectedPath) then begin
        MsgBox('The selected enrollment config is no longer available. Choose another file or browse to it.', mbError, MB_OK);
        Result := False;
        Exit;
      end;
      ConfigPath := SelectedPath;
      ConfigSummary := CandidateLabels[ChoicePage.SelectedValueIndex];
      if ConfigPage <> nil then
        ConfigPage.Values[0] := ConfigPath;
    end else begin
      ConfigPath := '';
      ConfigSummary := '';
      if ConfigPage <> nil then
        ConfigPage.Values[0] := '';
    end;
  end else if (ConfigPage <> nil) and (CurPageID = ConfigPage.ID) then begin
    SelectedPath := Trim(ConfigPage.Values[0]);
    if Repair and (SelectedPath = '') then begin
      ConfigPath := '';
      Exit;
    end;
    if (SelectedPath = '') or not FileExists(SelectedPath) then begin
      MsgBox('Select an existing device-audit-enrollment.json file to continue.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    SelectedPath := ExpandFileName(SelectedPath);
    if CompareText(SelectedPath, ConfigPath) <> 0 then
      ConfigSummary := '';
    ConfigPath := SelectedPath;
  end else Exit;
  if not Repair and (ConfigPath <> '') then begin
    Result := ReadDevicePrefix();
    if not Result then
      MsgBox('Setup could not read a valid enrollment config. Choose the JSON file from Onboarding or download a fresh copy.', mbError, MB_OK);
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
  if not Repair and not ValidNameSuffix(NameSuffix) then begin
    Result := 'Go back and enter a valid ID or leave it blank for automatic numbering.';
    Exit;
  end;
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
    if DevicePrefix <> '' then Params := Params + ' -ExpectedPrefix "' + DevicePrefix + '"';
    if NameSuffix <> '' then Params := Params + ' -NameSuffix "' + NameSuffix + '"';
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
      if not Repair and (Pos('HTTP 409: device name taken', Result) > 0) then begin
        if WizardSilent then
          Result := Result + #13#10 + 'Retry with a different /NAMESUFFIX or omit it for automatic numbering.'
        else
          Result := Result + #13#10 + 'Click Back to return to Name this device and edit or clear the custom ID.';
        Log(Result);
      end;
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
  if (NamePage <> nil) and (CurPageID = NamePage.ID) then
    UpdateNamePreview(nil);
  if (CurPageID = wpFinished) and (Report <> '') then begin
    if Pending then WizardForm.FinishedHeadingLabel.Caption := 'Report confirmation pending';
    WizardForm.FinishedLabel.Caption := Report;
  end;
end;

function GetCustomSetupExitCode(): Integer;
begin
  if Pending then Result := 10 else Result := 0;
end;
