# Asks the signed-in user for a performance rating or a peripheral check when
# the service says one is due. Run in that user's desktop, never as SYSTEM or
# with elevation.
param(
    [ValidateRange(0,23)][int] $QuietFrom = 20,
    [ValidateRange(0,23)][int] $QuietUntil = 8
)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::UserInteractive -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) { return }
function Invoke-SurveyBridge($Message) {
    # Use explicit rights: GENERIC_WRITE would also ask for the ability to
    # create another pipe instance, which interactive users are not granted.
    $access = [IO.Pipes.PipeAccessRights]::ReadWrite -bor [IO.Pipes.PipeAccessRights]::Synchronize
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'DeviceAuditPeripheralSurvey.v1',
        $access, [IO.Pipes.PipeOptions]::Asynchronous, [Security.Principal.TokenImpersonationLevel]::Identification,
        [IO.HandleInheritability]::None)
    try {
        $pipe.Connect(1500)
        # No StreamWriter: disposing one after its pipe is closed throws.
        $request = [Text.Encoding]::UTF8.GetBytes(($Message | ConvertTo-Json -Compress -Depth 4) + "`n")
        $pipe.Write($request, 0, $request.Length)
        $line = [IO.StreamReader]::new($pipe).ReadLineAsync()
        if (-not $line.Wait(8500) -or -not $line.Result -or $line.Result.Length -gt 2048) { return $null }
        return $line.Result | ConvertFrom-Json
    } catch {
        return $null
    } finally {
        $pipe.Dispose()
    }
}

# Shows one small window in the corner. It takes no focus, so typing continues
# in the user's own program. Returns the message for the service.
function Read-PerformanceRating {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    if (-not ('DeviceAudit.QuietForm' -as [type])) {
        Add-Type -ReferencedAssemblies System.Windows.Forms -TypeDefinition @'
namespace DeviceAudit {
    public class QuietForm : System.Windows.Forms.Form {
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override System.Windows.Forms.CreateParams CreateParams {
            get { var p = base.CreateParams; p.ExStyle |= 0x8; return p; } // WS_EX_TOPMOST
        }
    }
}
'@
    }
    $answer = @{ later = $true }
    $form = New-Object DeviceAudit.QuietForm
    $form.Text = 'Device Audit'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.AutoSize = $true
    $form.AutoSizeMode = 'GrowAndShrink'
    $form.StartPosition = 'Manual'
    $form.Font = New-Object Drawing.Font('Segoe UI', 9)
    $layout = New-Object Windows.Forms.TableLayoutPanel
    $layout.AutoSize = $true
    $layout.ColumnCount = 1
    $layout.Padding = New-Object Windows.Forms.Padding(12)
    $question = New-Object Windows.Forms.Label
    $question.AutoSize = $true
    $question.Font = New-Object Drawing.Font('Segoe UI', 11)
    $question.Text = 'How is this computer performing today?'
    $note = New-Object Windows.Forms.Label
    $note.AutoSize = $true
    $note.Text = 'The answer is linked to this computer, not your name.'
    $ratings = New-Object Windows.Forms.FlowLayoutPanel
    $ratings.AutoSize = $true
    $ratings.WrapContents = $false
    $reasons = New-Object Windows.Forms.FlowLayoutPanel
    $reasons.AutoSize = $true
    $reasons.FlowDirection = 'TopDown'
    $reasons.WrapContents = $false
    $reasons.Visible = $false
    $place = {
        $area = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
        $form.Location = New-Object Drawing.Point(($area.Right - $form.Width - 16), ($area.Bottom - $form.Height - 16))
    }
    $rating = 1
    foreach ($text in 'Very slow', 'Slow', 'Okay', 'Fast', 'Very fast') {
        $button = New-Object Windows.Forms.Button
        $button.Text = $text
        $button.Size = New-Object Drawing.Size(82, 32)
        $button.Tag = $rating++
        $button.Add_Click({
            param($control, $eventArgs)
            $answer.Remove('later')
            $answer.rating = $control.Tag
            if ($control.Tag -ge 4) { $form.Close(); return }
            # Closing the window from here on still sends the rating.
            $question.Text = 'What got in the way most?'
            $ratings.Visible = $false
            $reasons.Visible = $true
            $later.Text = 'Skip'
            & $place
        })
        $ratings.Controls.Add($button)
    }
    foreach ($reason in @(@('slow_start', 'Slow to start or sign in'), @('slow_apps', 'Apps open or respond slowly'),
            @('freezes', 'It freezes or stops responding'), @('heat_or_noise', 'It gets hot or loud'),
            @('network', 'Slow network or internet'), @('', 'Something else'))) {
        $button = New-Object Windows.Forms.Button
        $button.Text = $reason[1]
        $button.Size = New-Object Drawing.Size(420, 30)
        $button.Tag = $reason[0]
        $button.Add_Click({
            param($control, $eventArgs)
            if ($control.Tag) { $answer.issue = $control.Tag }
            $form.Close()
        })
        $reasons.Controls.Add($button)
    }
    $later = New-Object Windows.Forms.Button
    $later.Text = 'Not now'
    $later.AutoSize = $true
    $later.Anchor = 'Right'
    $later.Add_Click({ $form.Close() })
    $form.CancelButton = $later
    $layout.Controls.AddRange([Windows.Forms.Control[]]@($question, $ratings, $reasons, $note, $later))
    $form.Controls.Add($layout)
    $form.Add_Load({ & $place })
    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 240000
    $timer.Add_Tick({ $form.Close() })
    try {
        $timer.Start()
        # Run, unlike ShowDialog, does not activate the window.
        [Windows.Forms.Application]::Run($form)
    } finally { $timer.Dispose(); $form.Dispose() }
    return $answer
}

# Windows reports full-screen programs, presentations and a locked session.
# Leave the question for a later check instead of appearing over them.
function Test-UserAvailable {
    if (-not ('DeviceAudit.Shell' -as [type])) {
        Add-Type -Namespace DeviceAudit -Name Shell -MemberDefinition '[DllImport("shell32.dll")] public static extern int SHQueryUserNotificationState(out int state);'
    }
    $state = 0
    return [DeviceAudit.Shell]::SHQueryUserNotificationState([ref]$state) -eq 0 -and $state -eq 5
}

# Two triggers can start this helper in one session.
$single = [Threading.Mutex]::new($false, 'Local\DeviceAuditPrompt')
try { if (-not $single.WaitOne(0)) { return } } catch [Threading.AbandonedMutexException] { }

if (-not (Test-UserAvailable)) { return }
if ((Invoke-SurveyBridge @{ feedback = @{} }).status -eq 'ask') {
    $answer = Read-PerformanceRating
    # The service answers one request every two seconds and gives way to
    # telemetry, so it can ask for a retry.
    foreach ($attempt in 1..5) {
        Start-Sleep -Seconds 3
        $reply = Invoke-SurveyBridge @{ feedback = $answer }
        if ($reply -and $reply.status -ne 'retry') { break }
    }
    # One question per check is enough.
    return
}
Start-Sleep -Seconds 3

$hour = (Get-Date).Hour
if (($QuietFrom -lt $QuietUntil -and $hour -ge $QuietFrom -and $hour -lt $QuietUntil) -or
    ($QuietFrom -gt $QuietUntil -and ($hour -ge $QuietFrom -or $hour -lt $QuietUntil))) { return }

$cache = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'DeviceAuditSurvey'
$pending = Join-Path $cache 'pending.json'
$deferred = Join-Path $cache 'deferred.json'
# The prompt may run after reconnect/logon. Retry a previously confirmed
# response without displaying a second prompt or generating a new response ID.
if (Test-Path -LiteralPath $pending) {
    try {
        $item = Get-Content -LiteralPath $pending -Raw | ConvertFrom-Json
        if ([datetimeoffset]::Parse($item.closes_at) -le [datetimeoffset]::UtcNow) {
            Remove-Item -LiteralPath $pending -Force
        } else {
            $reply = Invoke-SurveyBridge @{ submit = $item.submit }
            if ($reply.status -in 'accepted','unavailable','invalid') { Remove-Item -LiteralPath $pending -Force }
            return
        }
    } catch { return }
}
$assignment = Invoke-SurveyBridge @{}
if ($assignment.status -ne 'open' -or $assignment.assignment.survey_id -notmatch '^[a-f0-9]{32}$') { return }
$campaign = $assignment.assignment
# Campaign quiet hours add to the endpoint's local ones checked above.
if ($null -ne $campaign.quiet_from -and $null -ne $campaign.quiet_until) {
    $from = [int]$campaign.quiet_from; $until = [int]$campaign.quiet_until
    if (($from -lt $until -and $hour -ge $from -and $hour -lt $until) -or
        ($from -gt $until -and ($hour -ge $from -or $hour -lt $until))) { return }
}
$deferHours = 12
if ($campaign.defer_hours -is [int] -or $campaign.defer_hours -is [long]) {
    if ($campaign.defer_hours -ge 1 -and $campaign.defer_hours -le 72) { $deferHours = [int]$campaign.defer_hours }
}
if (Test-Path -LiteralPath $deferred) {
    try {
        $skip = Get-Content -LiteralPath $deferred -Raw | ConvertFrom-Json
        if ($skip.survey_id -eq $campaign.survey_id -and [datetimeoffset]::Parse($skip.until) -gt [datetimeoffset]::UtcNow) { return }
    } catch { }
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form = New-Object Windows.Forms.Form
$form.Text = 'Device Audit | Quick hardware check'
$form.StartPosition = 'CenterScreen'
$form.Size = New-Object Drawing.Size(640, 300)
$form.MinimumSize = $form.Size
$form.MaximizeBox = $false
$layout = New-Object Windows.Forms.TableLayoutPanel
$layout.Dock = 'Fill'
$layout.AutoScroll = $true
$layout.Padding = New-Object Windows.Forms.Padding(12)
$layout.ColumnCount = 3
$note = New-Object Windows.Forms.Label
$note.AutoSize = $true
$note.Text = "Tell IT how these peripherals are working. The survey is linked to this device, not your name. You can answer later."
$note.MaximumSize = New-Object Drawing.Size(590, 0)
$layout.Controls.Add($note, 0, 0)
$layout.SetColumnSpan($note, 3)
$choices = @('Not sure','Working','Works sometimes','Not working','Not connected')
$conditions = @('not_sure','working','intermittent','not_working','not_present')
$sinceChoices = @('Noticed: not sure','Noticed today','Noticed in the past week','Noticed longer ago')
$sinceValues = @('','today','past_week','longer')
$boxes = @{}
$since = @{}
$row = 1
foreach ($part in 'Monitor','Keyboard','Mouse') {
    $label = New-Object Windows.Forms.Label
    $label.Text = $part
    $label.AutoSize = $true
    $box = New-Object Windows.Forms.ComboBox
    $box.DropDownStyle = 'DropDownList'
    $box.Width = 190
    $box.Items.AddRange([Object[]]$choices)
    $box.SelectedIndex = 0
    $when = New-Object Windows.Forms.ComboBox
    $when.DropDownStyle = 'DropDownList'
    $when.Width = 210
    $when.Items.AddRange([Object[]]$sinceChoices)
    $when.SelectedIndex = 0
    $when.Enabled = $false
    $when.AccessibleName = "When the $part problem was first noticed"
    # Only a reported problem can carry a time.
    $box.Tag = $when
    $box.Add_SelectedIndexChanged({ param($control, $eventArgs) $control.Tag.Enabled = $control.SelectedIndex -in 2, 3 })
    $boxes[$part] = $box
    $since[$part] = $when
    $layout.Controls.Add($label, 0, $row)
    $layout.Controls.Add($box, 1, $row)
    $layout.Controls.Add($when, 2, $row)
    $row++
}
$send = New-Object Windows.Forms.Button
$send.Text = 'Send answers'
$send.AutoSize = $true
$send.DialogResult = 'OK'
$later = New-Object Windows.Forms.Button
$later.Text = 'Ask later'
$later.AutoSize = $true
$later.DialogResult = 'Cancel'
$layout.Controls.Add($later, 0, $row)
$layout.Controls.Add($send, 1, $row)
$form.CancelButton = $later
$form.Controls.Add($layout)
# Let an unattended prompt time out without preventing the next scheduled check.
$timer = New-Object Windows.Forms.Timer
$timer.Interval = 240000
$timer.Add_Tick({ $form.DialogResult = 'Cancel'; $form.Close() })
try {
    $timer.Start()
    $choice = $form.ShowDialog()
    $picked = @{}
    foreach ($part in 'Monitor','Keyboard','Mouse') {
        $key = $part.ToLowerInvariant()
        $picked[$key] = $conditions[$boxes[$part].SelectedIndex]
        if ($boxes[$part].SelectedIndex -in 2, 3 -and $sinceValues[$since[$part].SelectedIndex]) {
            $picked[$key + '_observed'] = $sinceValues[$since[$part].SelectedIndex]
        }
    }
} finally { $timer.Dispose(); $form.Dispose() }
New-Item -ItemType Directory -Path $cache -Force | Out-Null
if ($choice -ne 'OK') {
    @{ survey_id = $campaign.survey_id; until = [datetimeoffset]::UtcNow.AddHours($deferHours).ToString('o') } |
        ConvertTo-Json -Compress | Set-Content -LiteralPath $deferred -Encoding UTF8
    return
}
# Send v1 when no time was chosen so an older broker still accepts it.
$version = if (@($picked.Keys | Where-Object { $_ -like '*_observed' }).Count) { 'v2' } else { 'v1' }
$submit = @{
    schema_version = "device-audit.peripheral-survey-submission.$version"
    survey_id = $campaign.survey_id
    response_id = [guid]::NewGuid().ToString('N')
}
foreach ($key in $picked.Keys) { $submit[$key] = $picked[$key] }
$item = @{
    closes_at = $campaign.closes_at
    submit = $submit
}
$tmp = Join-Path $cache ('pending-' + [guid]::NewGuid().ToString('N') + '.tmp')
$item | ConvertTo-Json -Compress -Depth 4 | Set-Content -LiteralPath $tmp -Encoding UTF8
Move-Item -LiteralPath $tmp -Destination $pending -Force
$reply = Invoke-SurveyBridge @{ submit = $item.submit }
if ($reply.status -in 'accepted','unavailable','invalid') { Remove-Item -LiteralPath $pending -Force }
