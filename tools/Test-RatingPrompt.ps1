# Click through the rating window that Show-PeripheralSurvey.ps1 opens, and
# exchange one message over a pipe like the service's. No service or scheduled
# task is involved.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'service/Show-PeripheralSurvey.ps1'), [ref]$null, [ref]$null)
foreach ($function in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
Add-Type -AssemblyName System.Windows.Forms

function Find-Button($Parent, [string]$Text) {
    foreach ($control in $Parent.Controls) {
        if ($control -is [Windows.Forms.Button] -and $control.Text -eq $Text -and $control.Visible) { return $control }
        $found = Find-Button $control $Text
        if ($found) { return $found }
    }
}

function Test-Clicks([string[]]$Clicks) {
    $queue = New-Object 'Collections.Generic.Queue[string]' (,$Clicks)
    $activated = New-Object 'Collections.Generic.List[bool]'
    $driver = New-Object Windows.Forms.Timer
    $driver.Interval = 300
    $driver.Add_Tick({
        if ([Windows.Forms.Application]::OpenForms.Count -eq 0) { return }
        $window = [Windows.Forms.Application]::OpenForms[0]
        if ($activated.Count -eq 0) { $activated.Add($null -ne [Windows.Forms.Form]::ActiveForm) }
        if ($queue.Count -eq 0) { $window.Close(); return }
        $button = Find-Button $window $queue.Dequeue()
        if ($button) { $button.PerformClick() }
    })
    $driver.Start()
    try { $answer = Read-PerformanceRating } finally { $driver.Dispose() }
    if ($activated[0]) { throw 'The rating window must not take the focus.' }
    return $answer
}

foreach ($case in @(
        @{ Clicks = @('Very fast'); Want = '{"rating":5}' },
        @{ Clicks = @('Slow', 'It gets hot or loud'); Want = '{"issue":"heat_or_noise","rating":2}' },
        @{ Clicks = @('Very slow', 'Something else'); Want = '{"rating":1}' },
        @{ Clicks = @('Okay', 'Skip'); Want = '{"rating":3}' },
        @{ Clicks = @('Not now'); Want = '{"later":true}' })) {
    $answer = Test-Clicks $case.Clicks
    $sorted = [ordered]@{}
    foreach ($key in ($answer.Keys | Sort-Object)) { $sorted[$key] = $answer[$key] }
    $got = $sorted | ConvertTo-Json -Compress
    if ($got -cne $case.Want) { throw "After clicking $($case.Clicks -join ', ') the window sent $got instead of $($case.Want)." }
}

$service = Start-Job {
    $server = New-Object IO.Pipes.NamedPipeServerStream('DeviceAuditPeripheralSurvey.v1')
    $server.WaitForConnection()
    $got = (New-Object IO.StreamReader($server)).ReadLine()
    $reply = [Text.Encoding]::UTF8.GetBytes('{"status":"ask"}' + "`n")
    $server.Write($reply, 0, $reply.Length)
    $server.WaitForPipeDrain()
    $server.Dispose()
    $got
}
try {
    $reply = $null
    foreach ($attempt in 1..20) {
        $reply = Invoke-SurveyBridge @{ feedback = @{} }
        if ($reply) { break }
        Start-Sleep -Milliseconds 500
    }
    if (@($reply).Count -ne 1 -or $reply.status -cne 'ask') { throw 'The helper did not read the reply of the service.' }
    $got = $service | Wait-Job -Timeout 30 | Receive-Job
    if ($got -cne '{"feedback":{}}') { throw "The helper sent $got" }
} finally { $service | Remove-Job -Force }
$null = Test-UserAvailable
Write-Host 'PASS: rating window and service exchange'
