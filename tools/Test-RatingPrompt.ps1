# Click through the rating window that Show-PeripheralSurvey.ps1 opens. No
# service or scheduled task is involved.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'service/Show-PeripheralSurvey.ps1'), [ref]$null, [ref]$null)
$function = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Read-PerformanceRating' }, $true)
. ([scriptblock]::Create($function.Extent.Text))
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
Write-Host 'PASS: rating window'
