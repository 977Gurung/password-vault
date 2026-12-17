#Requires -Version 7.6
<#
.SYNOPSIS
    Runs the Pester test suite and writes NUnit XML results to out/test-results.xml.

.PARAMETER Tag
    Run only some folders: Unit, Integration, Security, Recovery, Release. Default: all.

.EXAMPLE
    pwsh -NoProfile -File .\build\Invoke-Tests.ps1
.EXAMPLE
    pwsh -NoProfile -File .\build\Invoke-Tests.ps1 -Tag Unit, Security
#>
[CmdletBinding()]
param(
    [ValidateSet('Unit', 'Integration', 'Security', 'Recovery', 'Release')]
    [string[]] $Tag = @('Unit', 'Integration', 'Security', 'Recovery', 'Release')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$pester = Get-Module -ListAvailable -Name Pester | Where-Object Version -ge '5.5.0' | Sort-Object Version -Descending | Select-Object -First 1
if (-not $pester) {
    throw 'Pester 5.5 or later is required. Install it with: Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -SkipPublisherCheck -Force'
}
Import-Module $pester -Force

$root = Split-Path -Parent $PSScriptRoot

# Build the security core first if it's missing or older than any C# source, so the
# crypto tests never run against a stale DLL or fail for want of one.
$dll = Join-Path $root 'bin/PasswordVault.Core.dll'
$newestSource = Get-ChildItem -LiteralPath (Join-Path $root 'csharp') -Recurse -Filter '*.cs' |
    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
if (-not (Test-Path -LiteralPath $dll) -or ($newestSource -and $newestSource.LastWriteTimeUtc -gt (Get-Item -LiteralPath $dll).LastWriteTimeUtc)) {
    Write-Host 'Security core missing or out of date: building it first...' -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot 'Build-Core.ps1')
}
$paths = $Tag | ForEach-Object { Join-Path (Join-Path $root 'tests') $_ } | Where-Object {
    (Test-Path $_) -and (Get-ChildItem -LiteralPath $_ -Filter '*.Tests.ps1' -Recurse)
}

$outDir = Join-Path $root 'out'
$null = New-Item -ItemType Directory -Path $outDir -Force

$config = New-PesterConfiguration
$config.Run.Path = [string[]]$paths
$config.Run.PassThru = $true
$config.Output.Verbosity = 'Detailed'
$config.TestResult.Enabled = $true
$config.TestResult.OutputFormat = 'NUnitXml'
$config.TestResult.OutputPath = Join-Path $outDir 'test-results.xml'

$result = Invoke-Pester -Configuration $config

# The NUnit XML doesn't record why a file's setup (BeforeAll) failed, only that its tests
# didn't run. Collect those errors and the failed tests into a plain summary as well.
$summary = [System.Collections.Generic.List[string]]::new()
foreach ($c in $result.Containers) {
    if ($c.Result -eq 'Failed' -and $c.ErrorRecord -and $c.ErrorRecord.Count -gt 0) {
        $file = Split-Path -Leaf ([string]$c.Item)
        foreach ($er in $c.ErrorRecord) { $summary.Add("SETUP FAILED  $file :: $($er.Exception.Message)") }
    }
}
foreach ($t in $result.Failed) {
    # Tests that never ran because their file's setup failed are already covered above.
    if (-not $t.ErrorRecord -or $t.ErrorRecord.Count -eq 0) { continue }
    $msg = $t.ErrorRecord[0].Exception.Message
    if ($msg -notmatch 'should run but it did not') { $summary.Add("FAILED  $($t.ExpandedPath) :: $msg") }
}
$summaryPath = Join-Path $outDir 'test-summary.txt'
$header = 'Passed: {0}  Failed: {1}  Skipped: {2}' -f $result.PassedCount, $result.FailedCount, $result.SkippedCount
@($header) + $summary | Set-Content -LiteralPath $summaryPath -Encoding utf8NoBOM
if ($summary.Count -gt 0) {
    Write-Host ''
    Write-Host 'Problems (also saved to out\test-summary.txt):' -ForegroundColor Yellow
    $summary | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
}
Write-Host $header
exit [int]($result.FailedCount -gt 0 -or $result.Result -ne 'Passed')
