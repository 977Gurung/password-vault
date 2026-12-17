#Requires -Version 7.6
<#
.SYNOPSIS
    Spec 11, performance testing: 100, 1,000 and 10,000 credentials; unlock time, search
    response time and memory, measured the way the app runs.

.DESCRIPTION
    For each size:
      1. A child pwsh creates a throwaway vault in the temp folder with that many credentials.
      2. A second, fresh child pwsh (-STA, like the app) unlocks it and measures:
           - key derivation alone, and unlock + cache load without it
           - search: 12 queries, average and worst
           - password health, dashboard data, adding one credential
           - memory after showing the credential list in a real WPF window
             (private bytes and working set of the whole process)
      3. The vault is deleted.
    Targets (design, phase 7): unlock under 1.5 s at 10,000 credentials plus the KDF time,
    search under 100 ms, memory under 300 MB.

    Run from the project folder after build\Restore-Dependencies.ps1 and build\Build-Core.ps1.
    Results go to out\performance.json and out\performance.txt.

.EXAMPLE
    pwsh -NoProfile -File .\tests\Performance\Measure-Performance.ps1
.EXAMPLE
    pwsh -NoProfile -File .\tests\Performance\Measure-Performance.ps1 -Sizes 100, 1000 -NoUi
#>
[CmdletBinding()]
param(
    [int[]] $Sizes = @(100, 1000, 10000),
    [switch] $NoUi
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$pwsh = (Get-Process -Id $PID).Path
$out = Join-Path $repo 'out'
$null = New-Item -ItemType Directory -Path $out -Force
$env:POWERSHELL_TELEMETRY_OPTOUT = '1'      # inherited by the child processes

$common = @"
`$ErrorActionPreference = 'Stop'
Import-Module '$repo/tests/TestHelpers.psm1' -Force
Initialize-PVTestDependencies
Initialize-PVTestCrypto
foreach (`$m in 'src/Services/LoggingService.psm1', 'src/Services/SettingsService.psm1', 'src/Data/DatabaseManager.psm1', 'src/Data/VaultRepository.psm1',
               'src/Data/CredentialRepository.psm1', 'src/Core/VaultManager.psm1', 'src/Core/CredentialManager.psm1', 'src/Core/BackupManager.psm1',
               'src/Core/DashboardService.psm1') { Import-PVModuleUnderTest `$m }
`$kdf = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)
`$pwText = 'performance test master 2026'
"@

$create = $common + @'
param([string] $Path, [int] $Count)
$pw = New-PVTestSecret $pwText
$ctx = New-PVVault -Path $Path -Password $pw -Kdf $kdf -SecuritySettings @{ 'security.maxFailedAttempts' = 10; 'security.autoLockMinutes' = 5; 'security.clipboardEnabled' = $true; 'security.clipboardClearSeconds' = 30 }
$null = Initialize-PVVaultCache -Context $ctx
$cats = @(Get-PVCategoryList -Context $ctx).IdHex
$words = 'alpha','bravo','charlie','delta','echo','foxtrot','golf','hotel','india','juliet','kilo','lima','mike','november','oscar','papa'
$types = 'Website','Email','WindowsAccount','ActiveDirectory','Vpn','Database','NetworkDevice','CloudService','Application','ApiKey'
for ($start = 0; $start -lt $Count; $start += 500) {
    $items = for ($i = $start; $i -lt [Math]::Min($Count, $start + 500); $i++) {
        $s = [PasswordVault.Core.CredentialSummary]::new()
        $s.Title = "$($words[$i % 16]) $($words[[Math]::Floor($i / 16) % 16]) $i"; $s.Username = "user$i@example.org"
        $s.Url = "https://site$i.example"; $s.Type = $types[$i % 10]; $s.Description = "Test entry number $i"
        if ($i % 7 -eq 0) { $s.Favorite = $true }
        if ($i % 3 -eq 0) { $s.Tags.Add($words[($i + 3) % 16]) }
        $ss = [System.Security.SecureString]::new(); foreach ($c in "Pw-$i-$($words[$i % 16])-x7!".ToCharArray()) { $ss.AppendChar($c) }
        [pscustomobject]@{ Summary = $s; Password = $ss; CategoryIdHex = $cats[$i % 10]; Notes = "notes $i" }
    }
    $null = New-PVCredentialBatch -Context $ctx -Items $items
    foreach ($it in $items) { $it.Password.Dispose() }
}
Lock-PVVault -Context $ctx
'@

$measure = $common + @'
param([string] $Path, [switch] $WithUi)
$sw = [Diagnostics.Stopwatch]::new()
$pw = New-PVTestSecret $pwText
$conn = Open-PVVaultDatabase -Path $Path
try { $header = Get-PVVaultHeader -Connection $conn } finally { $conn.Dispose() }
$kdfOf = [PasswordVault.Core.KdfParameters]::FromJson($header.KdfParametersJson, $header.KdfAlgorithm)
$sw.Restart(); $null = [PasswordVault.Core.VaultSession]::Unlock($header, $pw) | ForEach-Object { $_.Lock() }; $kdfMs = $sw.Elapsed.TotalMilliseconds

$sw.Restart()
$r = Unlock-PVVault -Path $Path -Password $pw
$unlockMs = $sw.Elapsed.TotalMilliseconds
$sw.Restart(); $null = Initialize-PVVaultCache -Context $r.Context; $cacheMs = $sw.Elapsed.TotalMilliseconds
$ctx = $r.Context
$null = Get-PVVaultSecuritySettings -Context $ctx -Defaults @{ 'security.autoLockMinutes' = 5; 'security.clipboardEnabled' = $true; 'security.clipboardClearSeconds' = 30; 'security.lockOnMinimize' = $false; 'security.maxFailedAttempts' = 10; 'security.screenCaptureProtection' = $false }
$sw.Restart(); $all = @(Get-PVCredentialList -Context $ctx); $listMs = $sw.Elapsed.TotalMilliseconds

$queries = 'golf', 'user99', 'site12', 'kilo papa', 'no-such-entry', 'example.org', 'Test entry number 7', 'g', 'alpha bravo', 'PAPA', 'number 9999', 'lima'
$times = foreach ($q in $queries) { $sw.Restart(); $null = @(Get-PVCredentialList -Context $ctx -Search $q); $sw.Elapsed.TotalMilliseconds }
$sw.Restart(); $null = Get-PVPasswordHealth -Context $ctx; $healthMs = $sw.Elapsed.TotalMilliseconds
$sw.Restart(); $null = Get-PVDashboardData -Context $ctx; $dashMs = $sw.Elapsed.TotalMilliseconds
$s1 = [PasswordVault.Core.CredentialSummary]::new(); $s1.Title = 'one more'
$sw.Restart(); $null = New-PVCredential -Context $ctx -Summary $s1; $addMs = $sw.Elapsed.TotalMilliseconds

$uiMs = $null
if ($WithUi) {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    $ui = Join-Path (Get-PVRepoRoot) 'src/UI'
    Import-PVModuleUnderTest 'src/UI/Shell.psm1'
    Import-PVModuleUnderTest 'src/UI/VaultPage.psm1'
    Import-PVModuleUnderTest 'src/UI/CredentialEditor.psm1'
    Import-PVModuleUnderTest 'src/Core/ClipboardManager.psm1'
    $w = [System.Windows.Window]::new(); $w.Width = 1280; $w.Height = 800
    Set-PVTheme -Window $w -Theme Dark -ThemeDirectory (Join-Path $ui 'Themes')
    $sw.Restart()
    $w.Content = New-PVVaultPage -UiDirectory $ui -Context $ctx -Owner $w -Mode All
    $w.Show()
    $frame = [System.Windows.Threading.DispatcherFrame]::new()
    $t = [System.Windows.Threading.DispatcherTimer]::new(); $t.Interval = [TimeSpan]::FromMilliseconds(50)
    $t.Add_Tick({ $t.Stop(); $frame.Continue = $false }.GetNewClosure()); $t.Start()
    [System.Windows.Threading.Dispatcher]::PushFrame($frame)
    $uiMs = $sw.Elapsed.TotalMilliseconds
}
[GC]::Collect(); [GC]::WaitForPendingFinalizers(); [GC]::Collect()
$p = [Diagnostics.Process]::GetCurrentProcess(); $p.Refresh()
$result = [ordered]@{
    Credentials = $all.Count; KdfMs = [int]$kdfMs; UnlockMs = [int]$unlockMs; CacheMs = [int]$cacheMs
    OpenWithoutKdfMs = [int]($unlockMs - $kdfMs + $cacheMs); FirstListMs = [int]$listMs
    SearchAvgMs = [Math]::Round(($times | Measure-Object -Average).Average, 1); SearchMaxMs = [Math]::Round(($times | Measure-Object -Maximum).Maximum, 1)
    HealthMs = [int]$healthMs; DashboardMs = [int]$dashMs; AddOneMs = [int]$addMs; UiShowMs = $(if ($null -ne $uiMs) { [int]$uiMs })
    ManagedMB = [Math]::Round([GC]::GetTotalMemory($true) / 1MB, 1)
    PrivateMB = [Math]::Round($p.PrivateMemorySize64 / 1MB, 1); WorkingSetMB = [Math]::Round($p.WorkingSet64 / 1MB, 1)
}
if ($WithUi) { $w.Close() }
Lock-PVVault -Context $ctx
$pw.Dispose()
'PVPERF ' + ($result | ConvertTo-Json -Compress)
'@

$createScript = Join-Path ([IO.Path]::GetTempPath()) 'pv-perf-create.ps1'
$measureScript = Join-Path ([IO.Path]::GetTempPath()) 'pv-perf-measure.ps1'
# param() must come first in a script file.
($create -replace '(?s)^(.*?)(param\([^\r\n]*\))', '$2$1') | Set-Content -LiteralPath $createScript
($measure -replace '(?s)^(.*?)(param\([^\r\n]*\))', '$2$1') | Set-Content -LiteralPath $measureScript

$withUi = $IsWindows -and -not $NoUi
$rows = foreach ($n in $Sizes) {
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('pv-perf-{0}-{1}' -f $n, [guid]::NewGuid().ToString('N').Substring(0, 6))
    $vault = Join-Path $dir 'vault.pvdb'
    try {
        Write-Host "Creating a vault with $n credentials..."
        $createTime = Measure-Command { & $pwsh -NoProfile -File $createScript -Path $vault -Count $n | Out-Host }
        if ($LASTEXITCODE) { throw "Creating the $n-credential vault failed." }
        Write-Host "Measuring ($n)..."
        $argv = @('-NoProfile') + $(if ($withUi) { @('-STA') } else { @() }) + @('-File', $measureScript, '-Path', $vault) + $(if ($withUi) { @('-WithUi') } else { @() })
        $lines = & $pwsh @argv
        $json = @($lines | Where-Object { "$_".StartsWith('PVPERF ') }) | Select-Object -Last 1
        if (-not $json) { throw "Measuring $n credentials failed:`n$($lines -join "`n")" }
        $m = $json.Substring(7) | ConvertFrom-Json
        $m | Add-Member -NotePropertyName Size -NotePropertyValue $n
        $m | Add-Member -NotePropertyName CreateSeconds -NotePropertyValue ([Math]::Round($createTime.TotalSeconds, 1))
        $m | Add-Member -NotePropertyName FileMB -NotePropertyValue ([Math]::Round((Get-Item $vault).Length / 1MB, 1))
        $m
    }
    finally { if (Test-Path $dir) { Remove-Item $dir -Recurse -Force } }
}

$largest = $rows | Sort-Object Size | Select-Object -Last 1
$verdicts = [ordered]@{
    "Unlock at $($largest.Size) (without KDF) < 1500 ms" = $largest.OpenWithoutKdfMs -lt 1500
    'Search (worst query, every size) < 100 ms'          = @($rows | Where-Object { $_.SearchMaxMs -ge 100 }).Count -eq 0
    "Memory at $($largest.Size) (private bytes) < 300 MB" = $largest.PrivateMB -lt 300
}
$table = $rows | Format-Table Size, FileMB, KdfMs, UnlockMs, CacheMs, OpenWithoutKdfMs, FirstListMs, SearchAvgMs, SearchMaxMs, HealthMs, DashboardMs, AddOneMs, UiShowMs, PrivateMB, WorkingSetMB -AutoSize | Out-String
$summary = @(
    "Password Vault performance  $(Get-Date -Format 'yyyy-MM-dd HH:mm')  $([Environment]::OSVersion.VersionString)  $([Environment]::ProcessorCount) logical CPUs  UI measured: $withUi"
    $table
    ($verdicts.GetEnumerator() | ForEach-Object { '{0,-6} {1}' -f $(if ($_.Value) { 'PASS' } else { 'FAIL' }), $_.Key })
) -join "`n"
$summary | Set-Content -LiteralPath (Join-Path $out 'performance.txt')
@{ Rows = @($rows); Verdicts = $verdicts } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $out 'performance.json')
Write-Host $summary
Remove-Item $createScript, $measureScript -ErrorAction SilentlyContinue
if (@($verdicts.Values | Where-Object { -not $_ }).Count) { exit 1 }
