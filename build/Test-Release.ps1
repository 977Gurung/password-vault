<#
.SYNOPSIS
    Checks a Password Vault release on a clean Windows PC or VM: one without PowerShell 7,
    .NET or the source code (spec 10: "test the packaged executable independently of the
    development environment").

.DESCRIPTION
    1. Reports whether the PC is clean (no PowerShell 7, no shared .NET 10 desktop runtime).
    2. Checks the ZIP against SHA256SUMS.txt next to it, extracts it, checks every file
       against the package's own SHA256SUMS.txt.
    3. Checks Authenticode signatures (all valid, or all unsigned: never mixed or broken).
    4. Checks the EXE's version information.
    5. Runs PasswordVault.exe --self-test, while watching the process's network
       connections: it must pass and connect to nothing.
    6. Changes one module and plants another: the EXE must refuse to start (PV-HOST-003).
    7. With -IncludeInstall: installs to a temporary folder, runs the installed copy,
       uninstalls, and checks everything was removed except user data.
    Writes TestRelease-report.txt next to this script. Exit code 0 when everything passed.

    Runs on Windows PowerShell 5.1, which every Windows 10 and 11 PC has.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Test-Release.ps1 -Release .\PasswordVault-1.0.0-win-x64-portable.zip
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Test-Release.ps1 -Release .\PasswordVault-1.0.0-win-x64.zip -IncludeInstall
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $Release,
    [switch] $IncludeInstall
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$results = New-Object System.Collections.Generic.List[object]
function Check([string] $Name, [bool] $Passed, [string] $Detail = '') {
    $results.Add([pscustomobject]@{ Result = $(if ($Passed) { 'PASS' } else { 'FAIL' }); Check = $Name; Detail = $Detail })
    $color = 'Red'; if ($Passed) { $color = 'Green' }
    Write-Host ('{0}  {1}  {2}' -f $(if ($Passed) { 'PASS' } else { 'FAIL' }), $Name, $Detail) -ForegroundColor $color
}
function Info([string] $Name, [string] $Detail) {
    $results.Add([pscustomobject]@{ Result = 'INFO'; Check = $Name; Detail = $Detail })
    Write-Host ('INFO  {0}  {1}' -f $Name, $Detail)
}
function Test-Sums([string] $Root, [string] $File) {
    $bad = @()
    foreach ($line in [IO.File]::ReadAllLines($File)) {
        if ($line -notmatch '^([0-9a-f]{64}) \*(.+)$') { $bad += $line; continue }
        $p = Join-Path $Root ($Matches[2] -replace '/', '\')
        if (-not (Test-Path -LiteralPath $p -PathType Leaf) -or (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne $Matches[1].ToUpperInvariant()) { $bad += $Matches[2] }
    }
    return ,$bad
}
function Invoke-Vault([string] $Dir, [string] $ReportName, [switch] $WatchNetwork) {
    $report = Join-Path $work $ReportName
    if (Test-Path -LiteralPath $report) { Remove-Item -LiteralPath $report -Force }
    $p = Start-Process -FilePath (Join-Path $Dir 'PasswordVault.exe') -ArgumentList @('--self-test', '--report', "`"$report`"") -PassThru -WindowStyle Hidden
    $remote = @{}
    while (-not $p.HasExited) {
        if ($WatchNetwork) {
            foreach ($c in @(Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction SilentlyContinue)) {
                if ($c.RemoteAddress -notin '0.0.0.0', '::', '127.0.0.1', '::1') { $remote["TCP $($c.RemoteAddress):$($c.RemotePort)"] = 1 }
            }
            foreach ($u in @(Get-NetUDPEndpoint -OwningProcess $p.Id -ErrorAction SilentlyContinue)) {
                if ($u.LocalAddress -notin '127.0.0.1', '::1') { $remote["UDP $($u.LocalAddress):$($u.LocalPort)"] = 1 }
            }
        }
        Start-Sleep -Milliseconds 50
    }
    $p.WaitForExit()
    $text = ''
    if (Test-Path -LiteralPath $report) { $text = [IO.File]::ReadAllText($report) }
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Report = $text; Network = @($remote.Keys) }
}

$work = Join-Path $env:TEMP ('pv-release-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$null = New-Item -ItemType Directory -Path $work
$installDir = Join-Path $work 'installed'
try {
    # 1. Is this a clean PC?
    $os = Get-CimInstance Win32_OperatingSystem
    Info 'Windows' "$($os.Caption) $($os.Version) $($env:PROCESSOR_ARCHITECTURE)"
    $pwsh = Get-Command pwsh -ErrorAction SilentlyContinue
    $desktopRuntime = Test-Path (Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.WindowsDesktop.App')
    $clean = (-not $pwsh) -and (-not $desktopRuntime)
    Info 'Clean PC' $(if ($clean) { 'yes: no PowerShell 7, no shared .NET desktop runtime' } else { "no (pwsh: $([bool]$pwsh), shared .NET desktop runtime: $desktopRuntime). For the strongest test, use a PC or VM without them." })

    # 2. Checksums and extraction.
    $releasePath = (Resolve-Path -LiteralPath $Release).Path
    if (Test-Path -LiteralPath $releasePath -PathType Container) { $pkg = $releasePath }
    else {
        $outer = Join-Path (Split-Path -Parent $releasePath) 'SHA256SUMS.txt'
        if (Test-Path -LiteralPath $outer) {
            $want = (Select-String -LiteralPath $outer -Pattern ([regex]::Escape((Split-Path -Leaf $releasePath)) + '$') | Select-Object -First 1)
            $ok = $want -and ($want.Line.Substring(0, 64).ToUpperInvariant() -eq (Get-FileHash -LiteralPath $releasePath -Algorithm SHA256).Hash)
            Check 'Download checksum' ([bool]$ok) (Split-Path -Leaf $releasePath)
        }
        else { Info 'Download checksum' 'no SHA256SUMS.txt next to the ZIP; skipped' }
        $pkg = Join-Path $work 'package'
        Expand-Archive -LiteralPath $releasePath -DestinationPath $pkg
    }
    $bad = Test-Sums $pkg (Join-Path $pkg 'SHA256SUMS.txt')
    Check 'Package checksums' ($bad.Count -eq 0) $(if ($bad.Count) { "$($bad.Count) mismatched, e.g. $($bad[0])" } else { "$(@([IO.File]::ReadAllLines((Join-Path $pkg 'SHA256SUMS.txt'))).Count) files" })
    $portable = Test-Path -LiteralPath (Join-Path $pkg 'portable.flag')
    Info 'Package type' $(if ($portable) { 'portable' } else { 'install' })
    $looseScripts = @(Get-ChildItem -LiteralPath $pkg -Recurse -File -Filter '*.psm1')
    Check 'Scripts are sealed in the EXE (no .psm1 on disk)' ($looseScripts.Count -eq 0) "$($looseScripts.Count) found; src folder: $(Test-Path (Join-Path $pkg 'src'))"

    # 3. Signatures.
    $signable = @(Get-ChildItem -LiteralPath $pkg -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' -or $_.Name -in 'PasswordVault.exe', 'PasswordVault.dll', 'PasswordVault.Core.dll' })
    $states = @($signable | ForEach-Object { (Get-AuthenticodeSignature -LiteralPath $_.FullName).Status.ToString() } | Sort-Object -Unique)
    if ($states.Count -eq 1 -and $states[0] -eq 'Valid') { Check 'Signatures' $true "all $($signable.Count) files signed and valid" }
    elseif ($states.Count -eq 1 -and $states[0] -eq 'NotSigned') { Info 'Signatures' "unsigned build ($($signable.Count) files). SmartScreen will warn; AllSigned or WDAC PCs will refuse it." }
    else { Check 'Signatures' $false "mixed or invalid: $($states -join ', ')" }

    # 4. Version information. The EXE's product name and company must match the shipped
    #    config/Product.json (the single source of product identity), whatever the brand.
    $vi = (Get-Item -LiteralPath (Join-Path $pkg 'PasswordVault.exe')).VersionInfo
    $expectedName = 'Password Vault'
    $productJson = Join-Path $pkg 'config/Product.json'
    if (Test-Path -LiteralPath $productJson) {
        $pj = Get-Content -LiteralPath $productJson -Raw | ConvertFrom-Json
        if ($pj.productName -and "$($pj.productName)".Trim()) { $expectedName = "$($pj.productName)".Trim() }
    }
    $nameOk = ("$($vi.ProductName)".Trim() -eq $expectedName) -and [bool]$vi.FileVersion
    Check 'EXE version info' $nameOk "$($vi.ProductName) $($vi.ProductVersion) (file $($vi.FileVersion)); expected name '$expectedName'"

    # 5. Self-test, watching the network. A copy with portable.flag keeps all data in the test folder.
    $run = Join-Path $work 'run'
    Copy-Item -LiteralPath $pkg -Destination $run -Recurse
    if (-not $portable) { Set-Content -LiteralPath (Join-Path $run 'portable.flag') -Value 'test' }
    $r = Invoke-Vault -Dir $run -ReportName 'selftest.txt' -WatchNetwork
    Check 'Self-test' ($r.ExitCode -eq 0 -and $r.Report -match 'SELF-TEST PASSED') "exit $($r.ExitCode)"
    if ($r.Report) { Info 'Self-test output' (($r.Report -split "`r?`n" | Where-Object { $_ }) -join ' | ') }
    Check 'No network connections' ($r.Network.Count -eq 0) $(if ($r.Network.Count) { $r.Network -join ', ' } else { 'none seen during the self-test' })

    # 6. Tampering is refused.
    $t1 = Join-Path $work 'tampered'
    Copy-Item -LiteralPath $run -Destination $t1 -Recurse
    # The scripts are sealed inside the EXE; the on-disk code the host checks is bin\, lib\, config\.
    Add-Content -LiteralPath (Join-Path $t1 'config\DefaultSettings.json') -Value ' '
    $r = Invoke-Vault -Dir $t1 -ReportName 'tampered.txt'
    Check 'Refuses a changed on-disk file' ($r.ExitCode -eq 3 -and $r.Report -match 'PV-HOST-003') "exit $($r.ExitCode)"
    $t2 = Join-Path $work 'planted'
    Copy-Item -LiteralPath $run -Destination $t2 -Recurse
    Set-Content -LiteralPath (Join-Path $t2 'config\extra.ps1') -Value 'function Get-Extra { }'
    $r = Invoke-Vault -Dir $t2 -ReportName 'planted.txt'
    Check 'Refuses a planted script' ($r.ExitCode -eq 3 -and $r.Report -match 'PV-HOST-003') "exit $($r.ExitCode)"

    # 7. Install and uninstall.
    if ($IncludeInstall) {
        if ($portable) { Info 'Install' 'skipped: this is the portable package. Use the install ZIP.' }
        else {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $pkg 'Install-PasswordVault.ps1') -InstallDir $installDir -Quiet
            $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PasswordVault'
            $lnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'Password Vault.lnk'
            Check 'Install' ((Test-Path (Join-Path $installDir 'PasswordVault.exe')) -and (Test-Path $key) -and (Test-Path $lnk)) $installDir
            Set-Content -LiteralPath (Join-Path $installDir 'portable.flag') -Value 'test'
            $r = Invoke-Vault -Dir $installDir -ReportName 'installed.txt'
            Remove-Item -LiteralPath (Join-Path $installDir 'portable.flag') -Force
            Check 'Installed copy self-test' ($r.ExitCode -eq 0) "exit $($r.ExitCode)"
            Remove-Item -LiteralPath (Join-Path $installDir 'data') -Recurse -Force -ErrorAction SilentlyContinue
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $installDir 'Uninstall-PasswordVault.ps1') -Quiet
            Check 'Uninstall' (-not (Test-Path $installDir) -and -not (Test-Path $key) -and -not (Test-Path $lnk)) 'folder, shortcut and Settings > Apps entry removed'
        }
    }
}
catch {
    Check 'Release check ran to the end' $false $_.Exception.Message
}
finally {
    Set-Location -LiteralPath $env:TEMP
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

$reportPath = Join-Path $PSScriptRoot 'TestRelease-report.txt'
$results | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Set-Content -LiteralPath $reportPath -Encoding UTF8
$failed = @($results | Where-Object { $_.Result -eq 'FAIL' }).Count
Write-Host ''
Write-Host $(if ($failed) { "$failed check(s) FAILED." } else { 'All checks passed.' }) -ForegroundColor $(if ($failed) { 'Red' } else { 'Green' })
Write-Host "Report: $reportPath"
exit $(if ($failed) { 1 } else { 0 })
