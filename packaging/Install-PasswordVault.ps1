<#
.SYNOPSIS
    Installs Password Vault for the current user. No administrator rights needed.

.DESCRIPTION
    Copies the files next to this script to %LOCALAPPDATA%\Programs\PasswordVault, creates a
    Start menu shortcut (and a Desktop one with -DesktopShortcut), and registers an entry in
    Settings > Apps so it can be uninstalled from there. Upgrades replace the program files and
    never touch your vault, which lives in %LOCALAPPDATA%\PasswordVault.

    Runs on Windows PowerShell 5.1 (built into Windows) and PowerShell 7.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-PasswordVault.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-PasswordVault.ps1 -DesktopShortcut
#>
[CmdletBinding()]
param(
    [string] $InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\PasswordVault'),
    [switch] $DesktopShortcut,
    [switch] $Quiet
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$source = $PSScriptRoot
$exeName = 'PasswordVault.exe'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PasswordVault'

function Say([string] $Text) { if (-not $Quiet) { Write-Host $Text } }

# 1. The package must be complete and unchanged.
foreach ($required in $exeName, 'app-manifest.json', 'SHA256SUMS.txt', 'Uninstall-PasswordVault.ps1') {
    if (-not (Test-Path -LiteralPath (Join-Path $source $required) -PathType Leaf)) { throw "This folder is not a complete Password Vault package ($required is missing)." }
}
$problems = @()
foreach ($line in [IO.File]::ReadAllLines((Join-Path $source 'SHA256SUMS.txt'))) {
    if ($line -notmatch '^([0-9a-f]{64}) \*(.+)$') { $problems += "bad line: $line"; continue }
    $file = Join-Path $source ($Matches[2] -replace '/', '\')
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { $problems += "missing: $($Matches[2])"; continue }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $Matches[1].ToUpperInvariant()) { $problems += "changed: $($Matches[2])" }
}
if ($problems.Count) { throw "The package failed its checksum test, so nothing was installed. Download it again. ($($problems[0]))" }
# Product identity comes from the EXE's own file properties, which the build stamped
# from config/Product.json, so the Settings > Apps entry always matches the app.
$exeInfo = (Get-Item -LiteralPath (Join-Path $source $exeName)).VersionInfo
$version = $exeInfo.ProductVersion
$displayName = if ($exeInfo.ProductName) { "$($exeInfo.ProductName)".Trim() } else { 'Password Vault' }
$publisher = if ($exeInfo.CompanyName) { "$($exeInfo.CompanyName)".Trim() } else { $displayName }

# 2. Password Vault must not be running from the install folder.
$target = [IO.Path]::GetFullPath($InstallDir)
$running = @(Get-Process -Name 'PasswordVault' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($target, [StringComparison]::OrdinalIgnoreCase) })
if ($running.Count) { throw 'Password Vault is running. Lock and close it, then run the installer again.' }
if ([IO.Path]::GetFullPath($source).TrimEnd('\') -ieq $target.TrimEnd('\')) { throw 'Run the installer from the extracted package, not from the install folder.' }

# 3. Copy into a new folder, then swap it in, so a failed copy never leaves half an install.
$staging = "$target.new"
$previous = "$target.old"
foreach ($d in $staging, $previous) { if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force } }
$null = New-Item -ItemType Directory -Path $staging -Force
Copy-Item -Path (Join-Path $source '*') -Destination $staging -Recurse -Force
foreach ($never in 'portable.flag', 'data') {
    $p = Join-Path $staging $never
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
}
if (Test-Path -LiteralPath $target) { Rename-Item -LiteralPath $target -NewName (Split-Path -Leaf $previous) }
Rename-Item -LiteralPath $staging -NewName (Split-Path -Leaf $target)
if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Recurse -Force }
$exe = Join-Path $target $exeName

# 4. Shortcuts. Named after the product (from the EXE's properties) so a rebrand stays consistent.
$shell = New-Object -ComObject WScript.Shell
$shortcutName = "$displayName.lnk"
$links = @(Join-Path ([Environment]::GetFolderPath('Programs')) $shortcutName)
if ($DesktopShortcut) { $links += Join-Path ([Environment]::GetFolderPath('Desktop')) $shortcutName }
foreach ($l in $links) {
    $lnk = $shell.CreateShortcut($l)
    $lnk.TargetPath = $exe
    $lnk.WorkingDirectory = $target
    $lnk.IconLocation = "$exe,0"
    $lnk.Description = "${displayName}: offline, encrypted password manager"
    $lnk.Save()
}
[void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)

# 5. Settings > Apps entry (per user).
$sizeKB = [int]((Get-ChildItem -LiteralPath $target -Recurse -File | Measure-Object -Property Length -Sum).Sum / 1KB)
$uninstall = Join-Path $target 'Uninstall-PasswordVault.ps1'
$null = New-Item -Path $uninstallKey -Force
$values = @{
    DisplayName = $displayName; DisplayVersion = $version; Publisher = $publisher
    DisplayIcon = "$exe,0"; InstallLocation = $target
    UninstallString = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$uninstall`""
    QuietUninstallString = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$uninstall`" -Quiet"
}
foreach ($k in $values.Keys) { $null = New-ItemProperty -Path $uninstallKey -Name $k -Value $values[$k] -PropertyType String -Force }
foreach ($k in 'NoModify', 'NoRepair') { $null = New-ItemProperty -Path $uninstallKey -Name $k -Value 1 -PropertyType DWord -Force }
$null = New-ItemProperty -Path $uninstallKey -Name 'EstimatedSize' -Value $sizeKB -PropertyType DWord -Force

Say "Password Vault $version is installed in $target"
Say 'Start it from the Start menu: Password Vault.'
Say "Your vault and settings are kept separately, in $(Join-Path $env:LOCALAPPDATA 'PasswordVault')."
