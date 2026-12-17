<#
.SYNOPSIS
    Removes the Password Vault program for the current user. Your vault is NOT deleted.

.DESCRIPTION
    Removes the program folder, the Start menu and Desktop shortcuts and the Settings > Apps
    entry. Your vault, settings, logs and backups in %LOCALAPPDATA%\PasswordVault are kept:
    delete that folder yourself only when you are sure you no longer need it.

    Runs on Windows PowerShell 5.1 (built into Windows) and PowerShell 7. Started from
    Settings > Apps, or directly.
#>
[CmdletBinding()]
param([switch] $Quiet)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$here = [IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\')
$exe = Join-Path $here 'PasswordVault.exe'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PasswordVault'
$dataDir = Join-Path $env:LOCALAPPDATA 'PasswordVault'

# Only ever remove the folder that the installer registered, and only if it is ours.
$registered = $null
if (Test-Path -LiteralPath $uninstallKey) { $registered = (Get-ItemProperty -LiteralPath $uninstallKey).InstallLocation }
if (-not $registered -or ([IO.Path]::GetFullPath($registered).TrimEnd('\') -ine $here)) {
    throw 'This copy of Password Vault was not installed by the installer for this account, so nothing was removed.'
}
if (-not (Test-Path -LiteralPath $exe) -or -not (Test-Path -LiteralPath (Join-Path $here 'app-manifest.json'))) {
    throw 'This folder does not look like a Password Vault installation, so nothing was removed.'
}
if ($here.StartsWith($dataDir, [StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing to remove the data folder.' }

if (-not $Quiet) {
    Write-Host "This removes the Password Vault program from $here."
    Write-Host "Your vault is NOT deleted: it stays in $dataDir."
    $answer = Read-Host 'Type Y to continue'
    if ($answer -ne 'Y' -and $answer -ne 'y') { Write-Host 'Nothing was removed.'; return }
}

$running = @(Get-Process -Name 'PasswordVault' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($here, [StringComparison]::OrdinalIgnoreCase) })
if ($running.Count) { throw 'Password Vault is running. Lock and close it, then uninstall again.' }

# Shortcuts: only the ones that point at this installation. The name follows the EXE's
# product name (for a rebranded fork); 'Password Vault.lnk' is kept as a fallback for
# installs made before this. Every candidate is still checked against this EXE's path,
# so a shortcut with the same name for another program is never touched.
$shortcutNames = @('Password Vault.lnk')
$exeProduct = (Get-Item -LiteralPath $exe).VersionInfo.ProductName
if ($exeProduct -and "$exeProduct".Trim()) { $shortcutNames = @("$("$exeProduct".Trim()).lnk") + $shortcutNames }
$shortcutNames = @($shortcutNames | Select-Object -Unique)
$shell = New-Object -ComObject WScript.Shell
foreach ($dir in [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop')) {
    foreach ($name in $shortcutNames) {
        $l = Join-Path $dir $name
        if ((Test-Path -LiteralPath $l) -and ($shell.CreateShortcut($l).TargetPath -ieq $exe)) { Remove-Item -LiteralPath $l -Force }
    }
}
[void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)

Remove-Item -LiteralPath $uninstallKey -Recurse -Force
Set-Location -LiteralPath $env:TEMP
Remove-Item -LiteralPath $here -Recurse -Force

if (-not $Quiet) {
    Write-Host 'Password Vault has been removed.'
    if (Test-Path -LiteralPath $dataDir) { Write-Host "Your vault and settings are still in $dataDir." }
}
