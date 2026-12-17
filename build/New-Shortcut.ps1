#Requires -Version 7.6
<#
.SYNOPSIS
    Creates a "Password Vault" shortcut with the app icon on the Desktop and/or in the Start menu.
    It starts the app through Run-Dev.cmd (which turns off PowerShell telemetry first), with the
    console window minimised. Per-user, no admin rights needed. Phase 8's EXE replaces this.
.EXAMPLE
    pwsh -NoProfile -File .\build\New-Shortcut.ps1
.EXAMPLE
    pwsh -NoProfile -File .\build\New-Shortcut.ps1 -Location StartMenu
#>
[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('Desktop', 'StartMenu', 'Both')][string] $Location = 'Both')
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Shortcuts are a Windows feature.' }

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$target = Join-Path $root 'Run-Dev.cmd'
$icon = Join-Path $root 'assets\icon\PasswordVault.ico'
foreach ($p in $target, $icon) { if (-not (Test-Path -LiteralPath $p)) { throw "Missing: $p" } }

$folders = @()
if ($Location -in 'Desktop', 'Both') { $folders += [Environment]::GetFolderPath('Desktop') }
if ($Location -in 'StartMenu', 'Both') { $folders += Join-Path ([Environment]::GetFolderPath('Programs')) 'Password Vault' }

$shell = New-Object -ComObject WScript.Shell
try {
    foreach ($folder in $folders) {
        if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder }
        $lnkPath = Join-Path $folder 'Password Vault.lnk'
        if (-not $PSCmdlet.ShouldProcess($lnkPath, 'Create shortcut')) { continue }
        $lnk = $shell.CreateShortcut($lnkPath)
        $lnk.TargetPath = $target
        $lnk.WorkingDirectory = $root
        $lnk.IconLocation = "$icon,0"
        $lnk.WindowStyle = 7          # minimised: only the vault window is shown
        $lnk.Description = 'Password Vault: offline, encrypted password manager'
        $lnk.Save()
        Write-Host "Created $lnkPath"
    }
}
finally { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
