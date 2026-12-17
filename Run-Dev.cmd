@echo off
rem Starts Password Vault from source (development). Requires PowerShell 7.6+ (pwsh).
rem PowerShell contacts Microsoft at start-up (telemetry) and checks online for updates unless
rem these are set before pwsh starts. The vault must make no network connections (spec 8).
setlocal
set POWERSHELL_TELEMETRY_OPTOUT=1
set POWERSHELL_UPDATECHECK=Off
pwsh -NoProfile -STA -File "%~dp0src\Main.ps1" %*
endlocal
