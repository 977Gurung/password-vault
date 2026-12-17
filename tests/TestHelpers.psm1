#Requires -Version 7.6
<# Shared helpers for the Pester test suite. #>
Set-StrictMode -Version Latest

function Get-PVRepoRoot {
    return (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
}

function Import-PVModuleUnderTest {
    param([Parameter(Mandatory)][string] $RelativePath)
    # -Global: a module imported from inside another module is otherwise only visible to that module.
    Import-Module (Join-Path (Get-PVRepoRoot) $RelativePath) -Force -DisableNameChecking -Global
}

function Initialize-PVTestDependencies {
    <#
    .SYNOPSIS Loads Microsoft.Data.Sqlite for integration tests, or fails with a clear instruction.
    #>
    Import-PVModuleUnderTest 'src/Core/AppEnvironment.psm1'
    $rid = Get-PVRuntimeIdentifier
    $lib = Join-Path (Join-Path (Get-PVRepoRoot) 'lib') $rid
    if (-not (Test-Path -LiteralPath $lib)) {
        throw "Integration tests need lib/$rid. Run: pwsh -File build/Restore-Dependencies.ps1 -RuntimeIdentifier $rid"
    }
    $null = Import-PVDependencies -AppRoot (Get-PVRepoRoot) -RuntimeIdentifier $rid
}

function Initialize-PVTestCrypto {
    <#
    .SYNOPSIS Loads the compiled security core and libsodium, exactly as the app does.
    #>
    Import-PVModuleUnderTest 'src/Core/AppEnvironment.psm1'
    $dll = Join-Path (Get-PVRepoRoot) 'bin/PasswordVault.Core.dll'
    if (-not (Test-Path -LiteralPath $dll)) {
        throw 'The security core is not built in this folder. Run: pwsh -NoProfile -File build/Build-Core.ps1'
    }
    $null = Import-PVCryptoCore -AppRoot (Get-PVRepoRoot)
}

function New-PVTestSecureString {
    <# Test-only: builds a SecureString from a literal test phrase. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text)
    $ss = [System.Security.SecureString]::new()
    foreach ($c in $Text.ToCharArray()) { $ss.AppendChar($c) }
    return $ss
}

function New-PVTestSecret {
    <# Test-only: builds a SecureBuffer from a literal test phrase. #>
    param([Parameter(Mandatory)][string] $Text)
    $ss = New-PVTestSecureString $Text
    try { return [PasswordVault.Core.SecureBuffer]::FromSecureString($ss) }
    finally { $ss.Dispose() }
}

function Get-PVPrivateField {
    <# Test-only: reads a private field by reflection (used to prove keys are wiped). #>
    param([Parameter(Mandatory)] $Object, [Parameter(Mandatory)][string] $Name)
    $flags = [System.Reflection.BindingFlags]'NonPublic, Instance'
    # Leading comma: return arrays as one object. PowerShell would otherwise unroll
    # them into a copy, and a test would inspect the copy instead of the real memory.
    return , $Object.GetType().GetField($Name, $flags).GetValue($Object)
}

Export-ModuleMember -Function Get-PVRepoRoot, Import-PVModuleUnderTest, Initialize-PVTestDependencies,
    Initialize-PVTestCrypto, New-PVTestSecureString, New-PVTestSecret, Get-PVPrivateField
