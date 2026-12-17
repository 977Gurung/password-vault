#Requires -Version 7.6
<#
.SYNOPSIS
    Vault lifecycle service: create, unlock (with throttling), lock, change master password.

.DESCRIPTION
    Rules (Phase 0 design, decision D1):
      - Secrets arrive only as [PasswordVault.Core.SecureBuffer] objects. Their ToString()
        reveals nothing, so PowerShell module logging can't capture them.
      - Keys never leave the VaultSession object.
      - Each multi-row change is one database transaction.

    Requires: DatabaseManager.psm1, VaultRepository.psm1 and the loaded security core.
#>
Set-StrictMode -Version Latest

$script:MaxThrottleSeconds = 300

function Get-PVThrottleDelaySeconds {
    <#
    .SYNOPSIS Delay required after N consecutive failures: none for the first 2, then 1, 2, 4 ... capped at 300 s.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][int] $FailedAttempts)
    if ($FailedAttempts -lt 3) { return 0 }
    $exp = [Math]::Min($FailedAttempts - 3, 16)
    return [int][Math]::Min([Math]::Pow(2, $exp), $script:MaxThrottleSeconds)
}

function Get-PVUnlockStatus {
    <#
    .SYNOPSIS Whether a vault exists, and how long the unlock throttle still blocks attempts.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [pscustomobject]@{ Exists = $false; FailedAttempts = 0; RetryAfterSeconds = 0; MaxFailedAttempts = 0 }
    }
    $conn = Open-PVVaultDatabase -Path $Path
    try {
        return Get-PVThrottleSnapshot -Connection $conn
    }
    finally { $conn.Dispose() }
}

function Get-PVThrottleSnapshot {
    param([Parameter(Mandatory)] $Connection)
    $state = Get-PVUnlockThrottleState -Connection $Connection
    $settings = Get-PVVaultSettings -Connection $Connection
    $max = if ($settings.ContainsKey('security.maxFailedAttempts')) { [int]$settings['security.maxFailedAttempts'] } else { 0 }

    $retry = 0
    if ($state.LastFailureUtc) {
        $until = $state.LastFailureUtc.AddSeconds((Get-PVThrottleDelaySeconds -FailedAttempts $state.FailedAttempts))
        $retry = [int][Math]::Ceiling(($until - [DateTime]::UtcNow).TotalSeconds)
        if ($retry -lt 0) { $retry = 0 }
    }
    return [pscustomobject]@{
        Exists            = $true
        FailedAttempts    = $state.FailedAttempts
        RetryAfterSeconds = $retry
        MaxFailedAttempts = $max
    }
}

function New-PVVaultContext {
    param([string] $Path, $Session, $Header, [bool] $TamperWarning)
    # The context holds no secrets of its own: the session object guards the keys.
    return [pscustomobject]@{
        PSTypeName    = 'PasswordVault.VaultContext'
        Path          = $Path
        Session       = $Session
        Header        = $Header
        TamperWarning = $TamperWarning
    }
}

function New-PVVault {
    <#
    .SYNOPSIS
        Creates a new vault file: schema, wrapped DEK, seeded security settings, manifest MAC
        and a VaultCreated event, all in one transaction. Returns an unlocked vault context.
        If anything fails, the partial file is deleted.

    .PARAMETER SecuritySettings
        Hashtable of security.* defaults to store in the vault (from SettingsService).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][PasswordVault.Core.SecureBuffer] $Password,
        [Parameter(Mandatory)][PasswordVault.Core.KdfParameters] $Kdf,
        [Parameter(Mandatory)][hashtable] $SecuritySettings
    )

    if (-not $PSCmdlet.ShouldProcess('vault', 'Create')) { return }
    New-PVVaultDatabase -Path $Path

    $creation = $null
    $conn = $null
    try {
        $creation = [PasswordVault.Core.VaultSession]::Create($Password, $Kdf)
        $header = $creation.Header
        $conn = Open-PVVaultDatabase -Path $Path

        Invoke-PVTransaction -Connection $conn -ScriptBlock {
            foreach ($name in $SecuritySettings.Keys) {
                Set-PVVaultSetting -Connection $conn -Name $name -Value $SecuritySettings[$name]
            }
            $in = Get-PVManifestInput -Connection $conn
            $header.ManifestMac = $creation.Session.ComputeManifestMac($in.Credentials, $in.Categories, $in.Settings, $header.EncryptionCounter)
            Save-PVVaultHeader -Connection $conn -Header $header
            Add-PVSecurityEvent -Connection $conn -EventType VaultCreated -Result Success
        }
        return New-PVVaultContext -Path $Path -Session $creation.Session -Header $header -TamperWarning $false
    }
    catch {
        if ($creation) { $creation.Session.Lock() }
        if ($conn) { $conn.Dispose(); $conn = $null }
        if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
        throw
    }
    finally {
        if ($conn) { $conn.Dispose() }
    }
}

function Unlock-PVVault {
    <#
    .SYNOPSIS
        Attempts to unlock the vault.

    .OUTPUTS
        [pscustomobject] with Status: one of
          Unlocked         - Context holds the unlocked session. TamperWarning is set if the manifest MAC failed.
          WrongPassword    - FailedAttempts and RetryAfterSeconds tell the UI what to show.
          Throttled        - an attempt was made too soon. Nothing was derived.
          TooManyAttempts  - the configured maximum was reached. The app should exit.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][PasswordVault.Core.SecureBuffer] $Password
    )

    $conn = Open-PVVaultDatabase -Path $Path
    try {
        $snap = Get-PVThrottleSnapshot -Connection $conn
        if ($snap.RetryAfterSeconds -gt 0) {
            return [pscustomobject]@{ Status = 'Throttled'; Context = $null; FailedAttempts = $snap.FailedAttempts; RetryAfterSeconds = $snap.RetryAfterSeconds }
        }

        $header = Get-PVVaultHeader -Connection $conn
        if ($null -eq $header) {
            throw [System.InvalidOperationException]::new('PV-VLT-001: The vault database has no vault header.')
        }

        $session = $null
        try {
            $session = [PasswordVault.Core.VaultSession]::Unlock($header, $Password)
        }
        catch [PasswordVault.Core.InvalidMasterPasswordException] {
            $failed = $snap.FailedAttempts + 1
            Invoke-PVTransaction -Connection $conn -ScriptBlock {
                Set-PVUnlockThrottleState -Connection $conn -FailedAttempts $failed -LastFailureUtc ([DateTime]::UtcNow)
                Add-PVSecurityEvent -Connection $conn -EventType UnlockFailure -Result Failure
            }
            $status = if ($snap.MaxFailedAttempts -gt 0 -and $failed -ge $snap.MaxFailedAttempts) { 'TooManyAttempts' } else { 'WrongPassword' }
            return [pscustomobject]@{
                Status            = $status
                Context           = $null
                FailedAttempts    = $failed
                RetryAfterSeconds = (Get-PVThrottleDelaySeconds -FailedAttempts $failed)
            }
        }

        try {
            $in = Get-PVManifestInput -Connection $conn
            $manifestOk = $session.VerifyManifestMac($header.ManifestMac, $in.Credentials, $in.Categories, $in.Settings, $header.EncryptionCounter)
            Invoke-PVTransaction -Connection $conn -ScriptBlock {
                Set-PVUnlockThrottleState -Connection $conn -FailedAttempts 0 -LastFailureUtc $null
                Add-PVSecurityEvent -Connection $conn -EventType UnlockSuccess -Result Success
                if (-not $manifestOk) {
                    Add-PVSecurityEvent -Connection $conn -EventType TamperDetected -Result Warning -Details 'ManifestMac'
                }
            }
        }
        catch {
            $session.Lock()
            throw
        }

        return [pscustomobject]@{
            Status            = 'Unlocked'
            Context           = (New-PVVaultContext -Path $Path -Session $session -Header $header -TamperWarning (-not $manifestOk))
            FailedAttempts    = 0
            RetryAfterSeconds = 0
        }
    }
    finally { $conn.Dispose() }
}

function Lock-PVVault {
    <#
    .SYNOPSIS Wipes the session keys and records the lock. Safe to call more than once.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()] $Context,
        [ValidateSet('Lock', 'AutoLock')][string] $Reason = 'Lock'
    )
    if ($null -eq $Context -or $null -eq $Context.Session -or -not $Context.Session.IsUnlocked) { return }
    $Context.Session.Lock()
    try {
        $conn = Open-PVVaultDatabase -Path $Context.Path
        try { Add-PVSecurityEvent -Connection $conn -EventType $Reason -Result Success }
        finally { $conn.Dispose() }
    }
    catch {
        # The keys are already wiped. Failing to record the event mustn't keep the vault open.
    }
}

function Set-PVMasterPassword {
    <#
    .SYNOPSIS
        Changes the master password: re-checks the current one, re-wraps the DEK under the new
        one (with fresh salt and, optionally, new KDF settings) and stores the new header in one
        transaction. Credential records are untouched.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] $Context,
        [Parameter(Mandatory)][PasswordVault.Core.SecureBuffer] $CurrentPassword,
        [Parameter(Mandatory)][PasswordVault.Core.SecureBuffer] $NewPassword,
        [PasswordVault.Core.KdfParameters] $Kdf
    )

    if (-not $PSCmdlet.ShouldProcess('vault', 'Change master password')) { return }
    $conn = Open-PVVaultDatabase -Path $Context.Path
    try {
        $current = Get-PVVaultHeader -Connection $conn
        if (-not $Kdf) { $Kdf = [PasswordVault.Core.KdfParameters]::FromJson($current.KdfParametersJson, $current.KdfAlgorithm) }

        $updated = $Context.Session.ChangePassword($current, $CurrentPassword, $NewPassword, $Kdf)
        Invoke-PVTransaction -Connection $conn -ScriptBlock {
            Save-PVVaultHeader -Connection $conn -Header $updated
            Add-PVSecurityEvent -Connection $conn -EventType PasswordChanged -Result Success
        }
        $Context.Header = $updated
    }
    finally { $conn.Dispose() }
}

Export-ModuleMember -Function Get-PVThrottleDelaySeconds, Get-PVUnlockStatus, New-PVVault, Unlock-PVVault,
    Lock-PVVault, Set-PVMasterPassword
