#Requires -Version 7.6
<#
.SYNOPSIS
    Data for the dashboard: totals, recent and favourite entries, backup and security status.
    Titles and usernames only. Never passwords, notes or protected fields.
#>
Set-StrictMode -Version Latest

function ConvertFrom-PVEventTime {
    param([string] $Text)
    $t = [DateTime]::MinValue
    if ([DateTime]::TryParse($Text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref] $t)) {
        return $t.ToUniversalTime()
    }
    return $null
}

function Get-PVUnlockHistory {
    <#
    .SYNOPSIS
        From the vault's security events: when the vault was unlocked before this session, and
        how many failed attempts happened between that and the current unlock.
    .PARAMETER Events  Rows newest first (EventType, Timestamp), as Get-PVSecurityEvents returns them.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Events = @())
    $seenCurrent = $false
    $failed = 0
    foreach ($e in $Events) {
        $type = [string]$e.EventType
        if (-not $seenCurrent) {
            if ($type -eq 'UnlockSuccess') { $seenCurrent = $true }
            continue
        }
        if ($type -eq 'UnlockFailure') { $failed++; continue }
        if ($type -in 'UnlockSuccess', 'VaultCreated', 'RestoreCompleted') {
            return [pscustomobject]@{ PreviousUnlockUtc = $(if ($type -eq 'UnlockSuccess') { ConvertFrom-PVEventTime $e.Timestamp } else { $null })
                                      FailedSincePrevious = $failed; Since = $type }
        }
    }
    return [pscustomobject]@{ PreviousUnlockUtc = $null; FailedSincePrevious = $failed; Since = $(if ($seenCurrent) { 'History' } else { 'None' }) }
}

function Test-PVTelemetryOptOut {
    <#
    .SYNOPSIS
        True when PowerShell's own start-up telemetry was turned off for this process. It is sent
        before any of our code runs, so the launcher (Run-Dev.cmd, later the EXE) must set it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    return [string]$env:POWERSHELL_TELEMETRY_OPTOUT -in '1', 'true', 'yes'
}

function Get-PVDashboardData {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [int] $Recent = 6, [int] $Favorites = 8)

    $stats = Get-PVVaultStatistics -Context $Context
    $recentItems = [System.Collections.Generic.List[object]]::new()
    foreach ($v in (Get-PVCredentialList -Context $Context -SortBy Modified -Descending)) {
        if ($v.Damaged) { continue }
        $recentItems.Add($v)
        if ($recentItems.Count -ge $Recent) { break }
    }
    $favAll = @(Get-PVCredentialList -Context $Context -FavoritesOnly)
    $favItems = @(if ($favAll.Count -gt $Favorites) { $favAll[0..($Favorites - 1)] } else { $favAll })

    # Password health decrypts every secret, so the dashboard reuses the last result until the
    # vault changes. Every write raises the encryption counter; a delete changes the count.
    $health = $null
    $key = '{0}/{1}' -f $Context.Session.EncryptionCounter, $Context.Index.Count
    $cache = if ($Context.PSObject.Properties.Name -contains 'HealthCache') { $Context.HealthCache } else { $null }
    if ($cache -and $cache['Key'] -eq $key) { $health = $cache['Value'] }
    else {
        try {
            $health = Get-PVPasswordHealth -Context $Context
            $Context | Add-Member -NotePropertyName HealthCache -NotePropertyValue @{ Key = $key; Value = $health } -Force
        }
        catch { }
    }

    $conn = Open-PVVaultDatabase -Path $Context.Path
    try { $events = @(Get-PVSecurityEvents -Connection $conn -Last 200) }
    finally { $conn.Dispose() }

    $lastBackup = $null
    try { $lastBackup = Get-PVLastBackupTime -Context $Context } catch { }

    $sec = if ($Context.PSObject.Properties.Name -contains 'SecuritySettings' -and $Context.SecuritySettings) { $Context.SecuritySettings } else { @{} }
    return [pscustomobject]@{
        Credentials  = $stats.Credentials
        FavoriteCount = $stats.Favorites
        Categories   = $stats.Categories
        Damaged      = $stats.Damaged
        NeedAttention = $(if ($health) { @($health.Items).Count } else { $null })
        Weak         = $(if ($health) { $health.Counts['Weak'] } else { $null })
        Reused       = $(if ($health) { $health.Counts['Duplicate'] } else { $null })
        Recent       = $recentItems.ToArray()
        Favorites    = $favItems
        LastBackupUtc = $lastBackup
        Unlock       = Get-PVUnlockHistory -Events $events
        TamperWarning = [bool]$Context.TamperWarning
        AutoLockMinutes = $sec['security.autoLockMinutes']
        ClipboardSeconds = $(if ($sec['security.clipboardEnabled']) { $sec['security.clipboardClearSeconds'] } else { 0 })
        CaptureProtection = [bool]$sec['security.screenCaptureProtection']
        TelemetryOptOut = Test-PVTelemetryOptOut
    }
}

function Get-PVSecurityStatusLines {
    <#
    .SYNOPSIS Plain-language status lines with a level (Ok, Warning, Danger), for the dashboard.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Data, [DateTime] $NowUtc = [DateTime]::UtcNow)
    $lines = [System.Collections.Generic.List[object]]::new()
    $add = { param($level, $text) $lines.Add([pscustomobject]@{ Level = $level; Text = $text }) }

    if ($Data.TamperWarning) { & $add 'Danger' "The vault's integrity record didn't match at unlock. Restore a backup if you didn't expect this." }
    if ($Data.Damaged -gt 0) { & $add 'Danger' "$($Data.Damaged) entr$(if ($Data.Damaged -eq 1) { 'y' } else { 'ies' }) failed the integrity check." }
    if (-not $Data.TamperWarning -and $Data.Damaged -eq 0) { & $add 'Ok' 'Integrity check passed at unlock.' }

    if ($null -eq $Data.LastBackupUtc) { & $add 'Warning' 'No backup yet. Make one on the Backup page and keep a copy off this PC.' }
    else {
        $days = [int][Math]::Floor(($NowUtc - $Data.LastBackupUtc).TotalDays)
        if ($days -gt 30) { & $add 'Warning' "Last backup $days days ago." }
        else { & $add 'Ok' ("Last backup {0}." -f $(if ($days -lt 1) { 'today' } elseif ($days -eq 1) { 'yesterday' } else { "$days days ago" })) }
    }

    $u = $Data.Unlock
    if ($u.FailedSincePrevious -gt 0) {
        & $add 'Warning' "$($u.FailedSincePrevious) failed unlock attempt$(if ($u.FailedSincePrevious -ne 1) { 's' }) since the vault was last opened."
    }
    if ($u.PreviousUnlockUtc) { & $add 'Ok' "Previously unlocked $($u.PreviousUnlockUtc.ToLocalTime().ToString('f'))." }

    if ($Data.PSObject.Properties.Name -contains 'TelemetryOptOut' -and -not $Data.TelemetryOptOut) {
        & $add 'Warning' 'PowerShell telemetry was not turned off when this session started, so PowerShell may have contacted Microsoft. Start Password Vault with Run-Dev.cmd.'
    }
    & $add 'Ok' "Locks after $($Data.AutoLockMinutes) minute$(if ($Data.AutoLockMinutes -ne 1) { 's' }) without activity, and when Windows locks."
    if ($Data.ClipboardSeconds -gt 0) { & $add 'Ok' "Copied values are cleared after $($Data.ClipboardSeconds) seconds." }
    else { & $add 'Ok' 'Copying to the clipboard is turned off.' }
    if ($Data.Weak -gt 0 -or $Data.Reused -gt 0) {
        & $add 'Warning' ("Password health: {0} weak, {1} reused." -f [int]$Data.Weak, [int]$Data.Reused)
    }
    return $lines.ToArray()   # unrolled: callers wrap in @()
}

Export-ModuleMember -Function Test-PVTelemetryOptOut, Get-PVDashboardData, Get-PVUnlockHistory, Get-PVSecurityStatusLines
