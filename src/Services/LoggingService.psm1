#Requires -Version 7.6
<#
.SYNOPSIS
    Structured, allow-list based application logging (JSON Lines).

.DESCRIPTION
    Security rules (SecurityDesign "Logging rules"):
      - Only known event codes, known field names and "safe" values are written.
      - A safe value is a number, a boolean, or a short code string matching
        ^[A-Za-z0-9_.\-]{1,64}$. Free text is never written.
      - Rejected fields are dropped. Their values are never echoed anywhere,
        including in error messages.
      - Exceptions are logged by type and HResult only, never by message text.
#>
Set-StrictMode -Version Latest

$script:LogState = @{
    Initialized   = $false
    Directory     = $null
    MinimumLevel  = 1
    RetentionDays = 7
    Lock          = [object]::new()
}

$script:Levels = @{ Debug = 0; Information = 1; Warning = 2; Error = 3 }

$script:EventCodes = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'AppStart', 'AppExit', 'SelfTestCompleted',
    'ShellLoaded', 'NavigationChanged', 'ThemeChanged',
    'SettingsLoaded', 'SettingsSaved', 'SettingsIssue',
    'DependencyLoaded', 'DependencyError',
    'DatabaseCreated', 'DatabaseOpened', 'DatabaseMigrated', 'DatabaseIntegrityChecked', 'DatabaseError',
    'UnhandledException', 'LogFieldRejected', 'SecondInstanceBlocked',
    'CryptoInitialized', 'VaultCreated', 'VaultUnlocked', 'VaultUnlockFailed', 'VaultLocked',
    'VaultTamperWarning', 'MasterPasswordChanged', 'BackupCreated', 'BackupVerified', 'RestoreCompleted', 'RestoreFailed'
), [System.StringComparer]::Ordinal)

$script:FieldNames = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'Count', 'DurationMs', 'SchemaVersion', 'FromVersion', 'ToVersion',
    'ErrorCode', 'ExceptionType', 'HResult', 'Setting', 'Issue', 'Page', 'Theme',
    'Check', 'Rid', 'Component', 'Version', 'Mode', 'Status', 'MemoryKiB', 'Iterations', 'FailedAttempts',
    'Function', 'Script', 'Line', 'InnerType'
), [System.StringComparer]::Ordinal)

$script:SafeCodePattern = '^[A-Za-z0-9_.\-]{1,64}$'

function Test-PVSafeLogValue {
    [OutputType([bool])]
    param($Value)

    if ($null -eq $Value) { return $false }
    if ($Value -is [bool] -or $Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) {
        return $true
    }
    if ($Value -is [string]) {
        return [regex]::IsMatch($Value, $script:SafeCodePattern)
    }
    return $false
}

function Initialize-PVLog {
    <#
    .SYNOPSIS Sets the log folder, level and retention, and deletes expired log files.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Directory,
        [ValidateSet('Debug', 'Information', 'Warning', 'Error')][string] $Level = 'Information',
        [ValidateRange(1, 90)][int] $RetentionDays = 7
    )

    if (-not (Test-Path -LiteralPath $Directory -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $Directory -Force
    }

    $script:LogState.Directory     = $Directory
    $script:LogState.MinimumLevel  = $script:Levels[$Level]
    $script:LogState.RetentionDays = $RetentionDays
    $script:LogState.Initialized   = $true

    Remove-PVExpiredLog
}

function Remove-PVExpiredLog {
    [CmdletBinding()]
    param()

    if (-not $script:LogState.Initialized) { return }
    $cutoff = [DateTime]::UtcNow.Date.AddDays(-$script:LogState.RetentionDays)

    foreach ($file in Get-ChildItem -LiteralPath $script:LogState.Directory -Filter 'vault-*.jsonl' -File) {
        if ($file.BaseName -match '^vault-(\d{8})$') {
            $stamp = [DateTime]::MinValue
            $ok = [DateTime]::TryParseExact($Matches[1], 'yyyyMMdd',
                [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref] $stamp)
            if ($ok -and $stamp -lt $cutoff) {
                Remove-Item -LiteralPath $file.FullName -Force
            }
        }
    }
}

function Get-PVLogFilePath {
    [OutputType([string])]
    param()
    $name = 'vault-{0}.jsonl' -f [DateTime]::UtcNow.ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture)
    return Join-Path $script:LogState.Directory $name
}

function Write-PVLog {
    <#
    .SYNOPSIS Writes one structured log entry. Unsafe fields are dropped, never written.
    .EXAMPLE  Write-PVLog -EventCode DatabaseOpened -Module Data -Fields @{ SchemaVersion = 1 }
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $EventCode,
        [Parameter(Mandatory)][string] $Module,
        [ValidateSet('Debug', 'Information', 'Warning', 'Error')][string] $Level = 'Information',
        [ValidateSet('Success', 'Failure', 'Warning', 'None')][string] $Result = 'None',
        [hashtable] $Fields = @{}
    )

    if (-not $script:LogState.Initialized) { return }
    if ($script:Levels[$Level] -lt $script:LogState.MinimumLevel) { return }

    if (-not $script:EventCodes.Contains($EventCode)) {
        throw [System.ArgumentException]::new('PV-LOG-001: Unknown log event code.')
    }
    if (-not [regex]::IsMatch($Module, $script:SafeCodePattern)) {
        throw [System.ArgumentException]::new('PV-LOG-002: Invalid log module name.')
    }

    $clean = [ordered]@{}
    $rejected = 0
    foreach ($key in ($Fields.Keys | Sort-Object)) {
        if ($key -is [string] -and $script:FieldNames.Contains($key) -and (Test-PVSafeLogValue $Fields[$key])) {
            $clean[$key] = $Fields[$key]
        }
        else {
            $rejected++
        }
    }

    $entry = [ordered]@{
        ts     = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        level  = $Level
        event  = $EventCode
        module = $Module
        result = $Result
        pid    = $PID
        fields = $clean
    }
    Add-PVLogLine -Line ($entry | ConvertTo-Json -Compress -Depth 3)

    if ($rejected -gt 0) {
        $notice = [ordered]@{
            ts     = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
            level  = 'Warning'
            event  = 'LogFieldRejected'
            module = 'Logging'
            result = 'Warning'
            pid    = $PID
            fields = [ordered]@{ Count = $rejected }
        }
        Add-PVLogLine -Line ($notice | ConvertTo-Json -Compress -Depth 3)
    }
}

function Add-PVLogLine {
    param([Parameter(Mandatory)][string] $Line)

    $utf8 = [System.Text.UTF8Encoding]::new($false)
    [System.Threading.Monitor]::Enter($script:LogState.Lock)
    try {
        [System.IO.File]::AppendAllText((Get-PVLogFilePath), $Line + "`n", $utf8)
    }
    finally {
        [System.Threading.Monitor]::Exit($script:LogState.Lock)
    }
}

function ConvertTo-PVSafeCode {
    <#
    .SYNOPSIS Reduces an arbitrary identifier (e.g. a .NET type name) to a safe log code.
    #>
    [OutputType([string])]
    param([string] $Text)

    if ([string]::IsNullOrEmpty($Text)) { return 'Unknown' }
    $safe = [regex]::Replace($Text, '[^A-Za-z0-9_.\-]', '_')
    if ($safe.Length -gt 64) { $safe = $safe.Substring($safe.Length - 64) }
    return $safe
}

function Write-PVLogException {
    <#
    .SYNOPSIS Logs an exception by type, HResult and an optional error code. Never by message.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $EventCode,
        [Parameter(Mandatory)][string] $Module,
        [Parameter(Mandatory)][System.Exception] $Exception,
        [System.Management.Automation.ErrorRecord] $ErrorRecord
    )

    $fields = @{
        ExceptionType = ConvertTo-PVSafeCode $Exception.GetType().FullName
        HResult       = $Exception.HResult
    }

    # The innermost exception is usually the real cause (PowerShell wraps .NET errors).
    $inner = $Exception
    while ($null -ne $inner.InnerException) { $inner = $inner.InnerException }
    if ($inner -ne $Exception) { $fields['InnerType'] = ConvertTo-PVSafeCode $inner.GetType().FullName }

    # Where it happened: function, file name (no folder) and line from the script stack.
    # This is code location only, never data.
    if ($ErrorRecord -and $ErrorRecord.ScriptStackTrace) {
        $top = ($ErrorRecord.ScriptStackTrace -split "`n")[0]
        if ($top -match '^at (?<fn>[^,]+), (?<path>.*?): line (?<line>\d+)') {
            $fields['Function'] = ConvertTo-PVSafeCode $Matches['fn']
            $fields['Script']   = ConvertTo-PVSafeCode ([System.IO.Path]::GetFileName($Matches['path']))
            $fields['Line']     = [int]$Matches['line']
        }
    }
    # Our own errors start with a code such as 'PV-DB-004:'. Log the code only. PowerShell
    # wraps .NET errors ("Exception calling ..."), so look through the inner exceptions too.
    $e = $Exception
    while ($null -ne $e) {
        if ($e.Message -match '^(PV-[A-Z]+-\d{3}):') { $fields['ErrorCode'] = $Matches[1]; break }
        $e = $e.InnerException
    }
    Write-PVLog -EventCode $EventCode -Module $Module -Level Error -Result Failure -Fields $fields
}

Export-ModuleMember -Function Initialize-PVLog, Write-PVLog, Write-PVLogException, Remove-PVExpiredLog, ConvertTo-PVSafeCode
