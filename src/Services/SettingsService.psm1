#Requires -Version 7.6
<#
.SYNOPSIS
    Application settings: validated defaults plus per-user overrides.

.DESCRIPTION
    Two scopes:
      User         ui.*, logging.*   - stored in <DataRoot>\settings.json, editable by the user.
      VaultDefault security.*        - defaults only. From Phase 2 they are copied into the
                                       vault database, where the manifest MAC protects them.
    security.* keys in settings.json are rejected. Editing a plain JSON file must never be a
    way to weaken auto-lock or clipboard clearing.

    Settings never contain secrets (spec rule 10).
#>
Set-StrictMode -Version Latest

$script:Pages = @('Dashboard', 'AllCredentials', 'Favorites', 'Categories', 'Generator', 'Health', 'Backup', 'Settings')

$script:SettingSchema = [ordered]@{
    'ui.theme'                         = @{ Scope = 'User';         Type = 'string'; Allowed = @('Light', 'Dark') }
    'ui.windowWidth'                   = @{ Scope = 'User';         Type = 'int';    Min = 900; Max = 7680 }
    'ui.windowHeight'                  = @{ Scope = 'User';         Type = 'int';    Min = 600; Max = 4320 }
    'ui.startPage'                     = @{ Scope = 'User';         Type = 'string'; Allowed = $script:Pages }
    'logging.level'                    = @{ Scope = 'User';         Type = 'string'; Allowed = @('Debug', 'Information', 'Warning', 'Error') }
    'logging.retentionDays'            = @{ Scope = 'User';         Type = 'int';    Min = 1;   Max = 90 }
    'security.autoLockMinutes'         = @{ Scope = 'VaultDefault'; Type = 'int';    Min = 1;   Max = 1440 }
    'security.clipboardClearSeconds'   = @{ Scope = 'VaultDefault'; Type = 'int';    Min = 5;   Max = 300 }
    'security.clipboardEnabled'        = @{ Scope = 'VaultDefault'; Type = 'bool' }
    'security.lockOnMinimize'          = @{ Scope = 'VaultDefault'; Type = 'bool' }
    'security.maxFailedAttempts'       = @{ Scope = 'VaultDefault'; Type = 'int';    Min = 0;   Max = 100 }
    'security.screenCaptureProtection' = @{ Scope = 'VaultDefault'; Type = 'bool' }
}

$script:SettingsFileVersion = 1

function ConvertTo-PVFlatSettings {
    <# Flattens a nested hashtable ({ui:{theme:..}}) to dotted keys (ui.theme). #>
    param([hashtable] $Nested, [string] $Prefix = '')

    $flat = [ordered]@{}
    foreach ($key in $Nested.Keys) {
        $name = if ($Prefix) { "$Prefix.$key" } else { [string]$key }
        $value = $Nested[$key]
        if ($value -is [System.Collections.IDictionary]) {
            $inner = ConvertTo-PVFlatSettings -Nested ([hashtable]$value) -Prefix $name
            foreach ($innerKey in $inner.Keys) { $flat[$innerKey] = $inner[$innerKey] }
        }
        else {
            $flat[$name] = $value
        }
    }
    return $flat
}

function Test-PVSettingValue {
    <#
    .SYNOPSIS Validates a value against the schema. Returns the normalised value, or throws.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Name,
        [AllowNull()] $Value
    )

    if (-not $script:SettingSchema.Contains($Name)) {
        throw [System.ArgumentException]::new('PV-SET-001: Unknown setting.')
    }
    $rule = $script:SettingSchema[$Name]

    switch ($rule.Type) {
        'string' {
            if ($Value -isnot [string]) { throw [System.ArgumentException]::new('PV-SET-002: Setting has the wrong type.') }
            $match = $rule.Allowed | Where-Object { $_ -ceq $Value }
            if (-not $match) { throw [System.ArgumentException]::new('PV-SET-003: Setting value is not allowed.') }
            return [string]$Value
        }
        'int' {
            if (-not ($Value -is [int] -or $Value -is [long])) { throw [System.ArgumentException]::new('PV-SET-002: Setting has the wrong type.') }
            if ($Value -lt $rule.Min -or $Value -gt $rule.Max) { throw [System.ArgumentException]::new('PV-SET-004: Setting value is out of range.') }
            return [int]$Value
        }
        'bool' {
            if ($Value -isnot [bool]) { throw [System.ArgumentException]::new('PV-SET-002: Setting has the wrong type.') }
            return [bool]$Value
        }
    }
}

function Import-PVSettings {
    <#
    .SYNOPSIS
        Loads defaults, validates them strictly, then applies valid user-scope overrides.

    .OUTPUTS
        [pscustomobject] with:
          Values  - ordered dictionary of every setting (dotted names)
          Issues  - list of { Setting; Issue } codes for overrides that were ignored
          UserPath
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $DefaultsPath,
        [Parameter(Mandatory)][string] $UserPath
    )

    # Defaults ship with the app. Any problem with them is a build defect, so it is fatal.
    $defaults = ConvertTo-PVFlatSettings -Nested (Get-Content -LiteralPath $DefaultsPath -Raw | ConvertFrom-Json -AsHashtable)
    $values = [ordered]@{}
    foreach ($name in $script:SettingSchema.Keys) {
        if (-not $defaults.Contains($name)) {
            throw "PV-SET-010: Default settings are missing '$name'."
        }
        $values[$name] = Test-PVSettingValue -Name $name -Value $defaults[$name]
    }

    $issues = [System.Collections.Generic.List[object]]::new()

    if (Test-Path -LiteralPath $UserPath -PathType Leaf) {
        $userFlat = $null
        try {
            $userFlat = ConvertTo-PVFlatSettings -Nested (Get-Content -LiteralPath $UserPath -Raw | ConvertFrom-Json -AsHashtable -ErrorAction Stop)
        }
        catch {
            $issues.Add([pscustomobject]@{ Setting = 'file'; Issue = 'Unreadable' })
        }

        if ($null -ne $userFlat) {
            foreach ($name in $userFlat.Keys) {
                if ($name -eq 'schemaVersion') { continue }
                if (-not $script:SettingSchema.Contains($name)) {
                    $issues.Add([pscustomobject]@{ Setting = 'unknown'; Issue = 'UnknownSetting' })
                    continue
                }
                if ($script:SettingSchema[$name].Scope -ne 'User') {
                    $issues.Add([pscustomobject]@{ Setting = $name; Issue = 'NotUserEditable' })
                    continue
                }
                try {
                    $values[$name] = Test-PVSettingValue -Name $name -Value $userFlat[$name]
                }
                catch {
                    $issues.Add([pscustomobject]@{ Setting = $name; Issue = 'InvalidValue' })
                }
            }
        }
    }

    return [pscustomobject]@{
        Values   = $values
        Issues   = $issues.ToArray()
        UserPath = $UserPath
    }
}

function Get-PVSetting {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscustomobject] $Settings,
        [Parameter(Mandatory)][string] $Name
    )
    if (-not $Settings.Values.Contains($Name)) {
        throw [System.ArgumentException]::new('PV-SET-001: Unknown setting.')
    }
    return $Settings.Values[$Name]
}

function Set-PVSetting {
    <#
    .SYNOPSIS Changes a user-scope setting in memory after validation. Use Save-PVUserSettings to persist.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscustomobject] $Settings,
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][AllowNull()] $Value
    )
    if (-not $script:SettingSchema.Contains($Name)) {
        throw [System.ArgumentException]::new('PV-SET-001: Unknown setting.')
    }
    if ($script:SettingSchema[$Name].Scope -ne 'User') {
        throw [System.InvalidOperationException]::new('PV-SET-005: This setting is stored in the vault, not in settings.json.')
    }
    $Settings.Values[$Name] = Test-PVSettingValue -Name $Name -Value $Value
}

function Save-PVUserSettings {
    <#
    .SYNOPSIS
        Writes user-scope settings to settings.json atomically:
        write a temporary file in the same folder, flush it, then replace.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscustomobject] $Settings
    )

    $nested = [ordered]@{ schemaVersion = $script:SettingsFileVersion }
    foreach ($name in $script:SettingSchema.Keys) {
        if ($script:SettingSchema[$name].Scope -ne 'User') { continue }
        $section, $leaf = $name.Split('.', 2)
        if (-not $nested.Contains($section)) { $nested[$section] = [ordered]@{} }
        $nested[$section][$leaf] = $Settings.Values[$name]
    }
    $json = $nested | ConvertTo-Json -Depth 4

    $target = $Settings.UserPath
    $dir = Split-Path -Parent $target
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $dir -Force
    }
    $temp = Join-Path $dir ('.settings.{0}.tmp' -f [guid]::NewGuid().ToString('N'))

    try {
        $stream = [System.IO.FileStream]::new($temp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($json)
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        }
        finally {
            $stream.Dispose()
        }

        if (Test-Path -LiteralPath $target -PathType Leaf) {
            # [NullString]::Value: PowerShell would turn $null into '' for a .NET string parameter.
            [System.IO.File]::Replace($temp, $target, [NullString]::Value)
        }
        else {
            [System.IO.File]::Move($temp, $target)
        }
    }
    finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force }
    }
}

function Get-PVSettingNames {
    [CmdletBinding()]
    param([ValidateSet('User', 'VaultDefault', 'All')][string] $Scope = 'All')
    foreach ($name in $script:SettingSchema.Keys) {
        if ($Scope -eq 'All' -or $script:SettingSchema[$name].Scope -eq $Scope) { $name }
    }
}

function Get-PVPageKeys {
    [CmdletBinding()]
    param()
    return $script:Pages
}

Export-ModuleMember -Function Import-PVSettings, Get-PVSetting, Set-PVSetting, Save-PVUserSettings,
    Test-PVSettingValue, Get-PVSettingNames, Get-PVPageKeys
