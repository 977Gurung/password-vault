#Requires -Version 7.6
<#
.SYNOPSIS
    Encrypted backup and validated restore (spec 4.6, design "Backup container (.pvbak v1)").

.DESCRIPTION
    Backup:  full integrity check, then a logical export of the vault (metadata and rows that are
             already ciphertext under the vault key) sealed in a .pvbak container by the security
             core. Written to a temporary file, flushed, then renamed, so a backup file is either
             complete or absent.
    Restore: the container is authenticated chunk by chunk, every category and credential is
             test-decrypted, and the manifest MAC is checked. Only then is a new vault written
             next to the current one, checked again, and swapped in with an atomic file replace.
             The previous vault is kept as vault.pvdb.prev. A bad backup never touches the
             existing vault.

    The payload contains no plaintext secrets, so it is handled as ordinary JSON here.
#>
Set-StrictMode -Version Latest

$script:PayloadFormat = 1
$script:LastBackupSetting = 'vault.lastBackupUtc'

function ConvertTo-PVB64 { param([byte[]] $Bytes) if ($null -eq $Bytes) { return $null } return [Convert]::ToBase64String($Bytes) }
function ConvertFrom-PVB64 {
    param($Text)
    if ($null -eq $Text) { return $null }
    try { return , [Convert]::FromBase64String([string]$Text) }
    catch { throw [System.IO.InvalidDataException]::new('PV-BAK-006: The backup contents are not valid.') }
}

function Get-PVDefaultBackupFolder {
    <# .SYNOPSIS The default backup folder: "backups" next to the vault file. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $VaultPath)
    return Join-Path (Split-Path -Parent $VaultPath) 'backups'
}

function New-PVBackupFileName {
    param([DateTime] $UtcNow = [DateTime]::UtcNow)
    return 'PasswordVault-{0}.pvbak' -f $UtcNow.ToLocalTime().ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)
}

function Export-PVVaultPayload {
    <# .SYNOPSIS Logical export of the vault as UTF-8 JSON bytes (ciphertext rows and metadata only). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $conn = Open-PVVaultDatabase -Path $Context.Path
    try {
        $health = Test-PVVaultDatabaseIntegrity -Connection $conn -Full
        if (-not $health.IsHealthy) {
            throw [System.InvalidOperationException]::new('PV-BAK-005: The vault failed its integrity check, so no backup was made. Restore an earlier backup instead.')
        }
        $header = Get-PVVaultHeader -Connection $conn
        $settings = Get-PVVaultSettings -Connection $conn
        $cats = [System.Collections.Generic.List[object]]::new()
        foreach ($r in (Get-PVCategoryRows -Connection $conn)) {
            $cats.Add([ordered]@{ id = ConvertTo-PVB64 $r.Id; order = $r.SortOrder; n = ConvertTo-PVB64 $r.Blob.Nonce; c = ConvertTo-PVB64 $r.Blob.Ciphertext; t = ConvertTo-PVB64 $r.Blob.Tag })
        }
        $creds = [System.Collections.Generic.List[object]]::new()
        foreach ($r in (Get-PVCredentialRows -Connection $conn)) {
            $creds.Add([ordered]@{
                id = ConvertTo-PVB64 $r.Id; cat = ConvertTo-PVB64 $r.CategoryId; fv = $r.FormatVersion
                sn = ConvertTo-PVB64 $r.SummaryBlob.Nonce; sc = ConvertTo-PVB64 $r.SummaryBlob.Ciphertext; st = ConvertTo-PVB64 $r.SummaryBlob.Tag
                pn = ConvertTo-PVB64 $r.PrivateBlob.Nonce; pc = ConvertTo-PVB64 $r.PrivateBlob.Ciphertext; pt = ConvertTo-PVB64 $r.PrivateBlob.Tag
            })
        }
    }
    finally { $conn.Dispose() }

    if ($header.EncryptionCounter -ne $Context.Session.EncryptionCounter) {
        throw [System.InvalidOperationException]::new('PV-BAK-007: The vault changed while the backup was being made. Try again.')
    }
    $doc = [ordered]@{
        format      = $script:PayloadFormat
        vaultId     = ConvertTo-PVB64 $header.VaultId
        counter     = $header.EncryptionCounter
        manifestMac = ConvertTo-PVB64 $header.ManifestMac
        createdUtc  = $header.CreatedUtc.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        settings    = $settings
        categories  = $cats.ToArray()
        credentials = $creds.ToArray()
    }
    return , [Text.Encoding]::UTF8.GetBytes(($doc | ConvertTo-Json -Depth 5 -Compress))
}

function Write-PVFileAtomic {
    <# .SYNOPSIS Writes bytes to Path through a temporary file in the same folder, flushed to disk, then renamed. #>
    param([Parameter(Mandatory)][string] $Path, [Parameter(Mandatory)][byte[]] $Bytes)
    $tmp = '{0}.{1}.tmp' -f $Path, [guid]::NewGuid().ToString('N').Substring(0, 8)
    try {
        $fs = [System.IO.FileStream]::new($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 81920, [System.IO.FileOptions]::WriteThrough)
        try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush($true) }
        finally { $fs.Dispose() }
        [System.IO.File]::Move($tmp, $Path, $false)
    }
    catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function New-PVBackup {
    <#
    .SYNOPSIS Creates an encrypted backup file. Returns @{ Path; Bytes; CreatedUtc }.
    .PARAMETER Destination  A folder (a timestamped name is used) or a full .pvbak file path. Never overwrites.
    .PARAMETER BackupPassword  The master password (re-checked) or a separate backup password.
    .PARAMETER UsesMasterPassword  When set, BackupPassword must be the current master password.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] $Context,
        [Parameter(Mandatory)][string] $Destination,
        [Parameter(Mandatory)][PasswordVault.Core.SecureBuffer] $BackupPassword,
        [switch] $UsesMasterPassword
    )
    if ($null -eq $Context.Session -or -not $Context.Session.IsUnlocked) { throw [System.InvalidOperationException]::new('PV-CRY-003: The vault is locked.') }

    # Check the password first, so a wrong one is always reported as such.
    $conn = Open-PVVaultDatabase -Path $Context.Path
    try { $header = Get-PVVaultHeader -Connection $conn }
    finally { $conn.Dispose() }
    if ($UsesMasterPassword -and -not $Context.Session.CheckMasterPassword($header, $BackupPassword)) {
        throw [PasswordVault.Core.InvalidMasterPasswordException]::new()
    }

    if ($Destination.EndsWith('.pvbak', [StringComparison]::OrdinalIgnoreCase)) {
        # A name the user chose: never overwrite it.
        $path = $Destination
        if (Test-Path -LiteralPath $path) { throw [System.IO.IOException]::new('PV-BAK-008: A file with that name already exists. Choose another name.') }
    }
    else {
        # Timestamped name in a folder: two backups in the same second get -2, -3, ...
        $name = New-PVBackupFileName
        $path = Join-Path $Destination $name
        for ($n = 2; Test-Path -LiteralPath $path; $n++) {
            $path = Join-Path $Destination ($name -replace '\.pvbak$', "-$n.pvbak")
        }
    }
    $folder = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $folder -Force
        if ($IsWindows) { try { Set-PVOwnerOnlyAcl -Path $folder } catch { } }
    }

    $payload = Export-PVVaultPayload -Context $Context
    $kdf = [PasswordVault.Core.KdfParameters]::FromJson($header.KdfParametersJson, $header.KdfAlgorithm)
    $bytes = $Context.Session.ExportBackup($payload, $BackupPassword, $kdf)
    if (-not $PSCmdlet.ShouldProcess('backup file', 'Create')) { return }
    Write-PVFileAtomic -Path $path -Bytes $bytes

    $info = [PasswordVault.Core.BackupContainer]::ReadInfo($bytes)
    Invoke-PVVaultWrite -Context $Context -Write {
        param($c)
        Set-PVVaultSetting -Connection $c -Name $script:LastBackupSetting -Value $info.CreatedUtc.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        Add-PVSecurityEvent -Connection $c -EventType BackupCreated -Result Success
    }
    return [pscustomobject]@{ Path = $path; Bytes = $bytes.Length; CreatedUtc = $info.CreatedUtc }
}

function Get-PVLastBackupTime {
    <# .SYNOPSIS UTC time of the last backup made from this vault, or $null. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $conn = Open-PVVaultDatabase -Path $Context.Path
    try { $s = Get-PVVaultSettings -Connection $conn }
    finally { $conn.Dispose() }
    if (-not $s.ContainsKey($script:LastBackupSetting)) { return $null }
    $t = [DateTime]::MinValue
    if ([DateTime]::TryParse($s[$script:LastBackupSetting], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref] $t)) { return $t.ToUniversalTime() }
    return $null
}

function Get-PVBackupList {
    <# .SYNOPSIS Backups in a folder, newest first, with header facts (no password needed). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Folder, [byte[]] $VaultId)
    # Returns items to the pipeline (callers wrap in @()): never a nested array.
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return }
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($f in Get-ChildItem -LiteralPath $Folder -Filter '*.pvbak' -File) {
        $item = [pscustomobject]@{ Path = $f.FullName; Name = $f.Name; SizeKiB = [Math]::Ceiling($f.Length / 1KB); CreatedUtc = $f.LastWriteTimeUtc
                                   Created = $f.LastWriteTime.ToString('g'); Valid = $false; SameVault = $false; Note = '' }
        try {
            if ($f.Length -gt [PasswordVault.Core.BackupContainer]::MaxFileBytes) { throw [System.IO.InvalidDataException]::new() }
            $info = [PasswordVault.Core.BackupContainer]::ReadInfo([System.IO.File]::ReadAllBytes($f.FullName))
            $item.Valid = $true
            $item.CreatedUtc = $info.CreatedUtc
            $item.Created = $info.CreatedUtc.ToLocalTime().ToString('g')
            $item.SameVault = $null -ne $VaultId -and $info.VaultIdHex -eq [Convert]::ToHexString($VaultId)
            $item.Note = if ($item.SameVault) { 'This vault' } else { 'Another vault' }
        }
        catch { $item.Note = 'Not readable' }
        $list.Add($item)
    }
    $list | Sort-Object -Property CreatedUtc -Descending
}

function Read-PVBackupPayload {
    <# Parses and checks the payload shape. Returns typed rows. #>
    param([Parameter(Mandatory)][PasswordVault.Core.OpenedBackup] $Opened)
    try { $doc = [Text.Encoding]::UTF8.GetString($Opened.Payload) | ConvertFrom-Json -AsHashtable -Depth 6 -DateKind String }
    catch { throw [System.IO.InvalidDataException]::new('PV-BAK-006: The backup contents are not valid.') }
    if ($doc -isnot [hashtable] -or $doc['format'] -ne $script:PayloadFormat) { throw [System.IO.InvalidDataException]::new('PV-BAK-006: The backup contents are not valid.') }
    $vaultId = ConvertFrom-PVB64 $doc['vaultId']
    if ([Convert]::ToHexString($vaultId) -ne $Opened.Info.VaultIdHex -or [long]$doc['counter'] -ne $Opened.Info.EncryptionCounter) {
        throw [System.IO.InvalidDataException]::new('PV-BAK-006: The backup contents are not valid.')
    }
    $cats = @(foreach ($c in @($doc['categories'])) {
        if ($null -eq $c) { continue }
        [pscustomobject]@{ Id = ConvertFrom-PVB64 $c['id']; SortOrder = [int]$c['order']
                           Blob = [PasswordVault.Core.EncryptedBlob]::new((ConvertFrom-PVB64 $c['n']), (ConvertFrom-PVB64 $c['c']), (ConvertFrom-PVB64 $c['t'])) }
    })
    $creds = @(foreach ($c in @($doc['credentials'])) {
        if ($null -eq $c) { continue }
        [pscustomobject]@{
            Id = ConvertFrom-PVB64 $c['id']; CategoryId = ConvertFrom-PVB64 $c['cat']; FormatVersion = [int]$c['fv']
            SummaryBlob = [PasswordVault.Core.EncryptedBlob]::new((ConvertFrom-PVB64 $c['sn']), (ConvertFrom-PVB64 $c['sc']), (ConvertFrom-PVB64 $c['st']))
            PrivateBlob = [PasswordVault.Core.EncryptedBlob]::new((ConvertFrom-PVB64 $c['pn']), (ConvertFrom-PVB64 $c['pc']), (ConvertFrom-PVB64 $c['pt']))
        }
    })
    $settings = @{}
    if ($doc['settings'] -is [hashtable]) { foreach ($k in $doc['settings'].Keys) { $settings[[string]$k] = [string]$doc['settings'][$k] } }
    return [pscustomobject]@{
        ManifestMac = ConvertFrom-PVB64 $doc['manifestMac']
        Settings    = $settings
        Categories  = $cats
        Credentials = $creds
    }
}

function Test-PVBackupRecords {
    <# Test-decrypts every record with the backed-up key. Throws PV-BAK-009 on the first failure. Returns counts. #>
    param([Parameter(Mandatory)][PasswordVault.Core.VaultSession] $Session, [Parameter(Mandatory)] $Payload)
    try {
        foreach ($c in $Payload.Categories) { $null = $Session.DecryptCategory($c.Id, $c.Blob) }
        foreach ($c in $Payload.Credentials) {
            $null = $Session.DecryptSummary($c.Id, $c.FormatVersion, $c.SummaryBlob)
            $secret = $Session.DecryptSecret($c.Id, $c.FormatVersion, $c.PrivateBlob)
            $secret.Dispose()
        }
    }
    catch {
        throw [System.IO.InvalidDataException]::new('PV-BAK-009: The backup is damaged: an entry inside it failed its integrity check. Nothing was restored.', $_.Exception)
    }
    return [pscustomobject]@{ Categories = $Payload.Categories.Count; Credentials = $Payload.Credentials.Count }
}

function Test-PVBackupFile {
    <#
    .SYNOPSIS Fully verifies a backup with its password, without restoring. Returns facts and counts.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path, [Parameter(Mandatory)][PasswordVault.Core.SecureBuffer] $BackupPassword)
    $bytes = Read-PVBackupBytes -Path $Path
    $opened = [PasswordVault.Core.BackupContainer]::Open($bytes, $BackupPassword)
    $session = $null
    try {
        $payload = Read-PVBackupPayload -Opened $opened
        $session = $opened.OpenSession()
        $counts = Test-PVBackupRecords -Session $session -Payload $payload
        return [pscustomobject]@{ CreatedUtc = $opened.Info.CreatedUtc; VaultIdHex = $opened.Info.VaultIdHex; Categories = $counts.Categories; Credentials = $counts.Credentials }
    }
    finally {
        if ($session) { $session.Lock() }
        $opened.Dispose()
    }
}

function Read-PVBackupBytes {
    param([Parameter(Mandatory)][string] $Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw [System.IO.FileNotFoundException]::new('PV-BAK-010: The backup file was not found.') }
    if ((Get-Item -LiteralPath $Path).Length -gt [PasswordVault.Core.BackupContainer]::MaxFileBytes) {
        throw [PasswordVault.Core.BackupFormatException]::new('PV-BAK-001: This file is not a Password Vault backup.')
    }
    return , [System.IO.File]::ReadAllBytes($Path)
}

function Restore-PVBackup {
    <#
    .SYNOPSIS
        Restores a backup over the vault at VaultPath (or creates it if missing). The vault must
        be locked by the caller first. The previous vault is kept as <VaultPath>.prev.
    .PARAMETER NewMasterPassword  Master password for the restored vault (it may be the same as before).
    .PARAMETER BeforeSwap  Test hook: invoked after the new file is written and verified, before the swap.
    .OUTPUTS @{ Categories; Credentials; CreatedUtc; PreviousPath }
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $BackupPath,
        [Parameter(Mandatory)][PasswordVault.Core.SecureBuffer] $BackupPassword,
        [Parameter(Mandatory)][PasswordVault.Core.SecureBuffer] $NewMasterPassword,
        [Parameter(Mandatory)][string] $VaultPath,
        [Parameter(Mandatory)][PasswordVault.Core.KdfParameters] $Kdf,
        [scriptblock] $BeforeSwap
    )

    $bytes = Read-PVBackupBytes -Path $BackupPath
    # 1. Authenticate the whole container (wrong password, damaged, truncated, reordered: throws here).
    $opened = [PasswordVault.Core.BackupContainer]::Open($bytes, $BackupPassword)
    $verify = $null; $creation = $null; $conn = $null
    $tmp = "$VaultPath.restore"
    $prev = "$VaultPath.prev"
    try {
        # 2. Check the payload and test-decrypt every record with the backed-up key.
        $payload = Read-PVBackupPayload -Opened $opened
        $verify = $opened.OpenSession()
        $counts = Test-PVBackupRecords -Session $verify -Payload $payload

        if (-not $PSCmdlet.ShouldProcess('vault', 'Restore from backup')) { return }

        # 3. Write the new vault next to the current one (ciphertext only).
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
        New-PVVaultDatabase -Path $tmp
        $creation = $opened.CreateVault($NewMasterPassword, $Kdf)
        $header = $creation.Header
        $conn = Open-PVVaultDatabase -Path $tmp
        Invoke-PVTransaction -Connection $conn -ScriptBlock {
            foreach ($name in $payload.Settings.Keys) { Set-PVVaultSetting -Connection $conn -Name $name -Value $payload.Settings[$name] }
            foreach ($c in $payload.Categories) { Save-PVCategoryRow -Connection $conn -Id $c.Id -Blob $c.Blob -SortOrder $c.SortOrder }
            foreach ($c in $payload.Credentials) {
                Save-PVCredentialRow -Connection $conn -Id $c.Id -CategoryId $c.CategoryId -SummaryBlob $c.SummaryBlob -PrivateBlob $c.PrivateBlob -FormatVersion $c.FormatVersion
            }
            # 4. The rows written must reproduce the backed-up manifest exactly (nothing missing or extra).
            $in = Get-PVManifestInput -Connection $conn
            if (-not $verify.VerifyManifestMac($payload.ManifestMac, $in.Credentials, $in.Categories, $in.Settings, $header.EncryptionCounter)) {
                throw [System.IO.InvalidDataException]::new('PV-BAK-009: The backup is damaged: its contents do not match its integrity record. Nothing was restored.')
            }
            $header.ManifestMac = $creation.Session.ComputeManifestMac($in.Credentials, $in.Categories, $in.Settings, $header.EncryptionCounter)
            Save-PVVaultHeader -Connection $conn -Header $header
            Add-PVSecurityEvent -Connection $conn -EventType RestoreCompleted -Result Success
        }
        $health = Test-PVVaultDatabaseIntegrity -Connection $conn -Full
        $conn.Dispose(); $conn = $null
        if (-not $health.IsHealthy) { throw [System.InvalidOperationException]::new('PV-BAK-011: The restored vault failed its integrity check. Nothing was changed.') }

        if ($BeforeSwap) { & $BeforeSwap $tmp }

        # 5. Atomic swap. The current vault is kept as .prev.
        if (Test-Path -LiteralPath $VaultPath) { [System.IO.File]::Replace($tmp, $VaultPath, $prev, $true) }
        else { [System.IO.File]::Move($tmp, $VaultPath, $false) }

        return [pscustomobject]@{
            Categories = $counts.Categories; Credentials = $counts.Credentials; CreatedUtc = $opened.Info.CreatedUtc
            PreviousPath = $(if (Test-Path -LiteralPath $prev) { $prev } else { $null })
        }
    }
    finally {
        if ($conn) { $conn.Dispose() }
        if ($verify) { $verify.Lock() }
        if ($creation) { $creation.Session.Lock() }
        $opened.Dispose()
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

Export-ModuleMember -Function Get-PVDefaultBackupFolder, Export-PVVaultPayload, New-PVBackup, Get-PVLastBackupTime,
    Get-PVBackupList, Test-PVBackupFile, Restore-PVBackup
