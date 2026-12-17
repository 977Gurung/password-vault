#Requires -Version 7.6
<#
.SYNOPSIS
    Credential and category management for an unlocked vault: in-memory summary cache,
    search, create, edit, duplicate, favourite, delete, and categories.

.DESCRIPTION
    Design rules:
      - Summaries (no passwords or notes) are decrypted once at unlock and kept in a cache
        on the vault context. Search, lists and counts run only on that cache.
      - Secrets (password, notes, protected fields) are decrypted from the database only on
        demand, and returned as [PasswordVault.Core.CredentialSecret], which the caller disposes.
      - Every write is one transaction: rows + encryption counter + manifest MAC + header.
        The cache is updated only after commit.
#>
Set-StrictMode -Version Latest

$script:DefaultCategories = @('Personal', 'Work', 'Email', 'Infrastructure', 'Network', 'Servers', 'Database', 'Cloud', 'Applications', 'Other')
$script:SeedFlag = 'vault.defaultCategoriesSeeded'

# Keys are the CredentialType enum names (quoted, so the secret scanner reads them as names).
$script:TypeLabels = @{
    'Website' = 'Website login'; 'Email' = 'Email account'; 'WindowsAccount' = 'Windows account'
    'ActiveDirectory' = 'Active Directory account'; 'Vpn' = 'VPN account'; 'Database' = 'Database credentials'
    'NetworkDevice' = 'Network device'; 'CloudService' = 'Cloud service'; 'Application' = 'Application'
    'SecureNote' = 'Secure note'; 'ApiKey' = 'API key / token'; 'Custom' = 'Custom'
}

function Get-PVCredentialTypeLabels {
    <# .SYNOPSIS Ordered list of { Value; Label } for the 12 credential types. #>
    [CmdletBinding()]
    param()
    foreach ($name in [Enum]::GetNames([PasswordVault.Core.CredentialType])) {
        [pscustomobject]@{ Value = $name; Label = $script:TypeLabels[$name] }
    }
}

function ConvertTo-PVHex { param([byte[]] $Bytes) if ($null -eq $Bytes) { return '' } return [Convert]::ToHexString($Bytes) }

function Assert-PVUnlocked {
    param($Context)
    if ($null -eq $Context -or $null -eq $Context.Session -or -not $Context.Session.IsUnlocked) {
        throw [System.InvalidOperationException]::new('PV-CRY-003: The vault is locked.')
    }
    if (-not ($Context.PSObject.Properties.Name -contains 'Credentials')) {
        throw [System.InvalidOperationException]::new('PV-VLT-002: The vault cache is not loaded.')
    }
}

function Update-PVVaultIntegrity {
    <#
    .SYNOPSIS
        Inside a write transaction: stores the session's encryption counter and a fresh
        manifest MAC in the header. Every write must call it before commit.
    #>
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)] $Connection)
    $header = Get-PVVaultHeader -Connection $Connection
    $header.EncryptionCounter = $Context.Session.EncryptionCounter
    $in = Get-PVManifestInput -Connection $Connection
    $header.ManifestMac = $Context.Session.ComputeManifestMac($in.Credentials, $in.Categories, $in.Settings, $header.EncryptionCounter)
    $header.ModifiedUtc = [DateTime]::UtcNow
    Save-PVVaultHeader -Connection $Connection -Header $header
    return $header
}

function Invoke-PVVaultWrite {
    <#
    .SYNOPSIS Runs a write in one transaction and refreshes integrity data before commit.
    #>
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][scriptblock] $Write)
    $conn = Open-PVVaultDatabase -Path $Context.Path
    try {
        $script:PVWriteHeader = $null
        Invoke-PVTransaction -Connection $conn -ScriptBlock {
            & $Write $conn
            $script:PVWriteHeader = Update-PVVaultIntegrity -Context $Context -Connection $conn
        }
        $Context.Header = $script:PVWriteHeader
    }
    finally { $conn.Dispose() }
}

function New-PVCacheEntry {
    param([byte[]] $Id, [byte[]] $CategoryId, $Summary, [bool] $Damaged)
    return [pscustomobject]@{
        Id         = $Id
        IdHex      = ConvertTo-PVHex $Id
        CategoryId = $CategoryId
        Summary    = $Summary
        Damaged    = $Damaged
    }
}

function Initialize-PVVaultCache {
    <#
    .SYNOPSIS
        After unlock: seeds the 10 default categories the first time, then decrypts every
        category and credential summary into the context. Records that fail authentication
        are kept as "damaged" entries (never shown as data) and counted.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)

    if ($null -eq $Context.Session -or -not $Context.Session.IsUnlocked) {
        throw [System.InvalidOperationException]::new('PV-CRY-003: The vault is locked.')
    }
    $categories = [System.Collections.Generic.Dictionary[string, object]]::new()
    $credentials = [System.Collections.Generic.Dictionary[string, object]]::new()
    $Context | Add-Member -NotePropertyName Categories -NotePropertyValue $categories -Force
    $Context | Add-Member -NotePropertyName Credentials -NotePropertyValue $credentials -Force

    $conn = Open-PVVaultDatabase -Path $Context.Path
    try { $settings = Get-PVVaultSettings -Connection $conn }
    finally { $conn.Dispose() }

    if (-not $settings.ContainsKey($script:SeedFlag)) {
        Invoke-PVVaultWrite -Context $Context -Write {
            param($c)
            $order = 0
            foreach ($name in $script:DefaultCategories) {
                $info = [PasswordVault.Core.CategoryInfo]::new()
                $info.Name = $name
                $info.CreatedUtc = [DateTime]::UtcNow
                $id = [PasswordVault.Core.VaultCrypto]::NewId()
                Save-PVCategoryRow -Connection $c -Id $id -Blob $Context.Session.EncryptCategory($id, $info) -SortOrder ($order++)
            }
            Set-PVVaultSetting -Connection $c -Name $script:SeedFlag -Value 'true'
        }
    }

    $damaged = 0
    $conn = Open-PVVaultDatabase -Path $Context.Path
    try {
        foreach ($row in (Get-PVCategoryRows -Connection $conn)) {
            $entry = [pscustomobject]@{ Id = $row.Id; IdHex = (ConvertTo-PVHex $row.Id); SortOrder = $row.SortOrder; Info = $null; Damaged = $false }
            try { $entry.Info = $Context.Session.DecryptCategory($row.Id, $row.Blob) }
            catch [PasswordVault.Core.TamperedDataException] { $entry.Damaged = $true; $damaged++ }
            $categories[$entry.IdHex] = $entry
        }
        foreach ($row in (Get-PVCredentialRows -Connection $conn)) {
            $summary = $null; $bad = $false
            try { $summary = $Context.Session.DecryptSummary($row.Id, $row.FormatVersion, $row.SummaryBlob) }
            catch [PasswordVault.Core.TamperedDataException] { $bad = $true; $damaged++ }
            $entry = New-PVCacheEntry -Id $row.Id -CategoryId $row.CategoryId -Summary $summary -Damaged $bad
            $credentials[$entry.IdHex] = $entry
        }
    }
    finally { $conn.Dispose() }

    $Context | Add-Member -NotePropertyName Index -NotePropertyValue ([PasswordVault.Core.CredentialIndex]::new()) -Force
    Sync-PVCredentialIndex -Context $Context
    return [pscustomobject]@{ Credentials = $credentials.Count; Categories = $categories.Count; Damaged = $damaged }
}

# ------------------------------------------------------------------------- categories

function Get-PVCategoryName {
    param($Context, [byte[]] $CategoryId)
    if ($null -eq $CategoryId) { return '' }
    $e = $null
    if ($Context.Categories.TryGetValue((ConvertTo-PVHex $CategoryId), [ref] $e) -and -not $e.Damaged) { return $e.Info.Name }
    return ''
}

function Get-PVCategoryList {
    <# .SYNOPSIS Categories with credential counts, in display order. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    Assert-PVUnlocked $Context
    $counts = @{}
    foreach ($c in $Context.Credentials.Values) {
        $k = ConvertTo-PVHex $c.CategoryId
        if ($k) { $counts[$k] = 1 + [int]($counts[$k]) }
    }
    $list = foreach ($e in $Context.Categories.Values) {
        [pscustomobject]@{
            Id          = $e.Id
            IdHex       = $e.IdHex
            Name        = if ($e.Damaged) { '(damaged category)' } else { $e.Info.Name }
            Description = if ($e.Damaged) { '' } else { $e.Info.Description }
            Count       = [int]($counts[$e.IdHex])
            SortOrder   = $e.SortOrder
            Damaged     = $e.Damaged
        }
    }
    return @($list | Sort-Object SortOrder, Name)
}

function Assert-PVUniqueCategoryName {
    param($Context, [string] $Name, [string] $ExceptIdHex)
    foreach ($e in $Context.Categories.Values) {
        if ($e.IdHex -ne $ExceptIdHex -and -not $e.Damaged -and $e.Info.Name.Trim() -ieq $Name.Trim()) {
            throw [System.ArgumentException]::new('PV-CRD-022: A category with that name already exists.')
        }
    }
}

function New-PVCategory {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $Name, [string] $Description = '')
    Assert-PVUnlocked $Context
    Assert-PVUniqueCategoryName -Context $Context -Name $Name -ExceptIdHex ''
    if (-not $PSCmdlet.ShouldProcess('category', 'Create')) { return }

    $info = [PasswordVault.Core.CategoryInfo]::new()
    $info.Name = $Name; $info.Description = $Description; $info.CreatedUtc = [DateTime]::UtcNow
    $id = [PasswordVault.Core.VaultCrypto]::NewId()
    $order = 1 + [int](@($Context.Categories.Values | ForEach-Object SortOrder) | Measure-Object -Maximum).Maximum
    $blob = $Context.Session.EncryptCategory($id, $info)   # also validates and trims

    Invoke-PVVaultWrite -Context $Context -Write { param($c) Save-PVCategoryRow -Connection $c -Id $id -Blob $blob -SortOrder $order }
    $entry = [pscustomobject]@{ Id = $id; IdHex = (ConvertTo-PVHex $id); SortOrder = $order; Info = $info; Damaged = $false }
    $Context.Categories[$entry.IdHex] = $entry
    if ($Context.PSObject.Properties.Name -contains 'Index') { Sync-PVCredentialIndex -Context $Context -CategoriesOnly }
    return $entry.IdHex
}

function Rename-PVCategory {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $IdHex, [Parameter(Mandatory)][string] $Name, [string] $Description = '')
    Assert-PVUnlocked $Context
    $entry = $Context.Categories[$IdHex]
    Assert-PVUniqueCategoryName -Context $Context -Name $Name -ExceptIdHex $IdHex
    if (-not $PSCmdlet.ShouldProcess('category', 'Rename')) { return }

    $info = [PasswordVault.Core.CategoryInfo]::new()
    $info.Name = $Name; $info.Description = $Description
    $info.CreatedUtc = if ($entry.Damaged) { [DateTime]::UtcNow } else { $entry.Info.CreatedUtc }
    $blob = $Context.Session.EncryptCategory($entry.Id, $info)
    Invoke-PVVaultWrite -Context $Context -Write { param($c) Save-PVCategoryRow -Connection $c -Id $entry.Id -Blob $blob -SortOrder $entry.SortOrder }
    $entry.Info = $info
    $entry.Damaged = $false
    Sync-PVCredentialIndex -Context $Context -CategoriesOnly    # category names are in every row and the search text
}

function Remove-PVCategory {
    <# .SYNOPSIS Deletes a category. Its credentials are kept and become uncategorised. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $IdHex)
    Assert-PVUnlocked $Context
    $entry = $Context.Categories[$IdHex]
    if (-not $PSCmdlet.ShouldProcess('category', 'Delete')) { return }
    Invoke-PVVaultWrite -Context $Context -Write { param($c) $null = Remove-PVCategoryRow -Connection $c -Id $entry.Id }
    $null = $Context.Categories.Remove($IdHex)
    foreach ($c in $Context.Credentials.Values) {
        if ((ConvertTo-PVHex $c.CategoryId) -eq $IdHex) { $c.CategoryId = $null }
    }
    Sync-PVCredentialIndex -Context $Context
}

# ------------------------------------------------------------------------- reading

function Sync-PVCredentialIndex {
    <#
    .SYNOPSIS
        Updates the compiled list/search index for one credential (after it was added, changed or
        removed), only the category names (-CategoriesOnly), or everything (at unlock).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [string] $IdHex, [switch] $CategoriesOnly)
    $index = $Context.Index
    if (-not $IdHex) {
        $names = @{}
        foreach ($c in $Context.Categories.Values) { $names[$c.IdHex] = if ($c.Damaged) { '' } else { $c.Info.Name } }
        if ($CategoriesOnly) { $index.SetCategories($names); return }
        $index.Clear()
        $index.SetTypeLabels($script:TypeLabels)
        $index.SetCategories($names)
        foreach ($e in $Context.Credentials.Values) {
            if ($e.Damaged) { $null = $index.UpsertDamaged($e.IdHex, (ConvertTo-PVHex $e.CategoryId)) }
            else { $null = $index.Upsert($e.IdHex, $e.Summary, (ConvertTo-PVHex $e.CategoryId)) }
        }
        return
    }
    $e = $null
    if (-not $Context.Credentials.TryGetValue($IdHex, [ref] $e)) { $null = $index.Remove($IdHex); return }
    if ($e.Damaged) { $null = $index.UpsertDamaged($IdHex, (ConvertTo-PVHex $e.CategoryId)) }
    else { $null = $index.Upsert($IdHex, $e.Summary, (ConvertTo-PVHex $e.CategoryId)) }
}

function Get-PVCredentialList {
    <#
    .SYNOPSIS
        Lists credentials from the in-memory cache. Search matches every whitespace-separated
        term (case-insensitive) against title, username, website, category, tags and description.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Context,
        [string] $Search = '',
        [string] $CategoryIdHex = '',
        [switch] $FavoritesOnly,
        [ValidateSet('Title', 'Modified')][string] $SortBy = 'Title',
        [switch] $Descending
    )
    Assert-PVUnlocked $Context
    # Filtering and sorting run in the compiled index; views are built once per change, not per keystroke.
    return $Context.Index.QueryViews($Search, $CategoryIdHex, [bool]$FavoritesOnly, $SortBy -eq 'Modified', [bool]$Descending)
}

function Get-PVCredentialSummary {
    <# .SYNOPSIS A copy of one credential's summary (safe to edit; changes need Set-PVCredential). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $IdHex)
    Assert-PVUnlocked $Context
    $e = $Context.Credentials[$IdHex]
    if ($e.Damaged) { throw [System.InvalidOperationException]::new('PV-CRY-002: Encrypted data failed its integrity check.') }
    return [pscustomobject]@{ Summary = $e.Summary.Clone(); CategoryIdHex = (ConvertTo-PVHex $e.CategoryId) }
}

function Get-PVCredentialSecret {
    <#
    .SYNOPSIS Decrypts one credential's secret part from the database. Dispose the result.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $IdHex)
    Assert-PVUnlocked $Context
    $e = $Context.Credentials[$IdHex]
    $conn = Open-PVVaultDatabase -Path $Context.Path
    try { $row = Get-PVCredentialRows -Connection $conn -Id $e.Id }
    finally { $conn.Dispose() }
    if ($null -eq $row) { throw [System.InvalidOperationException]::new('PV-VLT-003: The credential no longer exists.') }
    return $Context.Session.DecryptSecret($row.Id, $row.FormatVersion, $row.PrivateBlob)
}

function Get-PVVaultStatistics {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    Assert-PVUnlocked $Context
    return [pscustomobject]@{
        Credentials = $Context.Index.Count
        Favorites   = $Context.Index.FavoriteCount
        Categories  = $Context.Categories.Count
        Damaged     = $Context.Index.DamagedCount
    }
}

# ------------------------------------------------------------------------- writing

function ConvertTo-PVCategoryIdBytes {
    param($Context, [string] $CategoryIdHex)
    if ([string]::IsNullOrEmpty($CategoryIdHex)) { return $null }
    if (-not $Context.Categories.ContainsKey($CategoryIdHex)) {
        throw [System.ArgumentException]::new('PV-CRD-023: The selected category no longer exists.')
    }
    return , $Context.Categories[$CategoryIdHex].Id
}

function New-PVCredential {
    <#
    .SYNOPSIS Adds a credential. Returns its ID (hex).
    .PARAMETER Password  SecureString from a PasswordBox ($null for none).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] $Context,
        [Parameter(Mandatory)][PasswordVault.Core.CredentialSummary] $Summary,
        [string] $CategoryIdHex = '',
        [System.Security.SecureString] $Password,
        [string] $Notes = '',
        [PasswordVault.Core.CustomField[]] $ProtectedFields = @()
    )
    Assert-PVUnlocked $Context
    if (-not $PSCmdlet.ShouldProcess('credential', 'Create')) { return }

    $s = $Summary.Clone()
    $now = [DateTime]::UtcNow
    $s.CreatedUtc = $now; $s.ModifiedUtc = $now; $s.PasswordChangedUtc = $now
    $id = [PasswordVault.Core.VaultCrypto]::NewId()
    $categoryId = ConvertTo-PVCategoryIdBytes -Context $Context -CategoryIdHex $CategoryIdHex

    $summaryBlob = $Context.Session.EncryptSummary($id, $s)       # validates and normalises $s
    $privateBlob = $Context.Session.EncryptSecret($id, $Password, $Notes, $ProtectedFields)
    Invoke-PVVaultWrite -Context $Context -Write {
        param($c) Save-PVCredentialRow -Connection $c -Id $id -CategoryId $categoryId -SummaryBlob $summaryBlob -PrivateBlob $privateBlob
    }
    $entry = New-PVCacheEntry -Id $id -CategoryId $categoryId -Summary $s -Damaged $false
    $Context.Credentials[$entry.IdHex] = $entry
    Sync-PVCredentialIndex -Context $Context -IdHex $entry.IdHex
    return $entry.IdHex
}

function New-PVCredentialBatch {
    <#
    .SYNOPSIS
        Adds many credentials in one transaction with a single integrity update (imports, tests).
        All or nothing: if any item is invalid, nothing is written.
    .PARAMETER Items  Objects with Summary (CredentialSummary), optional Password (SecureString),
                      Notes (string) and CategoryIdHex (string).
    .OUTPUTS The new IDs (hex), in order.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][object[]] $Items)
    Assert-PVUnlocked $Context
    if (-not $PSCmdlet.ShouldProcess("$($Items.Count) credentials", 'Create')) { return }
    $now = [DateTime]::UtcNow
    $prepared = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Items) {
        $s = $item.Summary.Clone()
        $s.CreatedUtc = $now; $s.ModifiedUtc = $now; $s.PasswordChangedUtc = $now
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $catHex = if ($item.PSObject.Properties.Name -contains 'CategoryIdHex') { [string]$item.CategoryIdHex } else { '' }
        $pw = if ($item.PSObject.Properties.Name -contains 'Password') { $item.Password } else { $null }
        $notes = if ($item.PSObject.Properties.Name -contains 'Notes' -and $item.Notes) { [string]$item.Notes } else { '' }
        $categoryId = ConvertTo-PVCategoryIdBytes -Context $Context -CategoryIdHex $catHex
        $prepared.Add([pscustomobject]@{
            Id = $id; CategoryId = $categoryId; Summary = $s
            SummaryBlob = $Context.Session.EncryptSummary($id, $s)
            PrivateBlob = $Context.Session.EncryptSecret($id, $pw, $notes, $null)
        })
    }
    Invoke-PVVaultWrite -Context $Context -Write {
        param($c)
        foreach ($p in $prepared) { Save-PVCredentialRow -Connection $c -Id $p.Id -CategoryId $p.CategoryId -SummaryBlob $p.SummaryBlob -PrivateBlob $p.PrivateBlob }
    }
    foreach ($p in $prepared) {
        $entry = New-PVCacheEntry -Id $p.Id -CategoryId $p.CategoryId -Summary $p.Summary -Damaged $false
        $Context.Credentials[$entry.IdHex] = $entry
        Sync-PVCredentialIndex -Context $Context -IdHex $entry.IdHex
        $entry.IdHex
    }
}

function Set-PVCredential {
    <#
    .SYNOPSIS
        Replaces a credential's summary and secret. Keeps CreatedUtc. Updates
        PasswordChangedUtc only with -PasswordChanged.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] $Context,
        [Parameter(Mandatory)][string] $IdHex,
        [Parameter(Mandatory)][PasswordVault.Core.CredentialSummary] $Summary,
        [string] $CategoryIdHex = '',
        [System.Security.SecureString] $Password,
        [string] $Notes = '',
        [PasswordVault.Core.CustomField[]] $ProtectedFields = @(),
        [switch] $PasswordChanged
    )
    Assert-PVUnlocked $Context
    $entry = $Context.Credentials[$IdHex]
    if (-not $PSCmdlet.ShouldProcess('credential', 'Update')) { return }

    $s = $Summary.Clone()
    $s.CreatedUtc = if ($entry.Damaged) { [DateTime]::UtcNow } else { $entry.Summary.CreatedUtc }
    $s.ModifiedUtc = [DateTime]::UtcNow
    $s.PasswordChangedUtc = if ($PasswordChanged -or $entry.Damaged) { $s.ModifiedUtc } else { $entry.Summary.PasswordChangedUtc }
    $categoryId = ConvertTo-PVCategoryIdBytes -Context $Context -CategoryIdHex $CategoryIdHex

    $summaryBlob = $Context.Session.EncryptSummary($entry.Id, $s)
    $privateBlob = $Context.Session.EncryptSecret($entry.Id, $Password, $Notes, $ProtectedFields)
    Invoke-PVVaultWrite -Context $Context -Write {
        param($c) Save-PVCredentialRow -Connection $c -Id $entry.Id -CategoryId $categoryId -SummaryBlob $summaryBlob -PrivateBlob $privateBlob
    }
    $entry.Summary = $s
    $entry.CategoryId = $categoryId
    $entry.Damaged = $false
    Sync-PVCredentialIndex -Context $Context -IdHex $IdHex
}

function Set-PVCredentialFavorite {
    <# .SYNOPSIS Marks or unmarks a favourite. Re-encrypts the summary only; the secret blob is kept as is. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $IdHex, [Parameter(Mandatory)][bool] $Favorite)
    Assert-PVUnlocked $Context
    $entry = $Context.Credentials[$IdHex]
    if ($entry.Damaged -or $entry.Summary.Favorite -eq $Favorite) { return }
    if (-not $PSCmdlet.ShouldProcess('credential', 'Set favourite')) { return }

    $s = $entry.Summary.Clone()
    $s.Favorite = $Favorite
    $summaryBlob = $Context.Session.EncryptSummary($entry.Id, $s)
    Invoke-PVVaultWrite -Context $Context -Write {
        param($c)
        $row = Get-PVCredentialRows -Connection $c -Id $entry.Id
        Save-PVCredentialRow -Connection $c -Id $entry.Id -CategoryId $row.CategoryId -SummaryBlob $summaryBlob -PrivateBlob $row.PrivateBlob -FormatVersion $row.FormatVersion
    }
    $entry.Summary = $s
    Sync-PVCredentialIndex -Context $Context -IdHex $IdHex
}

function Copy-PVCredential {
    <# .SYNOPSIS Duplicates a credential (title gets " (copy)"). Returns the new ID (hex). #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $IdHex)
    Assert-PVUnlocked $Context
    $entry = $Context.Credentials[$IdHex]
    if ($entry.Damaged) { throw [System.InvalidOperationException]::new('PV-CRY-002: Encrypted data failed its integrity check.') }
    if (-not $PSCmdlet.ShouldProcess('credential', 'Duplicate')) { return }

    $secret = Get-PVCredentialSecret -Context $Context -IdHex $IdHex
    try {
        $s = $entry.Summary.Clone()
        $title = "$($s.Title) (copy)"
        $s.Title = if ($title.Length -gt 200) { $title.Substring(0, 200) } else { $title }
        $s.Favorite = $false
        return New-PVCredential -Context $Context -Summary $s -CategoryIdHex (ConvertTo-PVHex $entry.CategoryId) `
            -Password $secret.Password -Notes $secret.Notes -ProtectedFields $secret.Fields.ToArray()
    }
    finally { $secret.Dispose() }
}

function Remove-PVCredential {
    <# .SYNOPSIS Permanently deletes a credential (the UI confirms first). secure_delete overwrites the freed pages. #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $IdHex)
    Assert-PVUnlocked $Context
    $entry = $Context.Credentials[$IdHex]
    if (-not $PSCmdlet.ShouldProcess('credential', 'Delete permanently')) { return }
    Invoke-PVVaultWrite -Context $Context -Write { param($c) $null = Remove-PVCredentialRow -Connection $c -Id $entry.Id }
    $null = $Context.Credentials.Remove($IdHex)
    Sync-PVCredentialIndex -Context $Context -IdHex $IdHex
}

function Clear-PVVaultCache {
    <# .SYNOPSIS Drops all decrypted summaries and category names from the context (on lock). #>
    [CmdletBinding()]
    param([AllowNull()] $Context)
    if ($null -eq $Context) { return }
    foreach ($name in 'Credentials', 'Categories', 'Index', 'HealthCache') {
        if ($Context.PSObject.Properties.Name -contains $name -and $null -ne $Context.$name) {
            if ($Context.$name -is [hashtable] -or $Context.$name.PSObject.Methods.Name -contains 'Clear') { $Context.$name.Clear() }
        }
    }
}


# ------------------------------------------------------------------------- vault security settings

function ConvertFrom-PVSettingText {
    param([string] $Text)
    if ($Text -eq 'true') { return $true }
    if ($Text -eq 'false') { return $false }
    $n = 0
    if ([int]::TryParse($Text, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref] $n)) { return $n }
    return $Text
}

function Get-PVVaultSecuritySettings {
    <#
    .SYNOPSIS
        Effective security settings for this vault: stored values (covered by the manifest
        MAC) where valid, otherwise the application defaults. Returns a hashtable keyed by
        setting name (security.*), with typed values.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][hashtable] $Defaults)
    $conn = Open-PVVaultDatabase -Path $Context.Path
    try { $stored = Get-PVVaultSettings -Connection $conn }
    finally { $conn.Dispose() }

    $effective = @{}
    foreach ($name in $Defaults.Keys) {
        $value = $Defaults[$name]
        if ($stored.ContainsKey($name)) {
            try { $value = Test-PVSettingValue -Name $name -Value (ConvertFrom-PVSettingText $stored[$name]) }
            catch { $value = $Defaults[$name] }   # invalid stored value: fall back to the safe default
        }
        $effective[$name] = $value
    }
    $Context | Add-Member -NotePropertyName SecuritySettings -NotePropertyValue $effective -Force
    return $effective
}

function Set-PVVaultSecuritySetting {
    <# .SYNOPSIS Validates and stores one security.* setting in the vault (one transaction, manifest updated). #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $Name, [Parameter(Mandatory)] $Value)
    Assert-PVUnlocked $Context
    if (-not $Name.StartsWith('security.')) { throw [System.ArgumentException]::new('PV-SET-006: Only security settings are stored in the vault.') }
    $typed = Test-PVSettingValue -Name $Name -Value $Value
    if (-not $PSCmdlet.ShouldProcess('vault setting', 'Change')) { return }
    Invoke-PVVaultWrite -Context $Context -Write { param($c) Set-PVVaultSetting -Connection $c -Name $Name -Value $typed }
    if ($Context.PSObject.Properties.Name -contains 'SecuritySettings') { $Context.SecuritySettings[$Name] = $typed }
}

# ------------------------------------------------------------------------- password health

$script:NeedsUsername = @('Website', 'Email', 'WindowsAccount', 'ActiveDirectory', 'Vpn', 'Database', 'NetworkDevice', 'CloudService', 'Application')
$script:NeedsUrl = @('Website', 'CloudService')
$script:NeedsPassword = @('Website', 'Email', 'WindowsAccount', 'ActiveDirectory', 'Vpn', 'Database', 'NetworkDevice', 'CloudService', 'Application', 'ApiKey')

function Get-PVPasswordHealth {
    <#
    .SYNOPSIS
        Local password health check: weak, exactly duplicated, likely reused, old, missing
        password, missing username or URL. Nothing is sent anywhere. "Old" means not changed
        for MaxAgeDays; it is not evidence of a breach.
    .OUTPUTS [pscustomobject] @{ Items; Counts; Checked; AnalysedUtc }
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [int] $MaxAgeDays = 365)
    Assert-PVUnlocked $Context

    # Get-PVCredentialRows returns one array object: enumerate it with foreach, never @() it.
    $inputs = [System.Collections.Generic.List[PasswordVault.Core.HealthInput]]::new()
    $conn = Open-PVVaultDatabase -Path $Context.Path
    try {
        foreach ($r in (Get-PVCredentialRows -Connection $conn)) {
            $inputs.Add([PasswordVault.Core.HealthInput]::new($r.Id, $r.FormatVersion, $r.PrivateBlob))
        }
    }
    finally { $conn.Dispose() }
    $results = [PasswordVault.Core.HealthResult[]]$Context.Session.AnalyzePasswords($inputs.ToArray())

    $dupCount = @{}; $simCount = @{}
    foreach ($r in $results) {
        if ($r.DuplicateGroup) { $dupCount[$r.DuplicateGroup] = 1 + [int]$dupCount[$r.DuplicateGroup] }
        if ($r.SimilarGroup) { $simCount[$r.SimilarGroup] = 1 + [int]$simCount[$r.SimilarGroup] }
    }

    $now = [DateTime]::UtcNow
    $items = [System.Collections.Generic.List[object]]::new()
    $counts = [ordered]@{ Weak = 0; Duplicate = 0; LikelyReused = 0; Old = 0; NoPassword = 0; MissingUsername = 0; MissingUrl = 0; Damaged = 0 }
    foreach ($r in $results) {
        $hex = ConvertTo-PVHex $r.Id
        $entry = $null
        if (-not $Context.Credentials.TryGetValue($hex, [ref] $entry)) { continue }
        $issues = [System.Collections.Generic.List[object]]::new()
        $add = { param($kind, $text) $issues.Add([pscustomobject]@{ Kind = $kind; Text = $text }); $counts[$kind]++ }

        if ($r.Damaged -or $entry.Damaged) {
            & $add 'Damaged' 'Failed its integrity check. Restore it from a backup.'
        }
        else {
            $s = $entry.Summary
            $type = $s.Type.ToString()
            if (-not $r.HasPassword -and $type -in $script:NeedsPassword) { & $add 'NoPassword' 'No password stored.' }
            if ($r.HasPassword -and $r.Weak) { & $add 'Weak' ("Weak: {0} characters, about {1:N0} bits." -f $r.Length, $r.EstimatedBits) }
            if ($r.DuplicateGroup) { & $add 'Duplicate' ("Same password as {0} other entr{1}." -f ($dupCount[$r.DuplicateGroup] - 1), $(if ($dupCount[$r.DuplicateGroup] -eq 2) { 'y' } else { 'ies' })) }
            if ($r.SimilarGroup) { & $add 'LikelyReused' 'Looks like a variation of another password (same word, different numbers or symbols).' }
            if ($r.HasPassword -and $s.PasswordChangedUtc -gt [DateTime]::MinValue -and ($now - $s.PasswordChangedUtc).TotalDays -gt $MaxAgeDays) {
                & $add 'Old' ("Not changed for {0:N0} days. Age alone isn't evidence of a breach." -f ($now - $s.PasswordChangedUtc).TotalDays)
            }
            if ([string]::IsNullOrWhiteSpace($s.Username) -and $type -in $script:NeedsUsername) { & $add 'MissingUsername' 'No username.' }
            if ([string]::IsNullOrWhiteSpace($s.Url) -and $type -in $script:NeedsUrl) { & $add 'MissingUrl' 'No website address.' }
        }
        if ($issues.Count -gt 0) {
            $items.Add([pscustomobject]@{
                IdHex  = $hex
                Title  = if ($entry.Damaged) { '(damaged entry)' } else { $entry.Summary.Title }
                Kinds  = @($issues | ForEach-Object Kind)
                Issues = ($issues | ForEach-Object Text) -join '  '
                Score  = $issues.Count
            })
        }
    }
    return [pscustomobject]@{
        Items       = @($items | Sort-Object -Property @{ Expression = 'Score'; Descending = $true }, 'Title')
        Counts      = $counts
        Checked     = $results.Count
        AnalysedUtc = $now
    }
}

Export-ModuleMember -Function Get-PVCredentialTypeLabels, Initialize-PVVaultCache, Clear-PVVaultCache,
    Get-PVCategoryList, New-PVCategory, Rename-PVCategory, Remove-PVCategory,
    Get-PVCredentialList, Get-PVCredentialSummary, Get-PVCredentialSecret, Get-PVVaultStatistics,
    New-PVCredential, Set-PVCredential, Set-PVCredentialFavorite, Copy-PVCredential, Remove-PVCredential,
    Get-PVVaultSecuritySettings, Set-PVVaultSecuritySetting, Get-PVPasswordHealth, Invoke-PVVaultWrite, New-PVCredentialBatch
