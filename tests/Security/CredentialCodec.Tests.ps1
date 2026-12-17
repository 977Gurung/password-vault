#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Credential and category encryption in the compiled core (no database involved).
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestCrypto

    $Pw = New-PVTestSecret 'codec tests passphrase 2026'
    $Session = ([PasswordVault.Core.VaultSession]::Create($Pw, [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3))).Session

    function New-Summary([string] $Title = 'GitHub') {
        $s = [PasswordVault.Core.CredentialSummary]::new()
        $s.Title = $Title
        $s.Username = 'yubaraj'
        $s.Url = 'https://github.com'
        $s.Type = 'Website'
        return $s
    }
    function New-Field([string] $Name, [string] $Value, [bool] $Protected) {
        $f = [PasswordVault.Core.CustomField]::new(); $f.Name = $Name; $f.Value = $Value; $f.IsProtected = $Protected
        return $f
    }
}

AfterAll {
    # Guarded: if setup failed, these were never created (StrictMode would throw).
    if (Get-Variable -Name Session -ErrorAction SilentlyContinue) { $Session.Lock() }
    if (Get-Variable -Name Pw -ErrorAction SilentlyContinue) { $Pw.Dispose() }
}

Describe 'Credential summary' {
    It 'round-trips every field and normalises title, tags and fields' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $s = New-Summary '  Domain admin  '
        $s.Type = 'ActiveDirectory'
        $s.Description = 'Tier 0'
        foreach ($t in 'prod', 'PROD', ' ad ', '') { $s.Tags.Add($t) }
        $s.Fields.Add((New-Field 'Domain' 'corp.local' $false))
        $s.Favorite = $true

        $back = $Session.DecryptSummary($id, 1, $Session.EncryptSummary($id, $s))
        $back.Title | Should -Be 'Domain admin'
        $back.Type | Should -Be 'ActiveDirectory'
        $back.Description | Should -Be 'Tier 0'
        @($back.Tags) | Should -Be @('prod', 'ad')
        $back.Favorite | Should -BeTrue
        $back.Fields[0].Name | Should -Be 'Domain'
        $back.Fields[0].Value | Should -Be 'corp.local'
    }

    It 'supports all 12 credential types' {
        $types = [Enum]::GetNames([PasswordVault.Core.CredentialType])
        $types.Count | Should -Be 12
        foreach ($t in $types) {
            $id = [PasswordVault.Core.VaultCrypto]::NewId()
            $s = New-Summary "Item $t"; $s.Type = $t
            $Session.DecryptSummary($id, 1, $Session.EncryptSummary($id, $s)).Type | Should -Be $t
        }
    }

    It 'rejects <Case>' -TestCases @(
        @{ Case = 'an empty title';            Set = { param($s) $s.Title = '   ' };                         Code = 'PV-CRD-002' }
        @{ Case = 'a 201-character title';     Set = { param($s) $s.Title = 'x' * 201 };                    Code = 'PV-CRD-003' }
        @{ Case = 'a 2049-character URL';      Set = { param($s) $s.Url = 'x' * 2049 };                     Code = 'PV-CRD-005' }
        @{ Case = '31 tags';                   Set = { param($s) 1..31 | ForEach-Object { $s.Tags.Add("t$_") } }; Code = 'PV-CRD-007' }
        @{ Case = 'a protected field in the summary'; Set = { param($s) $s.Fields.Add((New-Field 'PIN' '1' $true)) }; Code = 'PV-CRD-009' }
        @{ Case = 'a field with no name';      Set = { param($s) $s.Fields.Add((New-Field '' 'v' $false)) };  Code = 'PV-CRD-010' }
    ) {
        param($Case, $Set, $Code)
        $s = New-Summary
        & $Set $s
        { $Session.EncryptSummary([PasswordVault.Core.VaultCrypto]::NewId(), $s) } | Should -Throw "*$Code*"
    }

    It 'contains none of its text in the ciphertext' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $s = New-Summary 'CANARY-TITLE-7731'
        $b = $Session.EncryptSummary($id, $s)
        [System.Text.Encoding]::UTF8.GetString($b.Ciphertext) | Should -Not -Match 'CANARY-TITLE'
    }
}

Describe 'Credential secret' {
    It 'round-trips a password with quotes, backslashes, non-ASCII and emoji, without a managed string' {
        $text = 'p@ss "quoted" \back\slash é€ 😀 ' + [char]0x0001
        $ss = New-PVTestSecureString $text
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $blob = $Session.EncryptSecret($id, $ss, 'notes', $null)
        $sec = $Session.DecryptSecret($id, 1, $blob)
        try {
            $sec.Password.GetType().Name | Should -Be 'SecureString'
            [PasswordVault.Core.SecretText]::Reveal($sec.Password) | Should -BeExactly $text
            $sec.HasPassword | Should -BeTrue
        }
        finally { $sec.Dispose(); $ss.Dispose() }
    }

    It 'round-trips multi-line notes and protected fields' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $fields = [PasswordVault.Core.CustomField[]]@((New-Field 'PIN' '0000' $true), (New-Field 'Recovery code' 'abcd-efgh' $true))
        $notes = "line 1`r`nline 2`n`ttabbed"
        $sec = $Session.DecryptSecret($id, 1, $Session.EncryptSecret($id, (New-PVTestSecureString 'x'), $notes, $fields))
        try {
            $sec.Notes | Should -BeExactly $notes
            $sec.Fields.Count | Should -Be 2
            $sec.Fields[1].Name | Should -Be 'Recovery code'
            $sec.Fields[1].Value | Should -Be 'abcd-efgh'
            $sec.Fields[1].IsProtected | Should -BeTrue
        }
        finally { $sec.Dispose() }
    }

    It 'handles an empty password (secure notes, API-key-only entries)' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $sec = $Session.DecryptSecret($id, 1, $Session.EncryptSecret($id, $null, 'only notes', $null))
        try {
            $sec.HasPassword | Should -BeFalse
            $sec.Notes | Should -Be 'only notes'
        }
        finally { $sec.Dispose() }
    }

    It 'contains neither password nor notes in the ciphertext' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $b = $Session.EncryptSecret($id, (New-PVTestSecureString 'PW-CANARY-551'), 'NOTE-CANARY-552', $null)
        $t = [System.Text.Encoding]::UTF8.GetString($b.Ciphertext)
        $t | Should -Not -Match 'PW-CANARY'
        $t | Should -Not -Match 'NOTE-CANARY'
    }

    It 'cannot be decrypted as a summary, or under another record ID' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $b = $Session.EncryptSecret($id, (New-PVTestSecureString 'x'), '', $null)
        { $Session.DecryptSummary($id, 1, $b) } | Should -Throw '*PV-CRY-002*'
        { $Session.DecryptSecret([PasswordVault.Core.VaultCrypto]::NewId(), 1, $b) } | Should -Throw '*PV-CRY-002*'
    }

    It 'wipes the password on Dispose' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $sec = $Session.DecryptSecret($id, 1, $Session.EncryptSecret($id, (New-PVTestSecureString 'dispose me'), '', $null))
        $sec.Dispose()
        { $sec.Password.Copy() } | Should -Throw   # a method: PowerShell can swallow property-getter exceptions
    }

    It 'never reveals content through ToString' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $sec = $Session.DecryptSecret($id, 1, $Session.EncryptSecret($id, (New-PVTestSecureString 'tostring canary'), 'n', $null))
        "$sec" | Should -Be 'CredentialSecret'
        $sec.Dispose()
    }
}

Describe 'Category' {
    It 'round-trips and trims the name' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $c = [PasswordVault.Core.CategoryInfo]::new(); $c.Name = '  Servers '; $c.Description = 'Windows and Linux'
        $back = $Session.DecryptCategory($id, $Session.EncryptCategory($id, $c))
        $back.Name | Should -Be 'Servers'
        $back.Description | Should -Be 'Windows and Linux'
    }

    It 'rejects an empty or over-long name' {
        $c = [PasswordVault.Core.CategoryInfo]::new(); $c.Name = ''
        { $Session.EncryptCategory([PasswordVault.Core.VaultCrypto]::NewId(), $c) } | Should -Throw '*PV-CRD-020*'
        $c.Name = 'x' * 61
        { $Session.EncryptCategory([PasswordVault.Core.VaultCrypto]::NewId(), $c) } | Should -Throw '*PV-CRD-020*'
    }

    It 'uses the metadata key: a category blob is not a credential blob' {
        $id = [PasswordVault.Core.VaultCrypto]::NewId()
        $c = [PasswordVault.Core.CategoryInfo]::new(); $c.Name = 'Work'
        $b = $Session.EncryptCategory($id, $c)
        { $Session.DecryptSummary($id, 1, $b) } | Should -Throw '*PV-CRY-002*'
    }
}
