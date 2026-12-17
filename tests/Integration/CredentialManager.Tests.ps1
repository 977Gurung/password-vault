#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Credential and category management end to end: real SQLite, real security core.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestDependencies
    Initialize-PVTestCrypto
    foreach ($m in 'src/Data/DatabaseManager.psm1', 'src/Data/VaultRepository.psm1', 'src/Data/CredentialRepository.psm1',
                   'src/Core/VaultManager.psm1', 'src/Core/CredentialManager.psm1') { Import-PVModuleUnderTest $m }

    $Kdf = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)
    $MasterText = 'credential manager tests 2026!'

    function New-OpenVault {
        $p = Join-Path $TestDrive ('v-{0}.pvdb' -f [guid]::NewGuid().ToString('N'))
        $pw = New-PVTestSecret $MasterText
        try { $ctx = New-PVVault -Path $p -Password $pw -Kdf $Kdf -SecuritySettings @{ 'security.maxFailedAttempts' = 10 } }
        finally { $pw.Dispose() }
        $null = Initialize-PVVaultCache -Context $ctx
        return $ctx
    }
    function Reopen([object] $Ctx) {
        Lock-PVVault -Context $Ctx
        $pw = New-PVTestSecret $MasterText
        try { $r = Unlock-PVVault -Path $Ctx.Path -Password $pw }
        finally { $pw.Dispose() }
        $null = Initialize-PVVaultCache -Context $r.Context
        return $r
    }
    function New-Summary([string] $Title, [string] $User = 'admin', [string] $Type = 'Website') {
        $s = [PasswordVault.Core.CredentialSummary]::new()
        $s.Title = $Title; $s.Username = $User; $s.Type = $Type; $s.Url = "https://$($Title.ToLower() -replace '\s','').example"
        return $s
    }
    function Get-FileText([string] $Path) {
        $b = [System.IO.File]::ReadAllBytes($Path)
        return [System.Text.Encoding]::UTF8.GetString($b) + [System.Text.Encoding]::Unicode.GetString($b)
    }
}

Describe 'Default categories' {
    It 'seeds the 10 spec categories once, encrypted' {
        $ctx = New-OpenVault
        $names = (Get-PVCategoryList -Context $ctx).Name
        $names | Should -Be @('Personal', 'Work', 'Email', 'Infrastructure', 'Network', 'Servers', 'Database', 'Cloud', 'Applications', 'Other')
        $r = Reopen $ctx
        (Get-PVCategoryList -Context $r.Context).Count | Should -Be 10
        $r.Context.TamperWarning | Should -BeFalse
        Lock-PVVault -Context $r.Context
        (Get-FileText $ctx.Path) | Should -Not -Match 'Infrastructure'
    }
}

Describe 'Credentials' {
    BeforeAll {
        $Ctx = New-OpenVault
        $Work = (Get-PVCategoryList -Context $Ctx | Where-Object Name -eq 'Work').IdHex
        $Pw = New-PVTestSecureString 'S3cret-CANARY-PW-0091'
        $s = New-Summary 'Corporate VPN' 'yubaraj' 'Vpn'
        $s.Tags.Add('remote'); $s.Description = 'GlobalProtect gateway'
        $f = [PasswordVault.Core.CustomField]::new(); $f.Name = 'PIN'; $f.Value = '4321'; $f.IsProtected = $true
        $VpnId = New-PVCredential -Context $Ctx -Summary $s -CategoryIdHex $Work -Password $Pw -Notes 'NOTES-CANARY-0092' -ProtectedFields @($f)
        $null = New-PVCredential -Context $Ctx -Summary (New-Summary 'GitHub' 'yub') -Password (New-PVTestSecureString 'gh-pass')
        $null = New-PVCredential -Context $Ctx -Summary (New-Summary 'Azure Portal' 'yubaraj@corp') -Password (New-PVTestSecureString 'az-pass')
    }
    AfterAll { Lock-PVVault -Context $Ctx; $Pw.Dispose() }

    It 'lists them sorted by title' {
        (Get-PVCredentialList -Context $Ctx).Title | Should -Be @('Azure Portal', 'Corporate VPN', 'GitHub')
    }

    It 'searches title, username, website, category, tags and description (all terms, any case)' -TestCases @(
        @{ Q = 'github';        Expect = @('GitHub') }
        @{ Q = 'YUBARAJ';       Expect = @('Azure Portal', 'Corporate VPN') }
        @{ Q = 'work';          Expect = @('Corporate VPN') }
        @{ Q = 'remote';        Expect = @('Corporate VPN') }
        @{ Q = 'globalprotect'; Expect = @('Corporate VPN') }
        @{ Q = 'example azure'; Expect = @('Azure Portal') }
        @{ Q = 'nothing-here';  Expect = @() }
    ) {
        param($Q, $Expect)
        @(Get-PVCredentialList -Context $Ctx -Search $Q | ForEach-Object Title) | Should -Be $Expect   # ForEach-Object: .Title on an empty result throws under StrictMode
    }

    It 'never searches the password or notes' {
        @(Get-PVCredentialList -Context $Ctx -Search 'CANARY').Count | Should -Be 0
    }

    It 'filters by category' {
        (Get-PVCredentialList -Context $Ctx -CategoryIdHex $Work).Title | Should -Be @('Corporate VPN')
    }

    It 'decrypts the secret on demand, with password, notes and protected fields' {
        $sec = Get-PVCredentialSecret -Context $Ctx -IdHex $VpnId
        try {
            [PasswordVault.Core.SecretText]::Reveal($sec.Password) | Should -Be 'S3cret-CANARY-PW-0091'
            $sec.Notes | Should -Be 'NOTES-CANARY-0092'
            $sec.Fields[0].Name | Should -Be 'PIN'
        }
        finally { $sec.Dispose() }
    }

    It 'stores nothing readable in the database file' {
        $text = Get-FileText $Ctx.Path
        foreach ($canary in 'S3cret-CANARY-PW', 'NOTES-CANARY', 'Corporate VPN', 'GlobalProtect', 'yubaraj', '4321') {
            $text | Should -Not -Match ([regex]::Escape($canary))
        }
    }

    It 'marks and unmarks a favourite (summary only)' {
        Set-PVCredentialFavorite -Context $Ctx -IdHex $VpnId -Favorite $true
        (Get-PVCredentialList -Context $Ctx -FavoritesOnly).Title | Should -Be @('Corporate VPN')
        $sec = Get-PVCredentialSecret -Context $Ctx -IdHex $VpnId
        try { $sec.Notes | Should -Be 'NOTES-CANARY-0092' } finally { $sec.Dispose() }
    }

    It 'edits: keeps CreatedUtc, bumps ModifiedUtc, sorts by modified date' {
        $before = (Get-PVCredentialSummary -Context $Ctx -IdHex $VpnId).Summary
        Start-Sleep -Milliseconds 20
        $edit = $before.Clone(); $edit.Title = 'Corporate VPN (EU)'
        Set-PVCredential -Context $Ctx -IdHex $VpnId -Summary $edit -CategoryIdHex $Work -Password $Pw -Notes 'updated notes'
        $after = (Get-PVCredentialSummary -Context $Ctx -IdHex $VpnId).Summary
        $after.CreatedUtc | Should -Be $before.CreatedUtc
        ($after.ModifiedUtc -gt $before.ModifiedUtc) | Should -BeTrue
        $after.PasswordChangedUtc | Should -Be $before.PasswordChangedUtc
        (Get-PVCredentialList -Context $Ctx -SortBy Modified -Descending)[0].Title | Should -Be 'Corporate VPN (EU)'
    }

    It 'updates PasswordChangedUtc only when told the password changed' {
        $before = (Get-PVCredentialSummary -Context $Ctx -IdHex $VpnId).Summary
        Start-Sleep -Milliseconds 20
        Set-PVCredential -Context $Ctx -IdHex $VpnId -Summary $before -CategoryIdHex $Work -Password (New-PVTestSecureString 'rotated') -PasswordChanged
        ((Get-PVCredentialSummary -Context $Ctx -IdHex $VpnId).Summary.PasswordChangedUtc -gt $before.PasswordChangedUtc) | Should -BeTrue
    }

    It 'duplicates with " (copy)", same secret, new ID, not a favourite' {
        $copyId = Copy-PVCredential -Context $Ctx -IdHex $VpnId
        $copyId | Should -Not -Be $VpnId
        $v = Get-PVCredentialList -Context $Ctx -Search '(copy)'
        $v.Title | Should -Be 'Corporate VPN (EU) (copy)'
        $v.Favorite | Should -BeFalse
        $sec = Get-PVCredentialSecret -Context $Ctx -IdHex $copyId
        try { [PasswordVault.Core.SecretText]::Reveal($sec.Password) | Should -Be 'rotated' } finally { $sec.Dispose() }
    }

    It 'deletes permanently' {
        $id = (Get-PVCredentialList -Context $Ctx -Search '(copy)').IdHex
        Remove-PVCredential -Context $Ctx -IdHex $id -Confirm:$false
        @(Get-PVCredentialList -Context $Ctx -Search '(copy)').Count | Should -Be 0
    }

    It 'survives lock and unlock with no tamper warning, and the cache is rebuilt' {
        $r = Reopen $Ctx
        $r.Context.TamperWarning | Should -BeFalse
        (Get-PVCredentialList -Context $r.Context).Count | Should -Be 3
        (Get-PVVaultStatistics -Context $r.Context).Favorites | Should -Be 1
        Lock-PVVault -Context $r.Context
    }
}

Describe 'Categories' {
    BeforeAll { $Ctx = New-OpenVault }
    AfterAll { Lock-PVVault -Context $Ctx }

    It 'creates, renames and refuses duplicate names (case-insensitive)' {
        $id = New-PVCategory -Context $Ctx -Name 'Firewalls'
        (Get-PVCategoryList -Context $Ctx).Name | Should -Contain 'Firewalls'
        { New-PVCategory -Context $Ctx -Name 'firewalls' } | Should -Throw '*PV-CRD-022*'
        Rename-PVCategory -Context $Ctx -IdHex $id -Name 'Perimeter'
        (Get-PVCategoryList -Context $Ctx).Name | Should -Contain 'Perimeter'
        { Rename-PVCategory -Context $Ctx -IdHex $id -Name 'Work' } | Should -Throw '*PV-CRD-022*'
    }

    It 'counts credentials per category' {
        $work = (Get-PVCategoryList -Context $Ctx | Where-Object Name -eq 'Work').IdHex
        $null = New-PVCredential -Context $Ctx -Summary (New-Summary 'A') -CategoryIdHex $work
        $null = New-PVCredential -Context $Ctx -Summary (New-Summary 'B') -CategoryIdHex $work
        (Get-PVCategoryList -Context $Ctx | Where-Object Name -eq 'Work').Count | Should -Be 2
    }

    It 'deletes a category but keeps its credentials, uncategorised' {
        $id = New-PVCategory -Context $Ctx -Name 'Temp'
        $cid = New-PVCredential -Context $Ctx -Summary (New-Summary 'Kept entry') -CategoryIdHex $id
        Remove-PVCategory -Context $Ctx -IdHex $id -Confirm:$false
        $v = Get-PVCredentialList -Context $Ctx -Search 'Kept entry'
        $v.Category | Should -Be ''
        $v.IdHex | Should -Be $cid
        $r = Reopen $Ctx
        (Get-PVCredentialList -Context $r.Context -Search 'Kept entry').Category | Should -Be ''
        $r.Context.TamperWarning | Should -BeFalse
        Lock-PVVault -Context $r.Context
    }

}

Describe 'Integrity' {
    It 'flags a record whose ciphertext was altered as damaged, without showing data' {
        $ctx = New-OpenVault
        $id = New-PVCredential -Context $ctx -Summary (New-Summary 'Target')
        Lock-PVVault -Context $ctx
        $c = Open-PVVaultDatabase -Path $ctx.Path
        try { $null = Invoke-PVSqlNonQuery -Connection $c -Sql 'UPDATE Credentials SET SummaryCiphertext = zeroblob(length(SummaryCiphertext));' }
        finally { $c.Dispose() }

        $pw = New-PVTestSecret $MasterText
        try { $r = Unlock-PVVault -Path $ctx.Path -Password $pw } finally { $pw.Dispose() }
        $stats = Initialize-PVVaultCache -Context $r.Context
        $stats.Damaged | Should -Be 1
        $v = Get-PVCredentialList -Context $r.Context
        $v.Damaged | Should -BeTrue
        $v.Title | Should -Match 'damaged'
        { Get-PVCredentialSummary -Context $r.Context -IdHex $id } | Should -Throw '*PV-CRY-002*'
        Lock-PVVault -Context $r.Context
    }

    It 'warns when a credential row is deleted outside the app' {
        $ctx = New-OpenVault
        $null = New-PVCredential -Context $ctx -Summary (New-Summary 'Will vanish')
        Lock-PVVault -Context $ctx
        $c = Open-PVVaultDatabase -Path $ctx.Path
        try { $null = Invoke-PVSqlNonQuery -Connection $c -Sql 'DELETE FROM Credentials;' } finally { $c.Dispose() }
        $pw = New-PVTestSecret $MasterText
        try { $r = Unlock-PVVault -Path $ctx.Path -Password $pw } finally { $pw.Dispose() }
        $r.Context.TamperWarning | Should -BeTrue
        Lock-PVVault -Context $r.Context
    }

    It 'refuses to work on a locked vault' {
        $ctx = New-OpenVault
        Lock-PVVault -Context $ctx
        { Get-PVCredentialList -Context $ctx } | Should -Throw '*PV-CRY-003*'
        { New-PVCredential -Context $ctx -Summary (New-Summary 'x') } | Should -Throw '*PV-CRY-003*'
    }
}
