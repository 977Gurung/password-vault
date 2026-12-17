#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Phase 4: password health and vault security settings, real SQLite and security core.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestDependencies
    Initialize-PVTestCrypto
    foreach ($m in 'src/Services/SettingsService.psm1', 'src/Data/DatabaseManager.psm1', 'src/Data/VaultRepository.psm1',
                   'src/Data/CredentialRepository.psm1', 'src/Core/VaultManager.psm1', 'src/Core/CredentialManager.psm1') { Import-PVModuleUnderTest $m }

    $Kdf = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)
    $MasterText = 'health and settings tests 2026!'
    $Defaults = @{
        'security.autoLockMinutes' = 5; 'security.clipboardClearSeconds' = 30; 'security.clipboardEnabled' = $true
        'security.lockOnMinimize' = $false; 'security.maxFailedAttempts' = 10; 'security.screenCaptureProtection' = $false
    }

    function New-OpenVault {
        $p = Join-Path $TestDrive ('v-{0}.pvdb' -f [guid]::NewGuid().ToString('N'))
        $pw = New-PVTestSecret $MasterText
        try { $ctx = New-PVVault -Path $p -Password $pw -Kdf $Kdf -SecuritySettings $Defaults }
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
    function Add-Cred([object] $Ctx, [string] $Title, $Password, [string] $User = 'admin', [string] $Type = 'Website', [string] $Url = 'https://x.example') {
        $s = [PasswordVault.Core.CredentialSummary]::new()
        $s.Title = $Title; $s.Username = $User; $s.Type = $Type; $s.Url = $Url
        $ss = if ($null -ne $Password) { New-PVTestSecureString $Password } else { $null }
        return New-PVCredential -Context $Ctx -Summary $s -Password $ss
    }
}

Describe 'Password health' {
    BeforeAll {
        $Ctx = New-OpenVault
        $Ids = @{
            Bank   = Add-Cred $Ctx 'Bank' 'Summer2023!'
            Shop   = Add-Cred $Ctx 'Shop' 'summer2024?'
            MailA  = Add-Cred $Ctx 'Mail A' 'correct horse battery staple 77'
            MailB  = Add-Cred $Ctx 'Mail B' 'correct horse battery staple 77' -Type 'Email'
            Router = Add-Cred $Ctx 'Router' 'abc' -User '' -Type 'NetworkDevice'
            NoPw   = Add-Cred $Ctx 'Site no pw' $null -Url ''
            Fine   = Add-Cred $Ctx 'Fine' 'Xk#9vL2!qR7$mZ4wT8'
            Note   = Add-Cred $Ctx 'Note' $null -User '' -Type 'SecureNote' -Url ''
        }
        $H = Get-PVPasswordHealth -Context $Ctx
        function Kinds([string] $Key) { $i = @($H.Items | Where-Object IdHex -eq $Ids[$Key]); if ($i.Count) { return @($i[0].Kinds) } return @() }
    }
    AfterAll { if (Get-Variable -Name Ctx -ErrorAction SilentlyContinue) { Lock-PVVault -Context $Ctx } }

    It 'checks every entry' { $H.Checked | Should -Be 8 }
    It 'finds weak passwords and missing usernames' { Kinds 'Router' | Should -Be @('Weak', 'MissingUsername') }
    It 'finds exact duplicates' { Kinds 'MailA' | Should -Contain 'Duplicate'; Kinds 'MailB' | Should -Contain 'Duplicate' }
    It 'finds likely reuse' { Kinds 'Bank' | Should -Contain 'LikelyReused'; Kinds 'Shop' | Should -Contain 'LikelyReused' }
    It 'finds a website login with no password and no address' { Kinds 'NoPw' | Should -Be @('NoPassword', 'MissingUrl') }
    It 'leaves good entries and secure notes alone' { @(Kinds 'Fine').Count | Should -Be 0; @(Kinds 'Note').Count | Should -Be 0 }
    It 'returns no password text' {
        ($H | ConvertTo-Json -Depth 5) | Should -Not -Match 'correct horse|Summer2023|Xk#9'
    }
    It 'reports old passwords by last change date' {
        $Ctx.Credentials[$Ids.Fine].Summary.PasswordChangedUtc = [DateTime]::UtcNow.AddDays(-400)
        $h2 = Get-PVPasswordHealth -Context $Ctx -MaxAgeDays 365
        @($h2.Items | Where-Object IdHex -eq $Ids.Fine)[0].Kinds | Should -Be @('Old')
    }
    It 'works on an empty vault' {
        $e = New-OpenVault
        try { @((Get-PVPasswordHealth -Context $e).Items).Count | Should -Be 0 }
        finally { Lock-PVVault -Context $e }
    }
}

Describe 'Vault security settings' {
    It 'starts from the defaults stored at creation' {
        $ctx = New-OpenVault
        try {
            $s = Get-PVVaultSecuritySettings -Context $ctx -Defaults $Defaults
            $s['security.autoLockMinutes'] | Should -Be 5
            $s['security.clipboardEnabled'] | Should -BeTrue
        }
        finally { Lock-PVVault -Context $ctx }
    }

    It 'stores typed values, keeps them across unlocks, and the manifest still verifies' {
        $ctx = New-OpenVault
        Set-PVVaultSecuritySetting -Context $ctx -Name 'security.autoLockMinutes' -Value 15
        Set-PVVaultSecuritySetting -Context $ctx -Name 'security.clipboardEnabled' -Value $false
        $r = Reopen $ctx
        try {
            $r.Context.TamperWarning | Should -BeFalse
            $s = Get-PVVaultSecuritySettings -Context $r.Context -Defaults $Defaults
            $s['security.autoLockMinutes'] | Should -BeExactly 15
            $s['security.clipboardEnabled'] | Should -BeExactly $false
        }
        finally { Lock-PVVault -Context $r.Context }
    }

    It 'refuses out-of-range values and non-security names' {
        $ctx = New-OpenVault
        try {
            { Set-PVVaultSecuritySetting -Context $ctx -Name 'security.autoLockMinutes' -Value 0 } | Should -Throw '*PV-SET-004*'
            { Set-PVVaultSecuritySetting -Context $ctx -Name 'ui.theme' -Value 'Dark' } | Should -Throw '*PV-SET-006*'
        }
        finally { Lock-PVVault -Context $ctx }
    }

    It 'flags a setting edited outside the app as tampering' {
        $ctx = New-OpenVault
        $path = $ctx.Path
        Lock-PVVault -Context $ctx
        $conn = Open-PVVaultDatabase -Path $path
        try { $null = Invoke-PVSqlNonQuery -Connection $conn -Sql "UPDATE ApplicationSettings SET SettingValue = '1440' WHERE SettingName = 'security.autoLockMinutes';" }
        finally { $conn.Dispose() }
        $pw = New-PVTestSecret $MasterText
        try { $r = Unlock-PVVault -Path $path -Password $pw }
        finally { $pw.Dispose() }
        try { $r.Context.TamperWarning | Should -BeTrue }
        finally { Lock-PVVault -Context $r.Context }
    }
}
