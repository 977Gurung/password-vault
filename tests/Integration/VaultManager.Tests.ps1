#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    End-to-end vault lifecycle against real SQLite and the real security core:
    create, unlock, wrong password, throttling, tamper detection, change password, lock.
    Needs: Restore-Dependencies.ps1 and Build-Core.ps1.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestDependencies
    Initialize-PVTestCrypto
    Import-PVModuleUnderTest 'src/Data/DatabaseManager.psm1'
    Import-PVModuleUnderTest 'src/Data/VaultRepository.psm1'
    Import-PVModuleUnderTest 'src/Core/VaultManager.psm1'

    $Kdf = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)
    $Defaults = @{
        'security.autoLockMinutes' = 5; 'security.clipboardClearSeconds' = 30; 'security.clipboardEnabled' = $true
        'security.lockOnMinimize' = $false; 'security.maxFailedAttempts' = 10; 'security.screenCaptureProtection' = $false
    }
    $PasswordText = 'integration master passphrase 2026!'

    function New-TestVault {
        $p = Join-Path $TestDrive ('vault-{0}.pvdb' -f [guid]::NewGuid().ToString('N'))
        $pw = New-PVTestSecret $PasswordText
        try { $ctx = New-PVVault -Path $p -Password $pw -Kdf $Kdf -SecuritySettings $Defaults }
        finally { $pw.Dispose() }
        Lock-PVVault -Context $ctx
        return $p
    }
    function Invoke-Unlock([string] $Path, [string] $Text) {
        $pw = New-PVTestSecret $Text
        try { return Unlock-PVVault -Path $Path -Password $pw }
        finally { $pw.Dispose() }
    }
    function Invoke-Sql([string] $Path, [string] $Sql, [hashtable] $Parameters = @{}) {
        $c = Open-PVVaultDatabase -Path $Path
        try { return Invoke-PVSqlNonQuery -Connection $c -Sql $Sql -Parameters $Parameters }
        finally { $c.Dispose() }
    }
    function Get-Events([string] $Path) {
        $c = Open-PVVaultDatabase -Path $Path
        try { return @(Get-PVSecurityEvents -Connection $c -Last 100) }
        finally { $c.Dispose() }
    }
}

Describe 'Creating a vault' {
    It 'writes the header, seeds the security settings and records VaultCreated' {
        $p = New-TestVault
        $c = Open-PVVaultDatabase -Path $p
        try {
            $h = Get-PVVaultHeader -Connection $c
            $h.VaultId.Length | Should -Be 16
            $h.KdfParametersJson | Should -Be $Kdf.ToJson()
            $h.ManifestMac.Length | Should -Be 32
            @([byte[]]$h.ManifestMac | Where-Object { $_ -ne 0 }).Count | Should -BeGreaterThan 0
            $s = Get-PVVaultSettings -Connection $c
            $s['security.autoLockMinutes'] | Should -Be '5'
            $s['security.clipboardEnabled'] | Should -Be 'true'
        }
        finally { $c.Dispose() }
        (Get-Events $p).EventType | Should -Contain 'VaultCreated'
    }

    It 'never writes the master password, or anything derived in plaintext, to the file' {
        $p = New-TestVault
        $bytes = [System.IO.File]::ReadAllBytes($p)
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        $utf16 = [System.Text.Encoding]::Unicode.GetString($bytes)
        $ascii | Should -Not -Match ([regex]::Escape($PasswordText))
        $utf16 | Should -Not -Match ([regex]::Escape($PasswordText))
    }

    It 'leaves no file behind when creation fails' {
        $p = Join-Path $TestDrive 'failing.pvdb'
        $pw = New-PVTestSecret $PasswordText
        try {
            # A 65-character setting name breaks the schema's CHECK constraint partway through.
            { New-PVVault -Path $p -Password $pw -Kdf $Kdf -SecuritySettings @{ ('n' * 65) = 'v' } } | Should -Throw
        }
        finally { $pw.Dispose() }
        Test-Path -LiteralPath $p | Should -BeFalse
    }
}

Describe 'Unlocking' {
    It 'unlocks with the right password, verifies the manifest and records UnlockSuccess' {
        $p = New-TestVault
        $r = Invoke-Unlock $p $PasswordText
        $r.Status | Should -Be 'Unlocked'
        $r.Context.TamperWarning | Should -BeFalse
        $r.Context.Session.IsUnlocked | Should -BeTrue
        Lock-PVVault -Context $r.Context
        (Get-Events $p).EventType | Should -Contain 'UnlockSuccess'
    }

    It 'rejects a wrong password, counts it and records UnlockFailure' {
        $p = New-TestVault
        $r = Invoke-Unlock $p 'wrong password entirely'
        $r.Status | Should -Be 'WrongPassword'
        $r.FailedAttempts | Should -Be 1
        $r.Context | Should -BeNullOrEmpty
        (Get-Events $p)[0].EventType | Should -Be 'UnlockFailure'
    }

    It 'applies the progressive delay from the 3rd failure, and refuses early attempts without deriving' {
        $p = New-TestVault
        1..3 | ForEach-Object { $null = Invoke-Unlock $p 'nope nope nope' }
        $status = Get-PVUnlockStatus -Path $p
        $status.FailedAttempts | Should -Be 3
        ($status.RetryAfterSeconds -ge 1) | Should -BeTrue

        # Even the right password is refused while throttled.
        $r = Invoke-Unlock $p $PasswordText
        $r.Status | Should -Be 'Throttled'
    }

    It 'keeps the throttle across restarts (stored in the vault)' {
        $p = New-TestVault
        Invoke-Sql $p "UPDATE UnlockThrottle SET FailedAttempts = 6, LastFailureUtc = @t;" @{ t = [DateTime]::UtcNow.ToString('o') }
        (Get-PVUnlockStatus -Path $p).RetryAfterSeconds | Should -BeGreaterThan 5
    }

    It 'resets the counter after a successful unlock' {
        $p = New-TestVault
        $null = Invoke-Unlock $p 'wrong one'
        $r = Invoke-Unlock $p $PasswordText
        $r.Status | Should -Be 'Unlocked'
        Lock-PVVault -Context $r.Context
        (Get-PVUnlockStatus -Path $p).FailedAttempts | Should -Be 0
    }

    It 'reports TooManyAttempts at the configured maximum' {
        $p = New-TestVault
        Invoke-Sql $p "UPDATE ApplicationSettings SET SettingValue = '2' WHERE SettingName = 'security.maxFailedAttempts';"
        $null = Invoke-Unlock $p 'wrong 1'
        (Invoke-Unlock $p 'wrong 2').Status | Should -Be 'TooManyAttempts'
    }
}

Describe 'Tamper detection' {
    It 'warns when a security setting was changed outside the app' {
        $p = New-TestVault
        Invoke-Sql $p "UPDATE ApplicationSettings SET SettingValue = '1440' WHERE SettingName = 'security.autoLockMinutes';"
        $r = Invoke-Unlock $p $PasswordText
        $r.Status | Should -Be 'Unlocked'
        $r.Context.TamperWarning | Should -BeTrue
        Lock-PVVault -Context $r.Context
        (Get-Events $p).EventType | Should -Contain 'TamperDetected'
    }

    It 'warns when a row was inserted outside the app' {
        $p = New-TestVault
        $g = { $b = [byte[]]::new($args[0]); [System.Security.Cryptography.RandomNumberGenerator]::Fill($b); , $b }
        Invoke-Sql $p 'INSERT INTO Categories (CategoryID, NameCiphertext, NameNonce, NameTag) VALUES (@a, @b, @c, @d);' @{
            a = (& $g 16); b = (& $g 64); c = (& $g 12); d = (& $g 16) }
        $r = Invoke-Unlock $p $PasswordText
        $r.Context.TamperWarning | Should -BeTrue
        Lock-PVVault -Context $r.Context
    }

    It 'treats an altered wrapped key as a wrong password (no oracle)' {
        $p = New-TestVault
        Invoke-Sql $p 'UPDATE VaultMetadata SET EncryptedDEK = @x;' @{ x = [byte[]]::new(32) }
        (Invoke-Unlock $p $PasswordText).Status | Should -Be 'WrongPassword'
    }

    It 'refuses weakened KDF parameters' {
        $p = New-TestVault
        Invoke-Sql $p "UPDATE VaultMetadata SET KDFParameters = '{""alg"":""argon2id"",""v"":19,""m"":1024,""t"":1,""p"":1}';"
        { Invoke-Unlock $p $PasswordText } | Should -Throw '*PV-CRY-03*'
    }
}

Describe 'Changing the master password' {
    It 'persists the new wrap: old password fails, new one works, event recorded' {
        $p = New-TestVault
        $r = Invoke-Unlock $p $PasswordText
        $old = New-PVTestSecret $PasswordText
        $new = New-PVTestSecret 'a brand new master passphrase 77'
        try { Set-PVMasterPassword -Context $r.Context -CurrentPassword $old -NewPassword $new }
        finally { $old.Dispose(); $new.Dispose(); Lock-PVVault -Context $r.Context }

        (Invoke-Unlock $p $PasswordText).Status | Should -Be 'WrongPassword'
        $ok = Invoke-Unlock $p 'a brand new master passphrase 77'
        $ok.Status | Should -Be 'Unlocked'
        $ok.Context.TamperWarning | Should -BeFalse
        Lock-PVVault -Context $ok.Context
        (Get-Events $p).EventType | Should -Contain 'PasswordChanged'
    }
}

Describe 'Locking' {
    It 'wipes the session and records Lock' {
        $p = New-TestVault
        $r = Invoke-Unlock $p $PasswordText
        Lock-PVVault -Context $r.Context
        $r.Context.Session.IsUnlocked | Should -BeFalse
        (Get-Events $p)[0].EventType | Should -Be 'Lock'
        { Lock-PVVault -Context $r.Context } | Should -Not -Throw
    }
}
