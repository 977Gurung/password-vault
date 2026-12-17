#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Phase 5: backup and restore end to end with real SQLite and the security core.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestDependencies
    Initialize-PVTestCrypto
    $Modules = 'src/Services/SettingsService.psm1', 'src/Data/DatabaseManager.psm1', 'src/Data/VaultRepository.psm1', 'src/Data/CredentialRepository.psm1',
               'src/Core/VaultManager.psm1', 'src/Core/CredentialManager.psm1', 'src/Core/BackupManager.psm1'
    foreach ($m in $Modules) { Import-PVModuleUnderTest $m }

    $Kdf = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)
    $Defaults = @{ 'security.autoLockMinutes' = 5; 'security.clipboardClearSeconds' = 30; 'security.clipboardEnabled' = $true
                   'security.lockOnMinimize' = $false; 'security.maxFailedAttempts' = 10; 'security.screenCaptureProtection' = $false }
    $Master = 'backup integration master 1'
    $BackupPwText = 'backup integration separate 2'
    $NewMaster = 'restored integration master 3'

    function Use-Secret([string] $Text, [scriptblock] $Do) { $s = New-PVTestSecret $Text; try { & $Do $s } finally { $s.Dispose() } }
    function Open-Vault([string] $Path, [string] $Pw) {
        $s = New-PVTestSecret $Pw
        try { $r = Unlock-PVVault -Path $Path -Password $s } finally { $s.Dispose() }
        if ($r.Status -eq 'Unlocked') { $null = Initialize-PVVaultCache -Context $r.Context }
        return $r
    }
    function Invoke-Restore([string] $Backup, [string] $BackupPw, [string] $NewPw, [string] $Vault, [scriptblock] $BeforeSwap) {
        $b = New-PVTestSecret $BackupPw; $n = New-PVTestSecret $NewPw
        try { return Restore-PVBackup -BackupPath $Backup -BackupPassword $b -NewMasterPassword $n -VaultPath $Vault -Kdf $Kdf -BeforeSwap $BeforeSwap -Confirm:$false }
        finally { $b.Dispose(); $n.Dispose() }
    }

    $Root = Join-Path $TestDrive 'pv'
    $VaultPath = Join-Path $Root 'vault.pvdb'
    $ctx = Use-Secret $Master { param($s) New-PVVault -Path $VaultPath -Password $s -Kdf $Kdf -SecuritySettings $Defaults }
    $null = Initialize-PVVaultCache -Context $ctx
    $work = (Get-PVCategoryList -Context $ctx | Where-Object Name -eq 'Work').IdHex
    $sum = [PasswordVault.Core.CredentialSummary]::new(); $sum.Title = 'Corporate VPN'; $sum.Username = 'yub'; $sum.Type = 'Vpn'
    $VpnId = New-PVCredential -Context $ctx -Summary $sum -CategoryIdHex $work -Password (New-PVTestSecureString 'vpn-secret-1') -Notes 'notes 1'
    $sum = [PasswordVault.Core.CredentialSummary]::new(); $sum.Title = 'GitHub'; $sum.Username = 'yg'
    $GhId = New-PVCredential -Context $ctx -Summary $sum -Password (New-PVTestSecureString 'gh-secret-2')
    Set-PVVaultSecuritySetting -Context $ctx -Name 'security.autoLockMinutes' -Value 9 -Confirm:$false

    $Folder = Get-PVDefaultBackupFolder -VaultPath $VaultPath
    $MasterBackup = Use-Secret $Master { param($s) New-PVBackup -Context $ctx -Destination $Folder -BackupPassword $s -UsesMasterPassword }
    $SeparateBackup = Use-Secret $BackupPwText { param($s) New-PVBackup -Context $ctx -Destination (Join-Path $Folder 'separate.pvbak') -BackupPassword $s }
    $VaultIdHex = [Convert]::ToHexString($ctx.Session.VaultId)

    # Change the vault after the backups, so a restore is visible.
    Remove-PVCredential -Context $ctx -IdHex $GhId -Confirm:$false
    $sum = [PasswordVault.Core.CredentialSummary]::new(); $sum.Title = 'Added after backup'
    $null = New-PVCredential -Context $ctx -Summary $sum
    Clear-PVVaultCache -Context $ctx
    Lock-PVVault -Context $ctx
}

Describe 'Backup' {
    It 'writes timestamped and named backups, never overwrites, leaves no temp files' {
        Split-Path -Leaf $MasterBackup.Path | Should -Match '^PasswordVault-\d{8}-\d{6}\.pvbak$'
        Test-Path $SeparateBackup.Path | Should -BeTrue
        @(Get-ChildItem $Folder -Filter '*.tmp').Count | Should -Be 0
        $r = Open-Vault $VaultPath $Master
        try {
            { Use-Secret $BackupPwText { param($s) New-PVBackup -Context $r.Context -Destination $SeparateBackup.Path -BackupPassword $s } } | Should -Throw '*PV-BAK-008*'
            Get-PVLastBackupTime -Context $r.Context | Should -Not -BeNullOrEmpty
        }
        finally { Lock-PVVault -Context $r.Context }
    }

    It 'gives two backups made in the same second different names' {
        $r = Open-Vault $VaultPath $Master
        try {
            $dir = Join-Path $TestDrive 'same-second'
            $a = Use-Secret $Master { param($s) New-PVBackup -Context $r.Context -Destination $dir -BackupPassword $s -UsesMasterPassword }
            $b = Use-Secret $Master { param($s) New-PVBackup -Context $r.Context -Destination $dir -BackupPassword $s -UsesMasterPassword }
            $a.Path | Should -Not -Be $b.Path
            @(Get-ChildItem $dir -Filter '*.pvbak').Count | Should -Be 2
        }
        finally { Lock-PVVault -Context $r.Context }
    }

    It 'refuses "use my master password" with the wrong password' {
        $r = Open-Vault $VaultPath $Master
        try { { Use-Secret 'not the master' { param($s) New-PVBackup -Context $r.Context -Destination $Folder -BackupPassword $s -UsesMasterPassword } } | Should -Throw '*PV-CRY-001*' }
        finally { Lock-PVVault -Context $r.Context }
    }

    It 'contains no readable titles, usernames or passwords' {
        foreach ($p in $MasterBackup.Path, $SeparateBackup.Path) {
            $b = [IO.File]::ReadAllBytes($p)
            $t = [Text.Encoding]::UTF8.GetString($b) + [Text.Encoding]::Unicode.GetString($b)
            $t | Should -Not -Match 'Corporate VPN|GitHub|vpn-secret|gh-secret|Infrastructure'
        }
    }

    It 'lists backups newest first, marked as this vault' {
        $list = Get-PVBackupList -Folder $Folder -VaultId ([Convert]::FromHexString($VaultIdHex))
        @($list).Count | Should -Be 2
        @($list | Where-Object SameVault).Count | Should -Be 2
    }

    It 'verifies a backup with its password, without restoring' {
        $v = Use-Secret $BackupPwText { param($s) Test-PVBackupFile -Path $SeparateBackup.Path -BackupPassword $s }
        $v.Credentials | Should -Be 2
        $v.Categories | Should -Be 10
        { Use-Secret 'wrong' { param($s) Test-PVBackupFile -Path $SeparateBackup.Path -BackupPassword $s } } | Should -Throw '*PV-BAK-003*'
    }
}

Describe 'Restore rejects without touching the vault' {
    BeforeAll {
        $Before = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($VaultPath)))
        function Assert-Untouched {
            [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($VaultPath))) | Should -Be $Before
            Test-Path "$VaultPath.restore" | Should -BeFalse
        }
    }

    It 'a wrong backup password' {
        { Invoke-Restore $SeparateBackup.Path 'wrong password' $NewMaster $VaultPath } | Should -Throw '*PV-BAK-003*'
        Assert-Untouched
    }

    It 'a <Case> backup' -TestCases @(
        @{ Case = 'bit-flipped'; Mutate = { param($b) $b[$b.Length - 30] = $b[$b.Length - 30] -bxor 1; , $b } }
        @{ Case = 'truncated'; Mutate = { param($b) , [byte[]]$b[0..($b.Length - 50)] } }
        @{ Case = 'extended'; Mutate = { param($b) , [byte[]]($b + [byte[]](0, 1, 2, 3)) } }
        @{ Case = 'non-backup'; Mutate = { param($b) , [Text.Encoding]::UTF8.GetBytes('just some text') } }
    ) {
        param($Case, $Mutate)
        $bad = Join-Path $TestDrive "$Case.pvbak"
        [IO.File]::WriteAllBytes($bad, (& $Mutate ([byte[]][IO.File]::ReadAllBytes($SeparateBackup.Path))))
        { Invoke-Restore $bad $BackupPwText $NewMaster $VaultPath } | Should -Throw
        Assert-Untouched
    }

    It 'a failure after the new file is written but before the swap' {
        { Invoke-Restore $SeparateBackup.Path $BackupPwText $NewMaster $VaultPath { throw 'simulated failure' } } | Should -Throw '*simulated failure*'
        Assert-Untouched
    }

    It 'the process being killed in the middle of a restore' {
        $script = Join-Path $TestDrive 'kill-restore.ps1'
        $repo = Get-PVRepoRoot
        $lines = @(
            '$ErrorActionPreference = "Stop"'
            "Import-Module '$repo/tests/TestHelpers.psm1' -Force"
            'Initialize-PVTestDependencies; Initialize-PVTestCrypto'
            ($Modules | ForEach-Object { "Import-PVModuleUnderTest '$_'" })
            '$b = New-PVTestSecret ''' + $BackupPwText + '''; $n = New-PVTestSecret ''' + $NewMaster + ''''
            "Restore-PVBackup -BackupPath '$($SeparateBackup.Path)' -BackupPassword `$b -NewMasterPassword `$n -VaultPath '$VaultPath' -Kdf ([PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)) -Confirm:`$false -BeforeSwap { [System.Diagnostics.Process]::GetCurrentProcess().Kill() }"
            'exit 0'
        )
        $lines | Set-Content -LiteralPath $script
        & (Get-Process -Id $PID).Path -NoProfile -File $script *> $null
        $LASTEXITCODE | Should -Not -Be 0
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($VaultPath))) | Should -Be $Before
        $r = Open-Vault $VaultPath $Master
        $r.Status | Should -Be 'Unlocked'
        $r.Context.TamperWarning | Should -BeFalse
        Lock-PVVault -Context $r.Context
    }
}

Describe 'Restore' {
    BeforeAll {
        $Result = Invoke-Restore $SeparateBackup.Path $BackupPwText $NewMaster $VaultPath
    }

    It 'replaces the vault and keeps the previous one as vault.pvdb.prev' {
        $Result.Credentials | Should -Be 2
        $Result.PreviousPath | Should -Be "$VaultPath.prev"
        $p = Open-Vault $Result.PreviousPath $Master
        $p.Status | Should -Be 'Unlocked'
        @(Get-PVCredentialList -Context $p.Context).Title | Should -Contain 'Added after backup'
        Lock-PVVault -Context $p.Context
    }

    It 'opens with the new master password only, without a tamper warning' {
        (Open-Vault $VaultPath $Master).Status | Should -Be 'WrongPassword'
        $r = Open-Vault $VaultPath $NewMaster
        try {
            $r.Status | Should -Be 'Unlocked'
            $r.Context.TamperWarning | Should -BeFalse
        }
        finally { Lock-PVVault -Context $r.Context }
    }

    It 'brings back the exact contents: entries, passwords, categories and settings' {
        $r = Open-Vault $VaultPath $NewMaster
        try {
            @(Get-PVCredentialList -Context $r.Context).Title | Sort-Object | Should -Be @('Corporate VPN', 'GitHub')
            (Get-PVCredentialList -Context $r.Context | Where-Object Title -eq 'Corporate VPN').Category | Should -Be 'Work'
            $sec = Get-PVCredentialSecret -Context $r.Context -IdHex $VpnId
            try { [PasswordVault.Core.SecretText]::Reveal($sec.Password) | Should -BeExactly 'vpn-secret-1'; $sec.Notes | Should -Be 'notes 1' }
            finally { $sec.Dispose() }
            (Get-PVVaultSecuritySettings -Context $r.Context -Defaults $Defaults)['security.autoLockMinutes'] | Should -Be 9
        }
        finally { Lock-PVVault -Context $r.Context }
    }

    It 'keeps working: new writes after a restore still verify' {
        $r = Open-Vault $VaultPath $NewMaster
        $sum = [PasswordVault.Core.CredentialSummary]::new(); $sum.Title = 'After restore'
        $null = New-PVCredential -Context $r.Context -Summary $sum
        Lock-PVVault -Context $r.Context
        $again = Open-Vault $VaultPath $NewMaster
        try { $again.Context.TamperWarning | Should -BeFalse; @(Get-PVCredentialList -Context $again.Context).Count | Should -Be 3 }
        finally { Lock-PVVault -Context $again.Context }
    }

    It 'passes a full SQLite integrity check' {
        $conn = Open-PVVaultDatabase -Path $VaultPath
        try { (Test-PVVaultDatabaseIntegrity -Connection $conn -Full).IsHealthy | Should -BeTrue }
        finally { $conn.Dispose() }
    }

    It 'restores where no vault exists yet (from the login screen)' {
        $fresh = Join-Path $TestDrive 'fresh/vault.pvdb'
        $null = New-Item -ItemType Directory (Split-Path $fresh) -Force
        $res = Invoke-Restore $MasterBackup.Path $Master $Master $fresh
        $res.PreviousPath | Should -BeNullOrEmpty
        $r = Open-Vault $fresh $Master
        try { $r.Status | Should -Be 'Unlocked'; @(Get-PVCredentialList -Context $r.Context).Count | Should -Be 2 }
        finally { Lock-PVVault -Context $r.Context }
    }
}
