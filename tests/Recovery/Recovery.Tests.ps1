#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Spec 11, recovery testing, with real SQLite and real process kills:
      - interrupted database writes      (process killed inside a transaction, and just after commit)
      - application crashes             (left-over restore file, vault still opens)
      - backup portability              (nothing machine- or user-specific inside a backup)
    "Recovery after Windows restart" is a manual check (docs/Phase7-Report.md): after a
    restart the vault must open as it was at the last completed write.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestDependencies
    Initialize-PVTestCrypto
    $Modules = 'src/Services/SettingsService.psm1', 'src/Data/DatabaseManager.psm1', 'src/Data/VaultRepository.psm1', 'src/Data/CredentialRepository.psm1',
               'src/Core/VaultManager.psm1', 'src/Core/CredentialManager.psm1', 'src/Core/BackupManager.psm1'
    foreach ($m in $Modules) { Import-PVModuleUnderTest $m }
    $Repo = Get-PVRepoRoot
    $Kdf = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)
    $Master = 'recovery tests master 2026'

    function New-TestVault([string] $Name) {
        $path = Join-Path $TestDrive "$Name/vault.pvdb"
        $pw = New-PVTestSecret $Master
        try { $ctx = New-PVVault -Path $path -Password $pw -Kdf $Kdf -SecuritySettings @{ 'security.maxFailedAttempts' = 10 } }
        finally { $pw.Dispose() }
        $null = Initialize-PVVaultCache -Context $ctx
        $s = [PasswordVault.Core.CredentialSummary]::new(); $s.Title = 'Existing entry'
        $null = New-PVCredential -Context $ctx -Summary $s -Password (New-PVTestSecureString 'existing-secret')
        Clear-PVVaultCache -Context $ctx
        Lock-PVVault -Context $ctx
        return $path
    }
    function Open-Vault([string] $Path) {
        $pw = New-PVTestSecret $Master
        try { $r = Unlock-PVVault -Path $Path -Password $pw } finally { $pw.Dispose() }
        if ($r.Status -eq 'Unlocked') { $null = Initialize-PVVaultCache -Context $r.Context }
        return $r
    }
    # Runs a child pwsh that unlocks the vault, adds a credential and kills itself at the given point.
    function Invoke-KilledWrite([string] $Path, [ValidateSet('InsideTransaction', 'AfterCommit')][string] $When) {
        $script = Join-Path $TestDrive ('kill-{0}.ps1' -f [guid]::NewGuid().ToString('N').Substring(0, 6))
        $kill = '[System.Diagnostics.Process]::GetCurrentProcess().Kill()'
        $lines = @(
            '$ErrorActionPreference = "Stop"'
            "Import-Module '$Repo/tests/TestHelpers.psm1' -Force"
            'Initialize-PVTestDependencies; Initialize-PVTestCrypto'
            ($Modules | ForEach-Object { "Import-PVModuleUnderTest '$_'" })
            "`$pw = New-PVTestSecret '$Master'"
            "`$r = Unlock-PVVault -Path '$Path' -Password `$pw"
            '$null = Initialize-PVVaultCache -Context $r.Context'
            '$s = [PasswordVault.Core.CredentialSummary]::new(); $s.Title = "Interrupted entry"'
            '$id = [PasswordVault.Core.VaultCrypto]::NewId()'
            '$sb = $r.Context.Session.EncryptSummary($id, $s); $pb = $r.Context.Session.EncryptSecret($id, $null, "", $null)'
            $(if ($When -eq 'InsideTransaction') {
                "Invoke-PVVaultWrite -Context `$r.Context -Write { param(`$c) Save-PVCredentialRow -Connection `$c -Id `$id -CategoryId `$null -SummaryBlob `$sb -PrivateBlob `$pb; $kill }"
            } else {
                "Invoke-PVVaultWrite -Context `$r.Context -Write { param(`$c) Save-PVCredentialRow -Connection `$c -Id `$id -CategoryId `$null -SummaryBlob `$sb -PrivateBlob `$pb }; $kill"
            })
            'exit 0'
        )
        $lines | Set-Content -LiteralPath $script
        & (Get-Process -Id $PID).Path -NoProfile -File $script *> $null
        return $LASTEXITCODE
    }
}

Describe 'Interrupted database writes' {
    It 'a process killed inside a transaction leaves the vault as it was before the write' {
        $path = New-TestVault 'inside'
        Invoke-KilledWrite -Path $path -When InsideTransaction | Should -Not -Be 0
        $conn = Open-PVVaultDatabase -Path $path      # SQLite rolls the hot journal back here
        try { (Test-PVVaultDatabaseIntegrity -Connection $conn -Full).IsHealthy | Should -BeTrue }
        finally { $conn.Dispose() }
        $r = Open-Vault $path
        try {
            $r.Status | Should -Be 'Unlocked'
            $r.Context.TamperWarning | Should -BeFalse
            @(Get-PVCredentialList -Context $r.Context).Title | Should -Be @('Existing entry')
        }
        finally { Lock-PVVault -Context $r.Context }
        Test-Path "$path-journal" | Should -BeFalse
    }

    It 'a process killed straight after a commit keeps the completed write' {
        $path = New-TestVault 'after'
        Invoke-KilledWrite -Path $path -When AfterCommit | Should -Not -Be 0
        $r = Open-Vault $path
        try {
            $r.Status | Should -Be 'Unlocked'
            $r.Context.TamperWarning | Should -BeFalse
            @(Get-PVCredentialList -Context $r.Context).Title | Sort-Object | Should -Be @('Existing entry', 'Interrupted entry')
        }
        finally { Lock-PVVault -Context $r.Context }
    }
}

Describe 'Application crashes' {
    It 'a restore still works when a crashed restore left its temporary file behind' {
        $path = New-TestVault 'stale'
        $r = Open-Vault $path
        $pw = New-PVTestSecret $Master
        try { $bak = New-PVBackup -Context $r.Context -Destination (Join-Path $TestDrive 'stale/backups') -BackupPassword $pw -UsesMasterPassword -Confirm:$false }
        finally { $pw.Dispose(); Lock-PVVault -Context $r.Context }
        Set-Content -LiteralPath "$path.restore" -Value 'half-written vault from a crash'
        $b = New-PVTestSecret $Master; $n = New-PVTestSecret $Master
        try { $res = Restore-PVBackup -BackupPath $bak.Path -BackupPassword $b -NewMasterPassword $n -VaultPath $path -Kdf $Kdf -Confirm:$false }
        finally { $b.Dispose(); $n.Dispose() }
        $res.Credentials | Should -Be 1
        Test-Path "$path.restore" | Should -BeFalse
        (Open-Vault $path).Status | Should -Be 'Unlocked'
    }

    It 'the vault file is complete on disk after every write (synchronous = FULL, no WAL file)' {
        $path = New-TestVault 'durable'
        Test-Path "$path-wal" | Should -BeFalse
        $conn = Open-PVVaultDatabase -Path $path
        try {
            (Invoke-PVSqlScalar -Connection $conn -Sql 'PRAGMA synchronous;') | Should -Be 2
            (Invoke-PVSqlScalar -Connection $conn -Sql 'PRAGMA journal_mode;') | Should -Be 'delete'
        }
        finally { $conn.Dispose() }
    }
}

Describe 'Backup portability' {
    It 'a backup holds nothing tied to this PC or account, and restores into any folder' {
        $path = New-TestVault 'portable'
        $r = Open-Vault $path
        $pw = New-PVTestSecret $Master
        try { $bak = New-PVBackup -Context $r.Context -Destination (Join-Path $TestDrive 'portable/out.pvbak') -BackupPassword $pw -UsesMasterPassword -Confirm:$false }
        finally { $pw.Dispose(); Lock-PVVault -Context $r.Context }
        $bytes = [IO.File]::ReadAllBytes($bak.Path)
        $text = [Text.Encoding]::UTF8.GetString($bytes) + [Text.Encoding]::Unicode.GetString($bytes)
        foreach ($local in [Environment]::MachineName, [Environment]::UserName, $TestDrive) {
            if ($local.Length -ge 4) { $text.Contains($local, [StringComparison]::OrdinalIgnoreCase) | Should -BeFalse -Because "'$local' must not be in a backup" }
        }
        # Somewhere else entirely, as on another PC.
        $elsewhere = Join-Path $TestDrive ('other-pc-{0}/data/vault.pvdb' -f [guid]::NewGuid().ToString('N').Substring(0, 6))
        $null = New-Item -ItemType Directory (Split-Path $elsewhere) -Force
        $copy = Join-Path (Split-Path $elsewhere) 'copied.pvbak'
        Copy-Item $bak.Path $copy
        $b = New-PVTestSecret $Master; $n = New-PVTestSecret $Master
        try { $null = Restore-PVBackup -BackupPath $copy -BackupPassword $b -NewMasterPassword $n -VaultPath $elsewhere -Kdf $Kdf -Confirm:$false }
        finally { $b.Dispose(); $n.Dispose() }
        $o = Open-Vault $elsewhere
        try { @(Get-PVCredentialList -Context $o.Context).Title | Should -Be @('Existing entry') }
        finally { Lock-PVVault -Context $o.Context }
    }
}
