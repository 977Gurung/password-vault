#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Spec 11, security: "sensitive values never appear in logs" and "database files do not
    contain plaintext credentials". Every service runs with recognisable canary secrets, the
    log at Debug level, including failures; then every file the run produced is searched for
    each canary as UTF-8, UTF-16, Base64 and hex, and so is the Windows Application event log.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestDependencies
    Initialize-PVTestCrypto
    foreach ($m in 'src/Services/LoggingService.psm1', 'src/Services/SettingsService.psm1', 'src/Data/DatabaseManager.psm1', 'src/Data/VaultRepository.psm1',
                   'src/Data/CredentialRepository.psm1', 'src/Core/VaultManager.psm1', 'src/Core/CredentialManager.psm1', 'src/Core/BackupManager.psm1',
                   'src/Core/DashboardService.psm1') { Import-PVModuleUnderTest $m }

    $Tag = [guid]::NewGuid().ToString('N').Substring(0, 10)
    $Canary = [ordered]@{
        MasterPassword    = "CanaryMaster-$Tag-Aa1!"
        NewMasterPassword = "CanaryNewMaster-$Tag-Bb2!"
        WrongPassword     = "CanaryWrong-$Tag-Cc3!"
        BackupPassword    = "CanaryBackup-$Tag-Dd4!"
        Password          = "CanaryPw-$Tag-Ee5!"
        ChangedPassword   = "CanaryPw2-$Tag-Ff6!"
        Notes             = "CanaryNotes-$Tag"
        ProtectedField    = "CanaryPin-$Tag"
        Title             = "CanaryTitle-$Tag"
        Username          = "canaryuser-$Tag"
    }
    $Root = Join-Path $TestDrive 'run'
    $LogDir = Join-Path $Root 'logs'
    $VaultPath = Join-Path $Root 'vault.pvdb'
    $Started = Get-Date
    Initialize-PVLog -Directory $LogDir -Level Debug -RetentionDays 7
    $Kdf = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)
    function S([string] $t) { New-PVTestSecret $t }

    # ---- exercise everything ----
    $ctx = New-PVVault -Path $VaultPath -Password (S $Canary.MasterPassword) -Kdf $Kdf -SecuritySettings @{ 'security.maxFailedAttempts' = 10; 'security.autoLockMinutes' = 5 }
    Write-PVLog -EventCode VaultCreated -Module Vault -Result Success -Fields @{ MemoryKiB = $Kdf.MemoryKiB; Iterations = $Kdf.Iterations }
    Lock-PVVault -Context $ctx
    $bad = Unlock-PVVault -Path $VaultPath -Password (S $Canary.WrongPassword)
    Write-PVLog -EventCode VaultUnlockFailed -Module Vault -Result Failure -Fields @{ Status = $bad.Status; FailedAttempts = $bad.FailedAttempts }
    $r = Unlock-PVVault -Path $VaultPath -Password (S $Canary.MasterPassword)
    $ctx = $r.Context
    $null = Initialize-PVVaultCache -Context $ctx

    $sum = [PasswordVault.Core.CredentialSummary]::new(); $sum.Title = $Canary.Title; $sum.Username = $Canary.Username; $sum.Type = 'Vpn'
    $pin = [PasswordVault.Core.CustomField]::new(); $pin.Name = 'PIN'; $pin.Value = $Canary.ProtectedField; $pin.IsProtected = $true
    $id = New-PVCredential -Context $ctx -Summary $sum -Password (New-PVTestSecureString $Canary.Password) -Notes $Canary.Notes -ProtectedFields @($pin)
    $edit = (Get-PVCredentialSummary -Context $ctx -IdHex $id).Summary
    Set-PVCredential -Context $ctx -IdHex $id -Summary $edit -Password (New-PVTestSecureString $Canary.ChangedPassword) -Notes $Canary.Notes -ProtectedFields @($pin) -PasswordChanged -Confirm:$false
    $null = Copy-PVCredential -Context $ctx -IdHex $id -Confirm:$false
    $null = Get-PVPasswordHealth -Context $ctx
    $null = @(Get-PVCredentialList -Context $ctx -Search $Canary.Title)

    # Failures go through the same logging path as the UI uses.
    foreach ($attempt in @(
        { $t = [PasswordVault.Core.CredentialSummary]::new(); $t.Title = ($Canary.Password * 20); $null = New-PVCredential -Context $ctx -Summary $t }
        { Set-PVVaultSecuritySetting -Context $ctx -Name 'security.autoLockMinutes' -Value $Canary.Password }
        { $null = Test-PVBackupFile -Path (Join-Path $Root "missing-$($Canary.Password).pvbak") -BackupPassword (S $Canary.BackupPassword) }
    )) {
        try { & $attempt } catch { Write-PVLogException -EventCode UnhandledException -Module UI -Exception $_.Exception -ErrorRecord $_ }
    }

    Set-PVMasterPassword -Context $ctx -CurrentPassword (S $Canary.MasterPassword) -NewPassword (S $Canary.NewMasterPassword) -Kdf $Kdf -Confirm:$false
    $bak = New-PVBackup -Context $ctx -Destination (Join-Path $Root 'backups') -BackupPassword (S $Canary.BackupPassword) -Confirm:$false
    Write-PVLog -EventCode BackupCreated -Module Backup -Result Success -Fields @{ Status = 'SeparatePassword' }
    $null = Test-PVBackupFile -Path $bak.Path -BackupPassword (S $Canary.BackupPassword)
    Clear-PVVaultCache -Context $ctx
    Lock-PVVault -Context $ctx
    $null = Restore-PVBackup -BackupPath $bak.Path -BackupPassword (S $Canary.BackupPassword) -NewMasterPassword (S $Canary.NewMasterPassword) -VaultPath $VaultPath -Kdf $Kdf -Confirm:$false
    Write-PVLog -EventCode RestoreCompleted -Module Backup -Result Success -Fields @{ Count = 2 }

    $settings = Import-PVSettings -DefaultsPath (Join-Path (Get-PVRepoRoot) 'config/DefaultSettings.json') -UserPath (Join-Path $Root 'settings.json')
    Save-PVUserSettings -Settings $settings

    # ---- what to look for ----
    function Get-Encodings([string] $Value) {
        $u8 = [Text.Encoding]::UTF8.GetBytes($Value)
        return @(
            @{ Name = 'UTF-8'; Bytes = $u8 }
            @{ Name = 'UTF-16'; Bytes = [Text.Encoding]::Unicode.GetBytes($Value) }
            @{ Name = 'Base64'; Bytes = [Text.Encoding]::ASCII.GetBytes([Convert]::ToBase64String($u8)) }
            @{ Name = 'hex'; Bytes = [Text.Encoding]::ASCII.GetBytes([Convert]::ToHexString($u8)) }
            @{ Name = 'hex-lower'; Bytes = [Text.Encoding]::ASCII.GetBytes([Convert]::ToHexString($u8).ToLowerInvariant()) }
        )
    }
    # Latin-1 maps every byte to one char, so an ordinal string search is an exact byte search.
    function Find-Bytes([byte[]] $Hay, [byte[]] $Needle) {
        return [Text.Encoding]::Latin1.GetString($Hay).Contains([Text.Encoding]::Latin1.GetString($Needle), [StringComparison]::Ordinal)
    }
    $ScanFiles = @(Get-ChildItem -LiteralPath $TestDrive -Recurse -File | Where-Object { $_.Name -notlike '*.Tests.ps1' })
}

Describe 'Canary scan' {
    It 'produced the files it is meant to scan' {
        @($ScanFiles | Where-Object Extension -eq '.jsonl').Count | Should -BeGreaterThan 0
        @($ScanFiles | Where-Object Name -eq 'vault.pvdb').Count | Should -Be 1
        @($ScanFiles | Where-Object Name -eq 'vault.pvdb.prev').Count | Should -Be 1
        @($ScanFiles | Where-Object Extension -eq '.pvbak').Count | Should -Be 1
        @($ScanFiles | Where-Object Name -eq 'settings.json').Count | Should -Be 1
    }

    It 'finds no <Name> canary in any file, in any encoding' -TestCases @(
        @{ Name = 'MasterPassword' }, @{ Name = 'NewMasterPassword' }, @{ Name = 'WrongPassword' }, @{ Name = 'BackupPassword' },
        @{ Name = 'Password' }, @{ Name = 'ChangedPassword' }, @{ Name = 'Notes' }, @{ Name = 'ProtectedField' }, @{ Name = 'Title' }, @{ Name = 'Username' }
    ) {
        param($Name)
        $value = $Canary[$Name]
        foreach ($f in $ScanFiles) {
            $bytes = [IO.File]::ReadAllBytes($f.FullName)
            foreach ($enc in (Get-Encodings $value)) {
                Find-Bytes $bytes $enc.Bytes | Should -BeFalse -Because "$Name must not appear in $($f.Name) as $($enc.Name)"
            }
        }
    }

    It 'would detect a leak: a planted canary is found in every encoding' {
        foreach ($enc in (Get-Encodings $Canary.Password)) {
            $planted = [byte[]]([Text.Encoding]::UTF8.GetBytes('{"Event":"x","Msg":"') + $enc.Bytes + [Text.Encoding]::UTF8.GetBytes('"}'))
            Find-Bytes $planted $enc.Bytes | Should -BeTrue -Because "the scan must find $($enc.Name)"
        }
    }

    It 'still recorded the events (the scan is not passing because nothing was logged)' {
        $log = (Get-ChildItem -LiteralPath $LogDir -Filter '*.jsonl' | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join "`n"
        foreach ($code in 'VaultCreated', 'VaultUnlockFailed', 'UnhandledException', 'BackupCreated', 'RestoreCompleted') { $log | Should -Match $code }
    }

    It 'keeps the canaries out of the Windows Application event log' -Skip:(-not $IsWindows) {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $Started } -ErrorAction SilentlyContinue)
        $text = ($events | ForEach-Object { $_.Message }) -join "`n"
        foreach ($k in $Canary.Keys) { $text.Contains($Canary[$k]) | Should -BeFalse -Because "$k must not reach the event log" }
    }
}
