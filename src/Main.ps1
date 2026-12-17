#Requires -Version 7.6
#Requires -PSEdition Core
<#
.SYNOPSIS
    Secure Personal Password Vault: composition root and entry point.

.DESCRIPTION
    Loads modules, dependencies and the security core, initialises logging and settings,
    then runs the create/unlock -> shell -> lock loop.

.PARAMETER SelfTest
    Headless check of the full stack, without UI. It loads SQLite and the security core
    (running its known-answer tests), creates a throwaway vault in the temp folder, then
    unlocks it, rejects a wrong password, changes the password, locks it and deletes it.
    Exit code 0 on success, 1 on failure.

.EXAMPLE
    pwsh -NoProfile -STA -File .\src\Main.ps1
.EXAMPLE
    pwsh -NoProfile -File .\src\Main.ps1 -SelfTest
#>
[CmdletBinding()]
param(
    [switch] $SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The modules live next to this file ($PSScriptRoot). The binaries and config (bin\, lib\,
# config\) and the data folder live under the app root. In a development run they share a
# parent. In a release the scripts are unpacked to a temporary folder while bin\, lib\, config\
# stay in the install folder, so the release host passes that folder in PV_APP_ROOT.
$script:AppRoot    = if ($env:PV_APP_ROOT) { $env:PV_APP_ROOT } else { Split-Path -Parent $PSScriptRoot }
$script:SrcRoot    = $PSScriptRoot
# The version is the single source for the whole build (build/ReleaseTools.psm1 reads
# this line). Product identity (name, author, copyright) lives in config/Product.json.
$script:AppVersion = '1.0.0-rc.1'

Import-Module (Join-Path $SrcRoot 'Core/AppEnvironment.psm1')      -Force
Import-Module (Join-Path $SrcRoot 'Services/LoggingService.psm1')  -Force
Import-Module (Join-Path $SrcRoot 'Services/SettingsService.psm1') -Force
Import-Module (Join-Path $SrcRoot 'Data/DatabaseManager.psm1')     -Force
Import-Module (Join-Path $SrcRoot 'Data/VaultRepository.psm1')     -Force
Import-Module (Join-Path $SrcRoot 'Core/VaultManager.psm1')        -Force
Import-Module (Join-Path $SrcRoot 'Data/CredentialRepository.psm1') -Force
Import-Module (Join-Path $SrcRoot 'Core/CredentialManager.psm1')   -Force
Import-Module (Join-Path $SrcRoot 'Core/ClipboardManager.psm1')    -Force
Import-Module (Join-Path $SrcRoot 'Core/AutoLock.psm1')            -Force
Import-Module (Join-Path $SrcRoot 'Core/BackupManager.psm1')       -Force
Import-Module (Join-Path $SrcRoot 'Core/DashboardService.psm1')    -Force
Import-Module (Join-Path $SrcRoot 'Core/WebLink.psm1')             -Force

function Get-PVSecurityDefaults {
    $defaults = @{}
    foreach ($name in Get-PVSettingNames -Scope VaultDefault) {
        $defaults[$name] = Get-PVSetting $script:AppSettings $name
    }
    return $defaults
}

function New-PVSecureBufferFromText {
    # Self-test only: builds a SecureBuffer from a throwaway, non-secret test phrase.
    param([string] $Text)
    $ss = [System.Security.SecureString]::new()
    foreach ($c in $Text.ToCharArray()) { $ss.AppendChar($c) }
    try { return [PasswordVault.Core.SecureBuffer]::FromSecureString($ss) }
    finally { $ss.Dispose() }
}

function Invoke-PVSelfTest {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $dbPath = Join-Path ([System.IO.Path]::GetTempPath()) ('pv-selftest-{0}.pvdb' -f [guid]::NewGuid().ToString('N'))
    $results = [ordered]@{}
    $buffers = @()
    $backupDir = $null
    try {
        $dep = Import-PVDependencies -AppRoot $script:AppRoot
        $results['SQLite'] = "OK ($($dep.SqliteVersion), $($dep.RuntimeIdentifier))"
        $results['No telemetry'] = if (Test-PVTelemetryOptOut) { 'OK (POWERSHELL_TELEMETRY_OPTOUT is set)' } else { 'WARNING (start pwsh with POWERSHELL_TELEMETRY_OPTOUT=1, as Run-Dev.cmd does)' }

        $crypto = Import-PVCryptoCore -AppRoot $script:AppRoot
        $results['Security core'] = "OK (core $($crypto.CoreVersion), libsodium $($crypto.LibsodiumVersion), 5 known-answer tests passed)"

        $bench = [PasswordVault.Core.KdfParameters]::Benchmark(300, 256 * 1024)
        $results['KDF benchmark'] = "OK ($($bench.MemoryKiB / 1024) MiB, t=$($bench.Iterations))"

        $first  = New-PVSecureBufferFromText 'self-test passphrase one 1!'
        $second = New-PVSecureBufferFromText 'self-test passphrase two 2!'
        $wrong  = New-PVSecureBufferFromText 'definitely not the password'
        $buffers = @($first, $second, $wrong)
        $kdf = [PasswordVault.Core.KdfParameters]::Argon2id([PasswordVault.Core.KdfParameters]::MinArgonMemoryKiB, [PasswordVault.Core.KdfParameters]::MinArgonIterations)

        $ctx = New-PVVault -Path $dbPath -Password $first -Kdf $kdf -SecuritySettings (Get-PVSecurityDefaults)
        Lock-PVVault -Context $ctx
        $results['Create vault'] = 'OK'

        $r = Unlock-PVVault -Path $dbPath -Password $wrong
        $results['Wrong password'] = if ($r.Status -eq 'WrongPassword') { 'OK (rejected)' } else { "FAILED ($($r.Status))" }

        $r = Unlock-PVVault -Path $dbPath -Password $first
        $ok = $r.Status -eq 'Unlocked' -and -not $r.Context.TamperWarning
        $results['Unlock + manifest'] = if ($ok) { 'OK' } else { "FAILED ($($r.Status))" }

        Set-PVMasterPassword -Context $r.Context -CurrentPassword $first -NewPassword $second
        Lock-PVVault -Context $r.Context
        $old = Unlock-PVVault -Path $dbPath -Password $first
        $new = Unlock-PVVault -Path $dbPath -Password $second
        $results['Change password'] = if ($old.Status -eq 'WrongPassword' -and $new.Status -eq 'Unlocked') { 'OK' } else { 'FAILED' }

        $cache = Initialize-PVVaultCache -Context $new.Context
        $summary = [PasswordVault.Core.CredentialSummary]::new()
        $summary.Title = 'Self-test entry'; $summary.Username = 'selftest'
        $ss = [System.Security.SecureString]::new(); foreach ($c in 'self-test value'.ToCharArray()) { $ss.AppendChar($c) }
        try { $credId = New-PVCredential -Context $new.Context -Summary $summary -Password $ss -Notes 'n' } finally { $ss.Dispose() }
        $sec = Get-PVCredentialSecret -Context $new.Context -IdHex $credId
        try { $credOk = $cache.Categories -eq 10 -and $sec.Password.Length -eq 15 -and @(Get-PVCredentialList -Context $new.Context -Search 'self-test').Count -eq 1 }
        finally { $sec.Dispose() }
        $results['Credentials'] = if ($credOk) { 'OK (10 default categories, add, search, decrypt)' } else { 'FAILED' }

        $genOpt = [PasswordVault.Core.GeneratorOptions]::new(); $genOpt.Length = 24; $genOpt.Count = 5
        $gen = [PasswordVault.Core.PasswordGenerator]::Generate($genOpt)
        $phrase = [PasswordVault.Core.PasswordGenerator]::Passphrase([PasswordVault.Core.PassphraseOptions]::new())
        $genOk = @($gen).Count -eq 5 -and @($gen | Where-Object { $_.Value.Length -eq 24 -and $_.Value -cmatch '[A-Z]' -and $_.Value -cmatch '[a-z]' -and $_.Value -match '[0-9]' }).Count -eq 5 -and
                 @($phrase.Value -split '-').Count -eq 6
        $results['Generator'] = if ($genOk) { 'OK (passwords and passphrases)' } else { 'FAILED' }

        $sec = Get-PVVaultSecuritySettings -Context $new.Context -Defaults (Get-PVSecurityDefaults)
        Set-PVVaultSecuritySetting -Context $new.Context -Name 'security.autoLockMinutes' -Value 7 -Confirm:$false
        $sec = Get-PVVaultSecuritySettings -Context $new.Context -Defaults (Get-PVSecurityDefaults)
        $health = Get-PVPasswordHealth -Context $new.Context
        $results['Health + settings'] = if ($sec['security.autoLockMinutes'] -eq 7 -and $health.Checked -eq 1) { 'OK' } else { 'FAILED' }

        $backupDir = Join-Path ([System.IO.Path]::GetTempPath()) ('pv-selftest-bak-{0}' -f [guid]::NewGuid().ToString('N'))
        $bak = New-PVBackup -Context $new.Context -Destination $backupDir -BackupPassword $second -UsesMasterPassword -Confirm:$false

        Clear-PVVaultCache -Context $new.Context
        Lock-PVVault -Context $new.Context
        $relock = Unlock-PVVault -Path $dbPath -Password $second
        $manifestOk = $relock.Status -eq 'Unlocked' -and -not $relock.Context.TamperWarning
        Lock-PVVault -Context $relock.Context
        if (-not $manifestOk) { $results['Health + settings'] = 'FAILED (integrity record after settings change)' }

        $rest = Restore-PVBackup -BackupPath $bak.Path -BackupPassword $second -NewMasterPassword $second -VaultPath $dbPath -Kdf $kdf -Confirm:$false
        $after = Unlock-PVVault -Path $dbPath -Password $second
        $restOk = $rest.Credentials -eq 1 -and $after.Status -eq 'Unlocked' -and -not $after.Context.TamperWarning -and (Test-Path -LiteralPath "$dbPath.prev")
        Lock-PVVault -Context $after.Context
        $results['Backup + restore'] = if ($restOk) { 'OK (encrypted backup, verified restore, previous vault kept)' } else { 'FAILED' }
        $results['Lock'] = if (-not $new.Context.Session.IsUnlocked) { 'OK (keys wiped)' } else { 'FAILED' }

        $conn = Open-PVVaultDatabase -Path $dbPath
        try {
            $health = Test-PVVaultDatabaseIntegrity -Connection $conn -Full
            $results['Integrity check'] = if ($health.IsHealthy) { 'OK' } else { 'FAILED' }
        }
        finally { $conn.Dispose() }

        $failed = @($results.Values | Where-Object { $_ -like 'FAILED*' }).Count
    }
    catch {
        $e = $_.Exception
        while ($e.InnerException -and $e.Message -notmatch '^PV-') { $e = $e.InnerException }
        $results['Error'] = $e.Message
        $results['Where'] = ($_.ScriptStackTrace -split "`n")[0]
        Write-PVLogException -EventCode SelfTestCompleted -Module Main -Exception $_.Exception -ErrorRecord $_
        $failed = 1
    }
    finally {
        foreach ($b in $buffers) { $b.Dispose() }
        foreach ($leftover in $dbPath, "$dbPath.prev", "$dbPath.restore") { if (Test-Path -LiteralPath $leftover) { Remove-Item -LiteralPath $leftover -Force } }
        if ($backupDir -and (Test-Path -LiteralPath $backupDir)) { Remove-Item -LiteralPath $backupDir -Recurse -Force }
    }

    foreach ($key in $results.Keys) { Write-Host ('{0,-18} {1}' -f $key, $results[$key]) }
    Write-PVLog -EventCode SelfTestCompleted -Module Main -Result $(if ($failed) { 'Failure' } else { 'Success' }) `
        -Fields @{ DurationMs = [int]$sw.ElapsedMilliseconds; Count = $failed }
    Write-Host $(if ($failed) { 'SELF-TEST FAILED' } else { 'SELF-TEST PASSED' })
    return [int]($failed -gt 0)
}

# Called by the login window. Owns and disposes the SecureStrings it receives.
$script:OnLoginSubmit = {
    param([System.Security.SecureString] $Password, [System.Security.SecureString] $Confirm)

    $buffer = $null
    try {
        if ($script:LoginMode -eq 'Create') {
            $strength = [PasswordVault.Core.PasswordPolicy]::Evaluate($Password)
            if (-not $strength.MeetsMinimum) {
                $msg = if ($strength.Reason -eq 'TooShort') { 'The master password must be at least 12 characters.' }
                       else { 'That password is too predictable. Make it longer, or use several unrelated words.' }
                return @{ Status = 'Error'; Message = $msg }
            }
            if (-not [PasswordVault.Core.PasswordPolicy]::AreEqual($Password, $Confirm)) {
                return @{ Status = 'Error'; Message = "The two passwords don't match." }
            }

            $kdf = [PasswordVault.Core.KdfParameters]::Benchmark(750, 256 * 1024)
            $buffer = [PasswordVault.Core.SecureBuffer]::FromSecureString($Password)
            $ctx = New-PVVault -Path $script:VaultPath -Password $buffer -Kdf $kdf -SecuritySettings (Get-PVSecurityDefaults)
            Write-PVLog -EventCode VaultCreated -Module Vault -Result Success -Fields @{ MemoryKiB = $kdf.MemoryKiB; Iterations = $kdf.Iterations }
            return @{ Status = 'Ok'; Context = $ctx }
        }

        $buffer = [PasswordVault.Core.SecureBuffer]::FromSecureString($Password)
        $r = Unlock-PVVault -Path $script:VaultPath -Password $buffer
        Write-PVLog -EventCode $(if ($r.Status -eq 'Unlocked') { 'VaultUnlocked' } else { 'VaultUnlockFailed' }) -Module Vault `
            -Result $(if ($r.Status -eq 'Unlocked') { 'Success' } else { 'Failure' }) -Fields @{ Status = $r.Status; FailedAttempts = $r.FailedAttempts }

        switch ($r.Status) {
            'Unlocked'        { return @{ Status = 'Ok'; Context = $r.Context } }
            'Throttled'       { return @{ Status = 'Throttled'; RetryAfterSeconds = $r.RetryAfterSeconds } }
            'TooManyAttempts' { return @{ Status = 'Exit'; Message = 'Too many failed unlock attempts. Password Vault will now close.' } }
            default {
                $msg = 'The master password is incorrect.'
                if ($r.FailedAttempts -ge 2) { $msg += " Failed attempts: $($r.FailedAttempts)." }
                return @{ Status = 'Error'; Message = $msg; RetryAfterSeconds = $r.RetryAfterSeconds }
            }
        }
    }
    finally {
        if ($buffer) { $buffer.Dispose() }
        if ($Password) { $Password.Dispose() }
        if ($Confirm) { $Confirm.Dispose() }
    }
}

$exitCode = 0
$mutex = $null
$script:VaultContext = $null
try {
    $dataRoot = Resolve-PVDataRoot -AppRoot $script:AppRoot
    $script:VaultPath = Join-Path $dataRoot 'vault.pvdb'

    $script:Product = Get-PVProductInfo -AppRoot $script:AppRoot

    $script:AppSettings = Import-PVSettings `
        -DefaultsPath (Join-Path $script:AppRoot 'config/DefaultSettings.json') `
        -UserPath (Join-Path $dataRoot 'settings.json')

    Initialize-PVLog -Directory (Join-Path $dataRoot 'logs') `
        -Level (Get-PVSetting $script:AppSettings 'logging.level') `
        -RetentionDays (Get-PVSetting $script:AppSettings 'logging.retentionDays')

    Write-PVLog -EventCode AppStart -Module Main -Result Success `
        -Fields @{ Version = $script:AppVersion; Mode = $(if ($SelfTest) { 'SelfTest' } else { 'Interactive' }) }
    if (-not (Test-PVTelemetryOptOut)) {
        # PowerShell's start-up telemetry has already been sent by the time this runs. Only the launcher can prevent it.
        Write-PVLog -EventCode SettingsIssue -Module Main -Level Warning -Result Warning -Fields @{ Setting = 'POWERSHELL_TELEMETRY_OPTOUT'; Issue = 'NotSet' }
    }
    foreach ($issue in $script:AppSettings.Issues) {
        Write-PVLog -EventCode SettingsIssue -Module Settings -Level Warning -Result Warning `
            -Fields @{ Setting = $issue.Setting; Issue = $issue.Issue }
    }

    if ($SelfTest) {
        $exitCode = Invoke-PVSelfTest
    }
    else {
        if (-not $IsWindows) {
            throw 'PV-ENV-003: The user interface requires Windows. Use -SelfTest on other platforms.'
        }
        if (-not (Test-PVStaThread)) {
            throw 'PV-ENV-004: WPF needs a single-threaded apartment. Start with: pwsh -STA -File src\Main.ps1'
        }

        $mutex = Enter-PVSingleInstance
        if ($null -eq $mutex) {
            Write-PVLog -EventCode SecondInstanceBlocked -Module Main -Level Warning -Result Warning
            Add-Type -AssemblyName PresentationFramework
            $null = [System.Windows.MessageBox]::Show('Password Vault is already running.', 'Password Vault', 'OK', 'Information')
        }
        else {
            $dep = Import-PVDependencies -AppRoot $script:AppRoot
            Write-PVLog -EventCode DependencyLoaded -Module Main -Result Success `
                -Fields @{ Component = 'SQLite'; Version = $dep.SqliteVersion; Rid = $dep.RuntimeIdentifier }
            $crypto = Import-PVCryptoCore -AppRoot $script:AppRoot
            Write-PVLog -EventCode CryptoInitialized -Module Main -Result Success `
                -Fields @{ Component = 'libsodium'; Version = $crypto.LibsodiumVersion }

            Import-Module (Join-Path $SrcRoot 'UI/Shell.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/Login.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/VaultPage.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/CredentialEditor.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/CategoriesPage.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/GeneratorPage.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/HealthPage.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/SettingsPage.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/BackupPage.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/RestoreDialog.psm1') -Force
            Import-Module (Join-Path $SrcRoot 'UI/DashboardPage.psm1') -Force
            $script:LogUiError = { param($err) Write-PVLogException -EventCode UnhandledException -Module UI -Exception $err.Exception -ErrorRecord $err }
            $uiDir = Join-Path $SrcRoot 'UI'
            $script:UiDir = $uiDir

            # A restore interrupted by a crash or power loss leaves only this temporary file behind.
            $staleRestore = "$($script:VaultPath).restore"
            if (Test-Path -LiteralPath $staleRestore) { Remove-Item -LiteralPath $staleRestore -Force }

            $onLoginRestore = {
                param($owner)
                $dlg = [Microsoft.Win32.OpenFileDialog]::new()
                $dlg.Filter = 'Password Vault backup (*.pvbak)|*.pvbak|All files (*.*)|*.*'
                $defaultFolder = Get-PVDefaultBackupFolder -VaultPath $script:VaultPath
                if (Test-Path -LiteralPath $defaultFolder) { $dlg.InitialDirectory = $defaultFolder }
                if (-not $dlg.ShowDialog($owner)) { return $false }
                $r = Show-PVRestoreDialog -UiDirectory $script:UiDir -Mode Restore -BackupPath $dlg.FileName -VaultPath $script:VaultPath -Owner $owner `
                    -Theme (Get-PVSetting $script:AppSettings 'ui.theme') -OnError $script:LogUiError `
                    -OnEvent { param($code, $fields) Write-PVLog -EventCode $code -Module Backup -Fields $fields }
                return $null -ne $r
            }

            $loginMessage = ''
            $again = $true
            while ($again) {
                $status = Get-PVUnlockStatus -Path $script:VaultPath
                $script:LoginMode = if ($status.Exists) { 'Unlock' } else { 'Create' }

                $script:VaultContext = Show-PVLogin -UiDirectory $uiDir -Theme (Get-PVSetting $script:AppSettings 'ui.theme') `
                    -Mode $script:LoginMode -OnSubmit $script:OnLoginSubmit `
                    -OnEvaluate { param($pw) [PasswordVault.Core.PasswordPolicy]::Evaluate($pw) } `
                    -OnError $script:LogUiError `
                    -InitialRetryAfterSeconds $status.RetryAfterSeconds `
                    -KdfInfo 'Protected with Argon2id key derivation and AES-256-GCM. Everything stays on this PC.' `
                    -Message $loginMessage -OnRestore $onLoginRestore
                $loginMessage = ''
                if ($script:VaultContext -is [string] -and $script:VaultContext -eq 'Restored') {
                    $script:VaultContext = $null
                    $loginMessage = 'Vault restored. Unlock it with the master password of the restored vault.'
                    continue
                }
                if ($null -eq $script:VaultContext) { break }

                $shellResult = [pscustomobject]@{ Result = 'Exit'; Reason = '' }
                try {
                    $cache = Initialize-PVVaultCache -Context $script:VaultContext
                    $null = Get-PVVaultSecuritySettings -Context $script:VaultContext -Defaults (Get-PVSecurityDefaults)
                    Write-PVLog -EventCode VaultUnlocked -Module Vault -Result Success -Fields @{ Count = $cache.Credentials; Status = 'CacheLoaded' }
                    if ($cache.Damaged -gt 0) {
                        Write-PVLog -EventCode VaultTamperWarning -Module Vault -Level Warning -Result Warning -Fields @{ Count = $cache.Damaged }
                        $null = Show-PVDialog -Heading "$($cache.Damaged) entr$(if ($cache.Damaged -eq 1) { 'y' } else { 'ies' }) failed the integrity check" `
                            -Message "They can't be shown and are listed as damaged. Restore from a backup if you didn't expect this." -Kind Warning
                    }
                    if ($script:VaultContext.TamperWarning) {
                        Write-PVLog -EventCode VaultTamperWarning -Module Vault -Level Warning -Result Warning
                        $null = Show-PVDialog -Heading "The vault's integrity record doesn't match its contents" `
                            -Message 'Rows may have been added, removed or changed outside Password Vault. If you did not expect this, restore from a backup.' -Kind Warning
                    }
                    $shellResult = Show-PVShell -UiDirectory $uiDir -Settings $script:AppSettings `
                        -GetSetting { param($name) Get-PVSetting $script:AppSettings $name } `
                        -SetSetting { param($name, $value) Set-PVSetting $script:AppSettings $name $value } `
                        -OnEvent    { param($code, $fields) Write-PVLog -EventCode $code -Module UI -Fields $fields } `
                        -OnError $script:LogUiError -Context $script:VaultContext -AppVersion $script:AppVersion `
                        -Product $script:Product `
                        -BuildBadge $(if (Test-Path -LiteralPath (Join-Path $script:AppRoot 'tests')) { "Development build $($script:AppVersion)" } else { '' })
                }
                finally {
                    Clear-PVClipboardIfOwned
                    Clear-PVVaultCache -Context $script:VaultContext
                    $auto = $shellResult.Reason -and $shellResult.Reason -notin 'User', 'Restore'
                    Lock-PVVault -Context $script:VaultContext -Reason $(if ($auto) { 'AutoLock' } else { 'Lock' })
                    $script:VaultContext = $null
                    $reason = if ($shellResult.Reason) { $shellResult.Reason } else { $shellResult.Result }
                    Write-PVLog -EventCode VaultLocked -Module Vault -Result Success -Fields @{ Status = $reason }
                    Save-PVUserSettings -Settings $script:AppSettings
                }
                $again = ($shellResult.Result -eq 'Lock')
                if ($shellResult.Reason -eq 'Restore') { $loginMessage = 'Vault restored. Unlock it with the master password of the restored vault.' }
            }
            Write-PVLog -EventCode SettingsSaved -Module Settings -Result Success
        }
    }
}
catch {
    $exitCode = 1
    Write-PVLogException -EventCode UnhandledException -Module Main -Exception $_.Exception -ErrorRecord $_
    # .NET errors reach PowerShell wrapped ("Exception calling ..."), so find our own PV- message inside.
    $pvEx = $_.Exception
    while ($pvEx -and $pvEx.Message -notmatch '^PV-' -and $pvEx.InnerException) { $pvEx = $pvEx.InnerException }
    $pvMessage = if ($pvEx -and $pvEx.Message -match '^PV-') { $pvEx.Message } else { $null }
    $code = if ($pvMessage -and $pvMessage -match '^(PV-[A-Z]+-\d{3})') { $Matches[1] } else { 'PV-APP-000' }
    if ($IsWindows -and -not $SelfTest) {
        try {
            # Our own PV- messages are fixed text with no user data, so it's safe to show
            # them and they say what to do. Anything else shows only its code.
            $detail = if ($pvMessage) { $pvMessage } else { "Error $code." }
            Add-Type -AssemblyName PresentationFramework
            $null = [System.Windows.MessageBox]::Show(
                "Password Vault could not start.`n`n$detail`n`nMore details are in the application log.",
                'Password Vault', 'OK', 'Error')
        }
        catch { }
    }
    if ($pvMessage) { Write-Error $pvMessage -ErrorAction Continue }
    else { Write-Error "Unexpected error ($code). See the application log." -ErrorAction Continue }
}
finally {
    # Whatever happened, never leave keys in memory.
    if ($script:VaultContext) { Clear-PVVaultCache -Context $script:VaultContext; Lock-PVVault -Context $script:VaultContext }
    Exit-PVSingleInstance -Mutex $mutex
    Write-PVLog -EventCode AppExit -Module Main -Result $(if ($exitCode) { 'Failure' } else { 'Success' })
}
exit $exitCode
