#Requires -Version 7.6
<#
.SYNOPSIS Dialog to verify a backup, or restore it over the vault.
.DESCRIPTION
    Passwords stay in PasswordBox.SecurePassword and reach the core as SecureBuffer.
    A failed restore leaves the dialog open with the reason; the vault is never touched by a
    backup that fails any check (see BackupManager.psm1).
#>
Set-StrictMode -Version Latest

$script:RD = $null

function Get-PVRestoreControl { param([string] $Name) return $script:RD.Window.FindName($Name) }

function Set-PVRestoreMessage {
    param([string] $Text, [ValidateSet('Error', 'Info')][string] $Kind = 'Error')
    $t = Get-PVRestoreControl 'MessageText'
    $t.Text = $Text
    $t.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $(if ($Kind -eq 'Error') { 'Brush.Danger' } else { 'Brush.TextSecondary' }))
}

function Get-PVRestoreErrorText {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e.InnerException -and $e.Message -notmatch '^PV-') { $e = $e.InnerException }
    if ($e.Message -match '^PV-[A-Z]+-\d{3}: (.*)$') { return $Matches[1] }
    if ($script:RD.OnError) { try { & $script:RD.OnError $ErrorRecord } catch { } }
    return 'The backup could not be read. Details are in the application log.'
}

function Update-PVRestoreStrength {
    $box = Get-PVRestoreControl 'NewPwBox'
    $text = Get-PVRestoreControl 'StrengthText'
    if ($box.SecurePassword.Length -eq 0) { $text.Text = ''; return }
    $pw = $box.SecurePassword
    try { $st = [PasswordVault.Core.PasswordPolicy]::Evaluate($pw) } finally { $pw.Dispose() }
    $text.Text = switch ($st.Reason) {
        'TooShort'       { "Too short: $($st.Length) of 12 characters." }
        'TooPredictable' { 'Too predictable. Add length or mix in unrelated words.' }
        default          { 'Strong enough. About {0:N0} bits estimated.' -f $st.EstimatedBits }
    }
}

function Invoke-PVRestoreAction {
    $rd = $script:RD
    $backupPw = (Get-PVRestoreControl 'BackupPwBox').SecurePassword
    $newPw = $null; $confirm = $null
    $bBuf = $null; $nBuf = $null
    try {
        if ($backupPw.Length -eq 0) { Set-PVRestoreMessage 'Enter the backup password.'; return }
        $same = [bool](Get-PVRestoreControl 'SameCheck').IsChecked
        if ($rd.Mode -eq 'Restore' -and -not $same) {
            $newPw = (Get-PVRestoreControl 'NewPwBox').SecurePassword
            $confirm = (Get-PVRestoreControl 'ConfirmPwBox').SecurePassword
            $st = [PasswordVault.Core.PasswordPolicy]::Evaluate($newPw)
            if (-not $st.MeetsMinimum) {
                Set-PVRestoreMessage $(if ($st.Reason -eq 'TooShort') { 'The new master password must be at least 12 characters.' } else { 'The new master password is too predictable.' })
                return
            }
            if (-not [PasswordVault.Core.PasswordPolicy]::AreEqual($newPw, $confirm)) { Set-PVRestoreMessage "The new passwords don't match."; return }
        }

        if ($rd.Mode -eq 'Restore' -and (Test-Path -LiteralPath $rd.VaultPath)) {
            $msg = 'Everything added or changed since the backup was made will no longer be in the vault. The current vault file is kept as vault.pvdb.prev until the next restore.'
            if ((Show-PVDialog -Heading 'Replace the current vault with this backup?' -Message $msg -Kind Warning -Buttons YesNo -YesText 'Restore' -Destructive -Owner $rd.Window) -ne 'Yes') { return }
        }

        [System.Windows.Input.Mouse]::OverrideCursor = [System.Windows.Input.Cursors]::Wait
        Set-PVRestoreMessage $(if ($rd.Mode -eq 'Restore') { 'Checking every entry in the backup, then restoring...' } else { 'Checking every entry in the backup...' }) -Kind Info
        if ($rd.Render) { & $rd.Render }
        $bBuf = [PasswordVault.Core.SecureBuffer]::FromSecureString($backupPw)
        if ($rd.Mode -eq 'Verify') {
            $v = Test-PVBackupFile -Path $rd.BackupPath -BackupPassword $bBuf
            Set-PVRestoreMessage ("The backup is intact: {0} entr{1} and {2} categor{3}, all readable." -f $v.Credentials, $(if ($v.Credentials -eq 1) { 'y' } else { 'ies' }), $v.Categories, $(if ($v.Categories -eq 1) { 'y' } else { 'ies' })) -Kind Info
            (Get-PVRestoreControl 'ActionButton').Visibility = 'Collapsed'
            (Get-PVRestoreControl 'CancelButton').Content = 'Close'
            if ($rd.OnEvent) { try { & $rd.OnEvent 'BackupVerified' @{ Count = $v.Credentials } } catch { } }
            return
        }

        $nBuf = if ($same) { [PasswordVault.Core.SecureBuffer]::FromSecureString($backupPw) } else { [PasswordVault.Core.SecureBuffer]::FromSecureString($newPw) }
        $kdf = [PasswordVault.Core.KdfParameters]::Benchmark(750, 256 * 1024)
        $r = Restore-PVBackup -BackupPath $rd.BackupPath -BackupPassword $bBuf -NewMasterPassword $nBuf -VaultPath $rd.VaultPath -Kdf $kdf -Confirm:$false
        $rd.Result = $r     # the vault has been replaced: record it before anything else can fail
        if ($rd.OnEvent) { try { & $rd.OnEvent 'RestoreCompleted' @{ Count = $r.Credentials; MemoryKiB = $kdf.MemoryKiB; Iterations = $kdf.Iterations } } catch { } }
        $rd.Window.Close()
    }
    catch {
        if ($null -ne $rd.Result) { $rd.Window.Close(); return }
        if ($rd.OnEvent) { try { & $rd.OnEvent $(if ($rd.Mode -eq 'Restore') { 'RestoreFailed' } else { 'BackupVerified' }) @{ Status = 'Failed' } } catch { } }
        Set-PVRestoreMessage (Get-PVRestoreErrorText $_)
    }
    finally {
        [System.Windows.Input.Mouse]::OverrideCursor = $null
        if ($bBuf) { $bBuf.Dispose() }
        if ($nBuf) { $nBuf.Dispose() }
        $backupPw.Dispose()
        if ($newPw) { $newPw.Dispose() }
        if ($confirm) { $confirm.Dispose() }
    }
}

function Show-PVRestoreDialog {
    <#
    .SYNOPSIS Shows the dialog modally. Restore mode returns Restore-PVBackup's result, or $null if cancelled. Verify mode returns $null.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)][ValidateSet('Verify', 'Restore')][string] $Mode,
        [Parameter(Mandatory)][string] $BackupPath,
        [Parameter(Mandatory)][string] $VaultPath,
        $Owner,
        [string] $Theme = 'Dark',
        [byte[]] $CurrentVaultId,
        [scriptblock] $OnEvent,
        [scriptblock] $OnError
    )
    $window = Import-PVXaml -Path (Join-Path $UiDirectory 'RestoreDialog.xaml')
    Set-PVTheme -Window $window -Theme $Theme -ThemeDirectory (Join-Path $UiDirectory 'Themes')
    if ($Owner) { $window.Owner = $Owner } else { $window.WindowStartupLocation = 'CenterScreen' }
    $script:RD = @{ Window = $window; Mode = $Mode; BackupPath = $BackupPath; VaultPath = $VaultPath; OnEvent = $OnEvent; OnError = $OnError; Result = $null
                    Render = { $script:RD.Window.Dispatcher.Invoke([Action] {}, [System.Windows.Threading.DispatcherPriority]::Render) } }

    (Get-PVRestoreControl 'FileText').Text = "File: $(Split-Path -Leaf $BackupPath)"
    try {
        $info = [PasswordVault.Core.BackupContainer]::ReadInfo([System.IO.File]::ReadAllBytes($BackupPath))
        $which = if ($null -eq $CurrentVaultId) { '' } elseif ($info.VaultIdHex -eq [Convert]::ToHexString($CurrentVaultId)) { ' From this vault.' } else { ' From a different vault.' }
        (Get-PVRestoreControl 'InfoText').Text = "Made $($info.CreatedUtc.ToLocalTime().ToString('f')).$which"
    }
    catch { (Get-PVRestoreControl 'InfoText').Text = ''; Set-PVRestoreMessage (Get-PVRestoreErrorText $_) }

    if ($Mode -eq 'Verify') {
        $window.Title = 'Verify backup'
        (Get-PVRestoreControl 'HeaderText').Text = 'Verify backup'
        (Get-PVRestoreControl 'RestorePanel').Visibility = 'Collapsed'
        (Get-PVRestoreControl 'ActionButton').Content = 'Verify'
    }
    else {
        (Get-PVRestoreControl 'WarningText').Text = if (Test-Path -LiteralPath $VaultPath) {
            'The current vault will be replaced, and kept as vault.pvdb.prev. If it is unlocked, it will lock. Nothing changes unless the backup passes every check.'
        } else { 'A vault will be created from this backup.' }
    }
    $same = Get-PVRestoreControl 'SameCheck'
    $toggle = { (Get-PVRestoreControl 'NewPwPanel').Visibility = if ((Get-PVRestoreControl 'SameCheck').IsChecked) { 'Collapsed' } else { 'Visible' } }
    $same.Add_Checked($toggle); $same.Add_Unchecked($toggle)
    (Get-PVRestoreControl 'NewPwBox').Add_PasswordChanged({ Update-PVRestoreStrength })
    (Get-PVRestoreControl 'ActionButton').Add_Click({ Invoke-PVRestoreAction })
    $window.Add_ContentRendered({ (Get-PVRestoreControl 'BackupPwBox').Focus() | Out-Null })
    $window.Add_Closed({
        foreach ($n in 'BackupPwBox', 'NewPwBox', 'ConfirmPwBox') { $script:RD.Window.FindName($n).Clear() }
    })
    try {
        $null = $window.ShowDialog()
        return $script:RD.Result
    }
    finally { $script:RD = $null }
}

Export-ModuleMember -Function Show-PVRestoreDialog
