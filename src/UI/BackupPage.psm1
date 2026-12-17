#Requires -Version 7.6
<#
.SYNOPSIS Code-behind for the Backup & Restore page.
.DESCRIPTION
    The backup password comes from PasswordBox.SecurePassword and reaches the core as a
    SecureBuffer. "Protect it with my master password" re-checks the master password first,
    so a typo can't produce a backup nobody can open.
#>
Set-StrictMode -Version Latest

$script:BP = $null

function Get-PVBackupControl { param([string] $Name) return $script:BP.Root.FindName($Name) }

function Set-PVBackupMessage {
    param([string] $Text, [ValidateSet('Ok', 'Error', 'Info')][string] $Kind = 'Error')
    $t = Get-PVBackupControl 'BackupMessage'
    $t.Text = $Text
    $brush = switch ($Kind) { 'Ok' { 'Brush.Success' } 'Info' { 'Brush.TextSecondary' } default { 'Brush.Danger' } }
    $t.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $brush)
}

function Update-PVLastBackupText {
    $bp = $script:BP
    $t = Get-PVBackupControl 'LastBackupText'
    $last = $null
    try { $last = Get-PVLastBackupTime -Context $bp.Context } catch { }
    if ($null -eq $last) {
        $t.Text = 'No backup has been made from this vault yet.'
        $t.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Brush.Warning')
        return
    }
    $days = [int][Math]::Floor(([DateTime]::UtcNow - $last).TotalDays)
    $t.Text = "Last backup: $($last.ToLocalTime().ToString('f'))" + $(if ($days -ge 1) { " ($days day$(if ($days -ne 1) { 's' }) ago)" } else { '' })
    $t.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $(if ($days -gt 30) { 'Brush.Warning' } else { 'Brush.TextSecondary' }))
}

function Update-PVBackupList {
    $bp = $script:BP
    (Get-PVBackupControl 'FolderText').Text = $bp.Folder
    (Get-PVBackupControl 'FolderText').ToolTip = $bp.Folder
    $items = @()
    try { $items = @(Get-PVBackupList -Folder $bp.Folder -VaultId $bp.Context.Session.VaultId) }
    catch { if ($bp.OnError) { try { & $bp.OnError $_ } catch { } } }
    $list = Get-PVBackupControl 'BackupList'
    $list.ItemsSource = $items
    (Get-PVBackupControl 'NoBackupsText').Visibility = if ($items.Count -eq 0) { 'Visible' } else { 'Collapsed' }
    Update-PVBackupButtons
}

function Update-PVBackupButtons {
    $item = (Get-PVBackupControl 'BackupList').SelectedItem
    $ok = $null -ne $item -and $item.Valid
    (Get-PVBackupControl 'VerifyButton').IsEnabled = $ok
    (Get-PVBackupControl 'RestoreButton').IsEnabled = $ok
}

function Update-PVBackupMode {
    $separate = [bool](Get-PVBackupControl 'UseSeparateRadio').IsChecked
    (Get-PVBackupControl 'PwLabel').Text = if ($separate) { 'Backup password (at least 12 characters)' } else { 'Master password' }
    (Get-PVBackupControl 'SeparatePanel').Visibility = if ($separate) { 'Visible' } else { 'Collapsed' }
    (Get-PVBackupControl 'PwHint').Text = if ($separate) { "There's no way to open the backup without this password. Write it down and keep it somewhere safe." }
                                           else { 'If you change your master password later, this backup still opens with the password it was made with.' }
    (Get-PVBackupControl 'PwBox').Clear(); (Get-PVBackupControl 'ConfirmBox').Clear(); (Get-PVBackupControl 'StrengthText').Text = ''
}

function Update-PVBackupStrength {
    if (-not (Get-PVBackupControl 'UseSeparateRadio').IsChecked) { return }
    $box = Get-PVBackupControl 'PwBox'
    $text = Get-PVBackupControl 'StrengthText'
    if ($box.SecurePassword.Length -eq 0) { $text.Text = ''; return }
    $pw = $box.SecurePassword
    try { $st = [PasswordVault.Core.PasswordPolicy]::Evaluate($pw) } finally { $pw.Dispose() }
    $text.Text = switch ($st.Reason) {
        'TooShort'       { "Too short: $($st.Length) of 12 characters." }
        'TooPredictable' { 'Too predictable. Add length or mix in unrelated words.' }
        default          { 'Strong enough. About {0:N0} bits estimated.' -f $st.EstimatedBits }
    }
}

function Invoke-PVBackupNow {
    param([string] $Destination)
    $bp = $script:BP
    $separate = [bool](Get-PVBackupControl 'UseSeparateRadio').IsChecked
    $pw = (Get-PVBackupControl 'PwBox').SecurePassword
    $confirm = (Get-PVBackupControl 'ConfirmBox').SecurePassword
    $buf = $null
    try {
        if ($pw.Length -eq 0) { Set-PVBackupMessage $(if ($separate) { 'Enter a backup password.' } else { 'Enter your master password to confirm.' }); return }
        if ($separate) {
            $st = [PasswordVault.Core.PasswordPolicy]::Evaluate($pw)
            if (-not $st.MeetsMinimum) {
                Set-PVBackupMessage $(if ($st.Reason -eq 'TooShort') { 'The backup password must be at least 12 characters.' } else { 'The backup password is too predictable.' })
                return
            }
            if (-not [PasswordVault.Core.PasswordPolicy]::AreEqual($pw, $confirm)) { Set-PVBackupMessage "The backup passwords don't match."; return }
        }
        if (-not $Destination) { $Destination = $bp.Folder }
        [System.Windows.Input.Mouse]::OverrideCursor = [System.Windows.Input.Cursors]::Wait
        Set-PVBackupMessage 'Checking the vault and writing the backup...' -Kind Info
        $buf = [PasswordVault.Core.SecureBuffer]::FromSecureString($pw)
        try { $r = New-PVBackup -Context $bp.Context -Destination $Destination -BackupPassword $buf -UsesMasterPassword:(-not $separate) -Confirm:$false }
        catch {
            $inner = $_.Exception
            while ($inner.InnerException -and $inner -isnot [PasswordVault.Core.InvalidMasterPasswordException]) { $inner = $inner.InnerException }
            if ($inner -is [PasswordVault.Core.InvalidMasterPasswordException]) { Set-PVBackupMessage 'That is not your master password. No backup was made.'; return }
            throw
        }
        if ($bp.OnEvent) { try { & $bp.OnEvent 'BackupCreated' @{ Status = $(if ($separate) { 'SeparatePassword' } else { 'MasterPassword' }) } } catch { } }
        (Get-PVBackupControl 'PwBox').Clear(); (Get-PVBackupControl 'ConfirmBox').Clear(); (Get-PVBackupControl 'StrengthText').Text = ''
        Set-PVBackupMessage "Backup saved: $(Split-Path -Leaf $r.Path)" -Kind Ok
        Update-PVLastBackupText
        Update-PVBackupList
        if ($bp.OnChanged) { & $bp.OnChanged }
    }
    catch {
        $e = $_.Exception
        while ($e.InnerException -and $e.Message -notmatch '^PV-') { $e = $e.InnerException }
        if ($e.Message -match '^PV-[A-Z]+-\d{3}: (.*)$') { Set-PVBackupMessage $Matches[1] }
        else {
            if ($bp.OnError) { try { & $bp.OnError $_ } catch { } }
            Set-PVBackupMessage 'The backup failed. Check that the folder can be written to. Details are in the application log.'
        }
    }
    finally {
        [System.Windows.Input.Mouse]::OverrideCursor = $null
        if ($buf) { $buf.Dispose() }
        $pw.Dispose(); $confirm.Dispose()
    }
}

function Invoke-PVBackupDialog {
    param([ValidateSet('Verify', 'Restore')][string] $Mode, [string] $Path)
    $bp = $script:BP
    if (-not $Path) {
        $item = (Get-PVBackupControl 'BackupList').SelectedItem
        if ($null -eq $item) { return }
        $Path = $item.Path
    }
    $result = Show-PVRestoreDialog -UiDirectory $bp.UiDirectory -Mode $Mode -BackupPath $Path -VaultPath $bp.Context.Path -Owner $bp.Owner `
        -Theme $bp.Theme -CurrentVaultId $bp.Context.Session.VaultId -OnEvent $bp.OnEvent -OnError $bp.OnError
    if ($Mode -eq 'Restore' -and $null -ne $result) {
        $null = Show-PVDialog -Heading "Restored $($result.Credentials) entr$(if ($result.Credentials -eq 1) { 'y' } else { 'ies' })" `
            -Message 'The vault will now lock. Unlock it with the master password of the restored vault.' -Kind Success -Owner $bp.Owner
        if ($bp.OnRestored) { & $bp.OnRestored }
    }
}

function New-PVBackupPage {
    <#
    .PARAMETER OnRestored  Called after a successful restore. The shell must lock: the open session belongs to the replaced vault.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)] $Context,
        $Owner,
        [string] $Theme = 'Dark',
        [string] $Folder,
        [scriptblock] $OnRestored,
        [scriptblock] $OnChanged,
        [scriptblock] $OnEvent,
        [scriptblock] $OnError
    )
    $root = Import-PVXaml -Path (Join-Path $UiDirectory 'BackupPage.xaml')
    if (-not $Folder) { $Folder = Get-PVDefaultBackupFolder -VaultPath $Context.Path }
    $script:BP = @{ Root = $root; Context = $Context; Owner = $Owner; Theme = $Theme; UiDirectory = $UiDirectory; Folder = $Folder
                    OnRestored = $OnRestored; OnChanged = $OnChanged; OnEvent = $OnEvent; OnError = $OnError }

    $mode = { Update-PVBackupMode }
    (Get-PVBackupControl 'UseMasterRadio').Add_Checked($mode)
    (Get-PVBackupControl 'UseSeparateRadio').Add_Checked($mode)
    (Get-PVBackupControl 'PwBox').Add_PasswordChanged({ Update-PVBackupStrength })
    (Get-PVBackupControl 'BackupButton').Add_Click({ Invoke-PVBackupNow })
    (Get-PVBackupControl 'BackupAsButton').Add_Click({
        $dlg = [Microsoft.Win32.SaveFileDialog]::new()
        $dlg.Filter = 'Password Vault backup (*.pvbak)|*.pvbak'
        $dlg.DefaultExt = '.pvbak'
        $dlg.FileName = 'PasswordVault-{0}.pvbak' -f [DateTime]::Now.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)
        $dlg.OverwritePrompt = $false
        if ($dlg.ShowDialog($script:BP.Owner)) { Invoke-PVBackupNow -Destination $dlg.FileName }
    })
    (Get-PVBackupControl 'FolderButton').Add_Click({
        $dlg = [Microsoft.Win32.OpenFolderDialog]::new()
        $dlg.Title = 'Choose the backup folder'
        if (Test-Path -LiteralPath $script:BP.Folder) { $dlg.InitialDirectory = $script:BP.Folder }
        if ($dlg.ShowDialog($script:BP.Owner)) { $script:BP.Folder = $dlg.FolderName; Update-PVBackupList }
    })
    $list = Get-PVBackupControl 'BackupList'
    $list.Add_SelectionChanged({ Update-PVBackupButtons })
    $list.Add_MouseDoubleClick({ Invoke-PVBackupDialog -Mode Verify })
    (Get-PVBackupControl 'VerifyButton').Add_Click({ Invoke-PVBackupDialog -Mode Verify })
    (Get-PVBackupControl 'RestoreButton').Add_Click({ Invoke-PVBackupDialog -Mode Restore })
    (Get-PVBackupControl 'RefreshButton').Add_Click({ Update-PVBackupList })
    (Get-PVBackupControl 'OpenFileButton').Add_Click({
        $dlg = [Microsoft.Win32.OpenFileDialog]::new()
        $dlg.Filter = 'Password Vault backup (*.pvbak)|*.pvbak|All files (*.*)|*.*'
        if (Test-Path -LiteralPath $script:BP.Folder) { $dlg.InitialDirectory = $script:BP.Folder }
        if ($dlg.ShowDialog($script:BP.Owner)) { Invoke-PVBackupDialog -Mode Restore -Path $dlg.FileName }
    })

    Update-PVLastBackupText
    Update-PVBackupList
    return $root
}

function Close-PVBackupPage {
    [CmdletBinding()]
    param()
    if ($null -eq $script:BP) { return }
    foreach ($n in 'PwBox', 'ConfirmBox') { $script:BP.Root.FindName($n).Clear() }
    $script:BP.Root.FindName('BackupList').ItemsSource = $null
    $script:BP = $null
}

Export-ModuleMember -Function New-PVBackupPage, Close-PVBackupPage
