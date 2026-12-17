#Requires -Version 7.6
<#
.SYNOPSIS Code-behind for the Settings page: vault security settings, appearance, master password change.
.DESCRIPTION
    Master passwords stay in PasswordBox.SecurePassword (SecureString) and go to the core as
    SecureBuffer. They are never read into a .NET string here.
#>
Set-StrictMode -Version Latest

$script:SP = $null
$script:PageLabels = [ordered]@{
    Dashboard = 'Dashboard'; AllCredentials = 'All Credentials'; Favorites = 'Favorites'; Categories = 'Categories'
    Generator = 'Password Generator'; Health = 'Password Health'; Backup = 'Backup & Restore'; Settings = 'Settings'
}

function Get-PVSettingsControl { param([string] $Name) return $script:SP.Root.FindName($Name) }

function Set-PVSettingsMessage {
    param([string] $Control, [string] $Text, [ValidateSet('Ok', 'Error')][string] $Kind = 'Error')
    $t = Get-PVSettingsControl $Control
    $t.Text = $Text
    $t.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $(if ($Kind -eq 'Ok') { 'Brush.Success' } else { 'Brush.Danger' }))
}

function ConvertTo-PVIntOrNull {
    param([string] $Text)
    $n = 0
    if ([int]::TryParse($Text.Trim(), [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref] $n)) { return $n }
    return $null
}

function Read-PVSecurityForm {
    $s = $script:SP.Context.SecuritySettings
    (Get-PVSettingsControl 'AutoLockBox').Text = [string]$s['security.autoLockMinutes']
    (Get-PVSettingsControl 'LockOnMinimizeCheck').IsChecked = [bool]$s['security.lockOnMinimize']
    (Get-PVSettingsControl 'ClipboardEnabledCheck').IsChecked = [bool]$s['security.clipboardEnabled']
    (Get-PVSettingsControl 'ClipboardSecondsBox').Text = [string]$s['security.clipboardClearSeconds']
    (Get-PVSettingsControl 'CaptureCheck').IsChecked = [bool]$s['security.screenCaptureProtection']
    (Get-PVSettingsControl 'MaxAttemptsBox').Text = [string]$s['security.maxFailedAttempts']
}

function Save-PVSecurityForm {
    $sp = $script:SP
    $wanted = [ordered]@{}
    $checks = @(
        @{ Name = 'security.autoLockMinutes'; Box = 'AutoLockBox'; Label = 'Auto-lock minutes'; Min = 1; Max = 1440 }
        @{ Name = 'security.clipboardClearSeconds'; Box = 'ClipboardSecondsBox'; Label = 'Clipboard seconds'; Min = 5; Max = 300 }
        @{ Name = 'security.maxFailedAttempts'; Box = 'MaxAttemptsBox'; Label = 'Failed attempts'; Min = 0; Max = 100 }
    )
    foreach ($c in $checks) {
        $n = ConvertTo-PVIntOrNull (Get-PVSettingsControl $c.Box).Text
        if ($null -eq $n -or $n -lt $c.Min -or $n -gt $c.Max) {
            Set-PVSettingsMessage 'SecurityMessage' "$($c.Label) must be a whole number from $($c.Min) to $($c.Max)."
            (Get-PVSettingsControl $c.Box).Focus() | Out-Null
            return
        }
        $wanted[$c.Name] = $n
    }
    $wanted['security.lockOnMinimize'] = [bool](Get-PVSettingsControl 'LockOnMinimizeCheck').IsChecked
    $wanted['security.clipboardEnabled'] = [bool](Get-PVSettingsControl 'ClipboardEnabledCheck').IsChecked
    $wanted['security.screenCaptureProtection'] = [bool](Get-PVSettingsControl 'CaptureCheck').IsChecked

    $changed = @()
    try {
        foreach ($name in $wanted.Keys) {
            if ($sp.Context.SecuritySettings[$name] -ne $wanted[$name]) {
                Set-PVVaultSecuritySetting -Context $sp.Context -Name $name -Value $wanted[$name] -Confirm:$false
                $changed += $name
            }
        }
    }
    catch {
        if ($sp.OnError) { try { & $sp.OnError $_ } catch { } }
        Set-PVSettingsMessage 'SecurityMessage' 'The settings could not be saved. Details are in the application log.'
        return
    }
    if ($changed.Count -eq 0) { Set-PVSettingsMessage 'SecurityMessage' 'Nothing changed.' -Kind Ok; return }
    if ($sp.OnSecurityChanged) { & $sp.OnSecurityChanged }
    Set-PVSettingsMessage 'SecurityMessage' "Saved $($changed.Count) setting$(if ($changed.Count -ne 1) { 's' })." -Kind Ok
}

function Update-PVNewPasswordStrength {
    $box = Get-PVSettingsControl 'NewPwBox'
    $bar = Get-PVSettingsControl 'NewPwStrength'
    $text = Get-PVSettingsControl 'NewPwStrengthText'
    if ($box.SecurePassword.Length -eq 0) { $bar.Value = 0; $text.Text = ''; return }
    $pw = $box.SecurePassword
    try { $st = [PasswordVault.Core.PasswordPolicy]::Evaluate($pw) }
    finally { $pw.Dispose() }
    $bar.Value = [Math]::Max(1, $st.Score)
    $brush = switch ($st.Score) { 0 { 'Brush.Danger' } 1 { 'Brush.Danger' } 2 { 'Brush.Warning' } default { 'Brush.Success' } }
    $bar.SetResourceReference([System.Windows.Controls.ProgressBar]::ForegroundProperty, $brush)
    $text.Text = switch ($st.Reason) {
        'TooShort'       { "Too short: $($st.Length) of 12 characters." }
        'TooPredictable' { 'Too predictable. Add length or mix in unrelated words.' }
        default          { 'Strong enough. About {0:N0} bits estimated.' -f $st.EstimatedBits }
    }
}

function Invoke-PVChangeMasterPassword {
    $sp = $script:SP
    $curBox = Get-PVSettingsControl 'CurrentPwBox'
    $newBox = Get-PVSettingsControl 'NewPwBox'
    $confBox = Get-PVSettingsControl 'ConfirmPwBox'
    $cur = $curBox.SecurePassword; $new = $newBox.SecurePassword; $conf = $confBox.SecurePassword
    $curBuf = $null; $newBuf = $null
    try {
        if ($cur.Length -eq 0) { Set-PVSettingsMessage 'PasswordMessage' 'Enter your current master password.'; return }
        $st = [PasswordVault.Core.PasswordPolicy]::Evaluate($new)
        if (-not $st.MeetsMinimum) {
            Set-PVSettingsMessage 'PasswordMessage' $(if ($st.Reason -eq 'TooShort') { 'The new password must be at least 12 characters.' }
                                                      else { 'The new password is too predictable. Make it longer, or use several unrelated words.' })
            return
        }
        if (-not [PasswordVault.Core.PasswordPolicy]::AreEqual($new, $conf)) { Set-PVSettingsMessage 'PasswordMessage' "The new passwords don't match."; return }
        if ([PasswordVault.Core.PasswordPolicy]::AreEqual($new, $cur)) { Set-PVSettingsMessage 'PasswordMessage' 'The new password is the same as the current one.'; return }

        $msg = "There is no recovery. Make sure you'll remember the new one, and update any written copy kept somewhere safe. Existing backups still open with the password they were made with."
        if ((Show-PVDialog -Heading 'Change the master password?' -Message $msg -Kind Warning -Buttons YesNo -YesText 'Change password' -Destructive) -ne 'Yes') { return }

        [System.Windows.Input.Mouse]::OverrideCursor = [System.Windows.Input.Cursors]::Wait
        $curBuf = [PasswordVault.Core.SecureBuffer]::FromSecureString($cur)
        $newBuf = [PasswordVault.Core.SecureBuffer]::FromSecureString($new)
        # Fresh benchmark: same target as vault creation, so the new KDF cost suits this PC.
        $kdf = [PasswordVault.Core.KdfParameters]::Benchmark(750, 256 * 1024)
        try {
            Set-PVMasterPassword -Context $sp.Context -CurrentPassword $curBuf -NewPassword $newBuf -Kdf $kdf -Confirm:$false
        }
        catch {
            $inner = $_.Exception
            while ($inner.InnerException -and $inner -isnot [PasswordVault.Core.InvalidMasterPasswordException]) { $inner = $inner.InnerException }
            if ($inner -is [PasswordVault.Core.InvalidMasterPasswordException]) {
                if ($sp.OnEvent) { try { & $sp.OnEvent 'MasterPasswordChanged' @{ Status = 'WrongPassword' } } catch { } }
                Set-PVSettingsMessage 'PasswordMessage' 'The current master password is incorrect.'
                return
            }
            throw
        }
        if ($sp.OnEvent) { try { & $sp.OnEvent 'MasterPasswordChanged' @{ Status = 'Changed'; MemoryKiB = $kdf.MemoryKiB; Iterations = $kdf.Iterations } } catch { } }
        $curBox.Clear(); $newBox.Clear(); $confBox.Clear()
        Set-PVSettingsMessage 'PasswordMessage' 'Master password changed. Use the new one next time you unlock.' -Kind Ok
    }
    catch {
        if ($sp.OnError) { try { & $sp.OnError $_ } catch { } }
        Set-PVSettingsMessage 'PasswordMessage' 'The master password was not changed. Details are in the application log.'
    }
    finally {
        [System.Windows.Input.Mouse]::OverrideCursor = $null
        if ($curBuf) { $curBuf.Dispose() }
        if ($newBuf) { $newBuf.Dispose() }
        $cur.Dispose(); $new.Dispose(); $conf.Dispose()
    }
}

function New-PVSettingsPage {
    <#
    .PARAMETER OnSecurityChanged  Called after security settings are saved, so the shell re-applies them.
    .PARAMETER OnThemeChanged     & $OnThemeChanged <'Light'|'Dark'>
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)] $Context,
        [Parameter(Mandatory)][scriptblock] $GetSetting,
        [Parameter(Mandatory)][scriptblock] $SetSetting,
        [scriptblock] $OnSecurityChanged,
        [scriptblock] $OnThemeChanged,
        [scriptblock] $OnEvent,
        [scriptblock] $OnError
    )
    $root = Import-PVXaml -Path (Join-Path $UiDirectory 'SettingsPage.xaml')
    $script:SP = @{
        Root = $root; Context = $Context; GetSetting = $GetSetting; SetSetting = $SetSetting
        OnSecurityChanged = $OnSecurityChanged; OnThemeChanged = $OnThemeChanged; OnEvent = $OnEvent; OnError = $OnError; Loading = $true
    }

    Read-PVSecurityForm

    $theme = Get-PVSettingsControl 'ThemeBox'
    $theme.ItemsSource = @('Dark', 'Light')
    $theme.SelectedItem = [string](& $GetSetting 'ui.theme')
    $pages = @(foreach ($k in $script:PageLabels.Keys) { [pscustomobject]@{ Key = $k; Label = $script:PageLabels[$k] } })
    $start = Get-PVSettingsControl 'StartPageBox'
    $start.ItemsSource = $pages
    $start.DisplayMemberPath = 'Label'
    $current = [string](& $GetSetting 'ui.startPage')
    $start.SelectedItem = ($pages | Where-Object Key -eq $current | Select-Object -First 1)

    $theme.Add_SelectionChanged({
        if ($script:SP.Loading) { return }
        $t = [string](Get-PVSettingsControl 'ThemeBox').SelectedItem
        if ($script:SP.OnThemeChanged) { & $script:SP.OnThemeChanged $t } else { & $script:SP.SetSetting 'ui.theme' $t }
    })
    $start.Add_SelectionChanged({
        if ($script:SP.Loading) { return }
        $p = (Get-PVSettingsControl 'StartPageBox').SelectedItem
        if ($p) { & $script:SP.SetSetting 'ui.startPage' $p.Key }
    })
    (Get-PVSettingsControl 'SaveSecurityButton').Add_Click({ Save-PVSecurityForm })
    (Get-PVSettingsControl 'NewPwBox').Add_PasswordChanged({ Update-PVNewPasswordStrength })
    (Get-PVSettingsControl 'ChangePwButton').Add_Click({ Invoke-PVChangeMasterPassword })

    $script:SP.Loading = $false
    return $root
}

function Close-PVSettingsPage {
    <# .SYNOPSIS Clears any typed master passwords (on navigation or lock). #>
    [CmdletBinding()]
    param()
    if ($null -eq $script:SP) { return }
    foreach ($n in 'CurrentPwBox', 'NewPwBox', 'ConfirmPwBox') { $script:SP.Root.FindName($n).Clear() }
    $script:SP = $null
}

Export-ModuleMember -Function New-PVSettingsPage, Close-PVSettingsPage
