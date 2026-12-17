#Requires -Version 7.6
<#
.SYNOPSIS
    Code-behind for the create / unlock window.

.DESCRIPTION
    UI layer only. Passwords leave the PasswordBox as SecureString copies and are handed
    straight to the callback that Main.ps1 supplies. That callback owns, uses and disposes
    them. This module never converts a password to a string, except while the user has
    chosen "show password". That is unavoidable in WPF, and documented as best effort.
#>
Set-StrictMode -Version Latest

$script:Login = $null

function Set-PVLoginMessage {
    param([string] $Text, [ValidateSet('Error', 'Info')][string] $Kind = 'Error')
    $msg = $script:Login.Window.FindName('MessageText')
    if ([string]::IsNullOrEmpty($Text)) {
        $msg.Visibility = 'Collapsed'
        return
    }
    $msg.Text = $Text
    $brush = if ($Kind -eq 'Error') { 'Brush.Danger' } else { 'Brush.TextSecondary' }
    $msg.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $brush)
    $msg.Visibility = 'Visible'
}

function Update-PVLoginRender {
    # Let WPF paint the busy message before a blocking call (key derivation takes about 1 s).
    $script:Login.Window.Dispatcher.Invoke([Action] {}, [System.Windows.Threading.DispatcherPriority]::Background)
}

function Set-PVRevealState {
    param([bool] $Reveal)
    $w = $script:Login.Window
    $box = $w.FindName('PasswordInput')
    $text = $w.FindName('PasswordReveal')
    if ($Reveal) {
        $text.Text = $box.Password          # creates a managed string while visible
        $box.Visibility = 'Collapsed'
        $text.Visibility = 'Visible'
        $w.FindName('RevealGlyph').Text = [string][char]0xED1A
        $text.Focus() | Out-Null
        $text.CaretIndex = $text.Text.Length
    }
    else {
        if ($text.Visibility -eq 'Visible') { $box.Password = $text.Text }
        $text.Clear()
        $text.Visibility = 'Collapsed'
        $box.Visibility = 'Visible'
        $w.FindName('RevealGlyph').Text = [string][char]0xE7B3
    }
    $script:Login.Revealed = $Reveal
}

function Start-PVThrottleCountdown {
    param([int] $Seconds)
    $state = $script:Login
    $state.RetryUntil = [DateTime]::UtcNow.AddSeconds($Seconds)
    $state.Window.FindName('ActionButton').IsEnabled = $false
    if ($null -eq $state.Timer) {
        $state.Timer = [System.Windows.Threading.DispatcherTimer]::new()
        $state.Timer.Interval = [TimeSpan]::FromMilliseconds(250)
        $state.Timer.Add_Tick({
            $s = $script:Login
            if ($null -eq $s) { return }
            $left = [int][Math]::Ceiling(($s.RetryUntil - [DateTime]::UtcNow).TotalSeconds)
            if ($left -le 0) {
                $s.Timer.Stop()
                $s.Window.FindName('ActionButton').IsEnabled = $true
                Set-PVLoginMessage 'You can try again now.' -Kind Info
            }
            else {
                Set-PVLoginMessage "Too many failed attempts. Try again in $left s."
            }
        })
    }
    $state.Timer.Start()
}

function Update-PVStrengthMeter {
    $s = $script:Login
    $w = $s.Window
    $pw = $w.FindName('PasswordInput').SecurePassword
    try { $strength = & $s.OnEvaluate $pw }
    finally { $pw.Dispose() }

    $bar = $w.FindName('StrengthBar')
    $bar.Value = [Math]::Max(1, $strength.Score)
    $brush = switch ($strength.Score) { 0 { 'Brush.Danger' } 1 { 'Brush.Danger' } 2 { 'Brush.Warning' } default { 'Brush.Success' } }
    $bar.SetResourceReference([System.Windows.Controls.ProgressBar]::ForegroundProperty, $brush)

    $label = switch ($strength.Reason) {
        'TooShort'       { "Too short: $($strength.Length) of 12 characters." }
        'TooPredictable' { 'Too predictable. Add length or mix in unrelated words.' }
        default          { 'Strong enough. About {0:N0} bits estimated.' -f $strength.EstimatedBits }
    }
    $w.FindName('StrengthText').Text = $label
}

function Show-PVLogin {
    <#
    .SYNOPSIS
        Shows the create or unlock window. Returns whatever the submit callback reports as
        Context once it succeeds, or $null if the window was closed.

    .PARAMETER OnSubmit
        & $OnSubmit <SecureString password> <SecureString confirm or $null>. It must dispose
        both and return @{ Status = 'Ok'|'Error'|'Throttled'|'Exit'; Message; RetryAfterSeconds; Context }.

    .PARAMETER OnEvaluate
        & $OnEvaluate <SecureString> returns a PasswordVault.Core.PasswordStrength (create mode).

    .PARAMETER OnRestore
        & $OnRestore <owner window> runs the restore flow and returns $true when a vault was
        restored. The login window then closes and returns the string 'Restored'.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)][ValidateSet('Light', 'Dark')][string] $Theme,
        [Parameter(Mandatory)][ValidateSet('Create', 'Unlock')][string] $Mode,
        [Parameter(Mandatory)][scriptblock] $OnSubmit,
        [scriptblock] $OnEvaluate,
        [scriptblock] $OnError,
        [int] $InitialRetryAfterSeconds = 0,
        [string] $KdfInfo = '',
        [string] $Message = '',
        [scriptblock] $OnRestore
    )

    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    # Import-PVXaml and Set-PVTheme come from Shell.psm1, which Main.ps1 imports first.
    # Never re-import it here: Import-Module -Force inside a module unloads the copy
    # Main uses, and the shell window could no longer be opened after login.

    $window = Import-PVXaml -Path (Join-Path $UiDirectory 'LoginWindow.xaml')
    Set-PVTheme -Window $window -Theme $Theme -ThemeDirectory (Join-Path $UiDirectory 'Themes')

    $script:Login = @{
        Window     = $window
        Mode       = $Mode
        OnSubmit   = $OnSubmit
        OnEvaluate = $OnEvaluate
        OnError    = $OnError
        Result     = $null
        Revealed   = $false
        Timer      = $null
        RetryUntil = [DateTime]::MinValue
        Busy       = $false
    }

    if ($Mode -eq 'Create') {
        $window.FindName('SubtitleText').Text = 'Create your vault. Choose a master password you will remember.'
        $window.FindName('CreatePanel').Visibility = 'Visible'
        $window.FindName('UnlockHelpPanel').Visibility = 'Collapsed'
        $window.FindName('ActionButton').Content = 'Create vault'
        $window.FindName('PasswordInput').Add_PasswordChanged({ Update-PVStrengthMeter })
    }
    $window.FindName('KdfInfoText').Text = $KdfInfo
    if ($Message) { Set-PVLoginMessage $Message -Kind Info }
    $restore = $window.FindName('RestoreButton')
    if ($OnRestore) {
        $script:Login.OnRestore = $OnRestore
        $restore.Add_Click({
            $s = $script:Login
            if ($s.Busy) { return }
            $ok = $false
            try { $ok = [bool](& $s.OnRestore $s.Window) }
            catch { if ($s.OnError) { try { & $s.OnError $_ } catch { } }; Set-PVLoginMessage 'The restore failed. Details are in the application log.' }
            if ($ok) { $s.Result = 'Restored'; $s.Window.Close() }
        })
    }
    else { $restore.Visibility = 'Collapsed' }

    $window.FindName('RevealButton').Add_Click({ Set-PVRevealState -Reveal (-not $script:Login.Revealed) })
    $window.FindName('ForgotButton').Add_Click({
        $t = $script:Login.Window.FindName('ForgotText')
        $t.Visibility = if ($t.Visibility -eq 'Visible') { 'Collapsed' } else { 'Visible' }
    })

    $window.FindName('ActionButton').Add_Click({
        $s = $script:Login
        if ($s.Busy) { return }
        $w = $s.Window
        if ($s.Revealed) { Set-PVRevealState -Reveal $false }

        $box = $w.FindName('PasswordInput')
        $confirmBox = $w.FindName('ConfirmInput')
        $probe = $box.SecurePassword   # a copy, so dispose it
        $empty = $probe.Length -eq 0
        $probe.Dispose()
        if ($empty) { Set-PVLoginMessage 'Enter your master password.'; return }

        $s.Busy = $true
        $w.FindName('ActionButton').IsEnabled = $false
        Set-PVLoginMessage $(if ($s.Mode -eq 'Create') { 'Creating the vault. Measuring this PC to set key-derivation strength...' } else { 'Unlocking...' }) -Kind Info
        $w.Cursor = [System.Windows.Input.Cursors]::Wait
        Update-PVLoginRender

        $result = $null
        try {
            $pw = $box.SecurePassword
            $confirm = if ($s.Mode -eq 'Create') { $confirmBox.SecurePassword } else { $null }
            $result = & $s.OnSubmit $pw $confirm
        }
        catch {
            $err = $_
            if ($s.OnError) { try { & $s.OnError $err } catch { } }
            # Our PV- messages are fixed text with no user data, so show them. Hide anything else.
            $e = $err.Exception
            while ($e.InnerException -and $e.Message -notmatch '^PV-') { $e = $e.InnerException }
            $text = if ($e.Message -match '^PV-') { $e.Message } else { 'Something went wrong. The details have been written to the application log.' }
            $result = @{ Status = 'Error'; Message = $text }
        }
        finally {
            $w.Cursor = $null
            $s.Busy = $false
            $w.FindName('ActionButton').IsEnabled = $true
        }

        switch ($result.Status) {
            'Ok' {
                $s.Result = $result.Context
                $w.Close()
            }
            'Exit' {
                $s.Result = $null
                $null = Show-PVDialog -Heading 'Password Vault will close' -Message $result.Message -Kind Error -Owner $w
                $w.Close()
            }
            'Throttled' {
                $box.Clear()
                Start-PVThrottleCountdown -Seconds $result.RetryAfterSeconds
            }
            default {
                Set-PVLoginMessage $result.Message
                $box.Clear()
                if ($s.Mode -eq 'Create') { $confirmBox.Clear() }
                if ($result.ContainsKey('RetryAfterSeconds') -and $result.RetryAfterSeconds -gt 0) {
                    Start-PVThrottleCountdown -Seconds $result.RetryAfterSeconds
                }
                $box.Focus() | Out-Null
            }
        }
    })

    $window.Add_ContentRendered({
        $script:Login.Window.FindName('PasswordInput').Focus() | Out-Null
    })

    $window.Add_Closed({
        # Wipe whatever the inputs still hold.
        $w = $script:Login.Window
        $w.FindName('PasswordInput').Clear()
        $w.FindName('ConfirmInput').Clear()
        $w.FindName('PasswordReveal').Clear()
        if ($script:Login.Timer) { $script:Login.Timer.Stop() }
    })

    if ($InitialRetryAfterSeconds -gt 0) {
        $window.Add_Loaded({ Start-PVThrottleCountdown -Seconds $script:Login.InitialRetry })
        $script:Login.InitialRetry = $InitialRetryAfterSeconds
    }

    try {
        $null = $window.ShowDialog()
        return $script:Login.Result
    }
    finally {
        $script:Login = $null
    }
}

Export-ModuleMember -Function Show-PVLogin
