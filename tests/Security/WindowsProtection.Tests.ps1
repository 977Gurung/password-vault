#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Spec 11, security: "auto-lock clears active session keys" and "clipboard timeout", plus the
    design's "a simulated suspend locks the vault". These need WPF, a window handle and the
    Windows clipboard, so they run in a child pwsh started with -STA, on Windows only.
    Run from an interactive desktop session (the clipboard isn't available to services).
#>

BeforeDiscovery { $NotWindows = -not $IsWindows }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    $Repo = Get-PVRepoRoot

    function Invoke-StaScript([string] $Body) {
        $path = Join-Path $TestDrive ('sta-{0}.ps1' -f [guid]::NewGuid().ToString('N').Substring(0, 8))
        @"
`$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
Import-Module '$Repo/tests/TestHelpers.psm1' -Force
Initialize-PVTestCrypto
Import-PVModuleUnderTest 'src/Core/AutoLock.psm1'
Import-PVModuleUnderTest 'src/Core/ClipboardManager.psm1'
Add-Type -Namespace PVTest -Name Win32 -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern System.IntPtr SendMessageW(System.IntPtr h, uint m, System.IntPtr w, System.IntPtr l);'
function Wait-UI([double] `$Seconds) {
    `$frame = [System.Windows.Threading.DispatcherFrame]::new()
    `$t = [System.Windows.Threading.DispatcherTimer]::new()
    `$t.Interval = [TimeSpan]::FromSeconds(`$Seconds)
    `$t.Add_Tick({ `$t.Stop(); `$frame.Continue = `$false }.GetNewClosure())
    `$t.Start()
    [System.Windows.Threading.Dispatcher]::PushFrame(`$frame)
}
`$results = [ordered]@{}
$Body
`$results | ConvertTo-Json -Compress
"@ | Set-Content -LiteralPath $path
        $out = & (Get-Process -Id $PID).Path -NoProfile -STA -File $path 2>&1
        $json = @($out | Where-Object { "$_".StartsWith('{') }) | Select-Object -Last 1
        if (-not $json) { throw "Child script failed: $($out -join [Environment]::NewLine)" }
        return $json | ConvertFrom-Json -AsHashtable
    }
}

Describe 'Lock triggers and key wiping (Windows)' -Skip:$NotWindows {
    BeforeAll {
        $R = Invoke-StaScript @'
$w = [System.Windows.Window]::new()
$hwnd = [System.Windows.Interop.WindowInteropHelper]::new($w).EnsureHandle()

# 1. The watcher on its own: session lock, suspend, and an unrelated message.
$watch = [PasswordVault.Core.SessionLockWatcher]::new($hwnd)
$null = [PVTest.Win32]::SendMessageW($hwnd, 0x0010 + 0x1000, [IntPtr]::Zero, [IntPtr]::Zero)   # WM_USER-range noise
$results.Unrelated = $watch.LockRequested
$null = [PVTest.Win32]::SendMessageW($hwnd, 0x02B1, [IntPtr]7, [IntPtr]::Zero)             # WM_WTSSESSION_CHANGE / WTS_SESSION_LOCK
$results.SessionLock = "$($watch.LockRequested)/$($watch.Reason)"
$watch.Reset()
$null = [PVTest.Win32]::SendMessageW($hwnd, 0x0218, [IntPtr]4, [IntPtr]::Zero)             # WM_POWERBROADCAST / PBT_APMSUSPEND
$results.Suspend = "$($watch.LockRequested)/$($watch.Reason)"
$watch.Reset()
$null = [PVTest.Win32]::SendMessageW($hwnd, 0x02B1, [IntPtr]4, [IntPtr]::Zero)             # WTS_REMOTE_DISCONNECT
$results.Remote = "$($watch.LockRequested)/$($watch.Reason)"
$watch.Dispose()

# 2. Auto-lock end to end: a simulated suspend makes the timer call OnLock, which locks the session.
$pw = New-PVTestSecret 'windows protection test 1'
$session = ([PasswordVault.Core.VaultSession]::Create($pw, [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3))).Session
$state = @{ Reason = ''; Calls = 0 }
Start-PVAutoLock -Window $w -Minutes 5 -OnLock { param($r) $state.Reason = $r; $state.Calls++; $session.Lock() }.GetNewClosure()
$null = [PVTest.Win32]::SendMessageW($hwnd, 0x0218, [IntPtr]4, [IntPtr]::Zero)
Wait-UI 2.5
$results.AutoLockReason = $state.Reason
$results.AutoLockCalls = $state.Calls
$results.SessionUnlockedAfter = $session.IsUnlocked
$results.UseAfterLock = try { $null = $session.EncryptSummary([PasswordVault.Core.VaultCrypto]::NewId(), [PasswordVault.Core.CredentialSummary]::new()); 'allowed' } catch { $_.Exception.InnerException.Message }
Stop-PVAutoLock

# 3. Idle timeout: pretend the last input was 61 s ago.
$session2 = ([PasswordVault.Core.VaultSession]::Create($pw, [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3))).Session
$state2 = @{ Reason = '' }
Start-PVAutoLock -Window $w -Minutes 1 -OnLock { param($r) $state2.Reason = $r; $session2.Lock() }.GetNewClosure()
& (Get-Module AutoLock) { $script:AL.LastInput -= 61000 }
Wait-UI 2.5
$results.IdleReason = $state2.Reason
$results.IdleSessionUnlocked = $session2.IsUnlocked
Stop-PVAutoLock
$pw.Dispose()
'@
    }

    It 'ignores unrelated window messages' { $R.Unrelated | Should -BeFalse }
    It 'flags a Windows session lock' { $R.SessionLock | Should -Be 'True/SessionLock' }
    It 'flags sleep (suspend)' { $R.Suspend | Should -Be 'True/Suspend' }
    It 'flags a remote-desktop disconnect' { $R.Remote | Should -Be 'True/RemoteDisconnect' }
    It 'locks once on a simulated suspend, and the session keys are wiped' {
        $R.AutoLockReason | Should -Be 'Suspend'
        $R.AutoLockCalls | Should -Be 1
        $R.SessionUnlockedAfter | Should -BeFalse
        $R.UseAfterLock | Should -Match 'PV-CRY-003'
    }
    It 'locks after the idle timeout' {
        $R.IdleReason | Should -Be 'Idle'
        $R.IdleSessionUnlocked | Should -BeFalse
    }
}

Describe 'Clipboard timeout (Windows)' -Skip:$NotWindows {
    BeforeAll {
        $R = Invoke-StaScript @'
$canary = 'PV-CLIP-CANARY-' + [guid]::NewGuid().ToString('N')
# 1. Cleared after the timeout, and marked to stay out of history and cloud sync.
Set-PVClipboardText -Text $canary -ClearAfterSeconds 5 -Label 'Password'
$formats = [System.Windows.Clipboard]::GetDataObject().GetFormats()
$results.Formats = ($formats -join ',')
$results.Before = [System.Windows.Clipboard]::GetText() -eq $canary
Wait-UI 6.5
$results.AfterTimeout = [System.Windows.Clipboard]::ContainsText()

# 2. Not cleared if anyone copied something else meanwhile. (If you copy something yourself
#    while the tests run, that counts too: the check is only that the clipboard was left alone.)
Set-PVClipboardText -Text $canary -ClearAfterSeconds 5 -Label 'Password'
Wait-UI 0.5
[System.Windows.Clipboard]::SetText('the user copied this')
Wait-UI 6
$results.OthersKeptHasText = [System.Windows.Clipboard]::ContainsText()
$results.OthersKeptIsCanary = [System.Windows.Clipboard]::GetText() -eq $canary

# 3. Cleared at once on lock.
Set-PVClipboardText -Text $canary -ClearAfterSeconds 300 -Label 'Password'
Clear-PVClipboardIfOwned
$results.AfterLock = [System.Windows.Clipboard]::ContainsText()
[System.Windows.Clipboard]::Clear()
'@
    }

    It 'puts the value on the clipboard with history and cloud exclusion formats' {
        $R.Before | Should -BeTrue
        $R.Formats | Should -Match 'CanIncludeInClipboardHistory'
        $R.Formats | Should -Match 'CanUploadToCloudClipboard'
        $R.Formats | Should -Match 'ExcludeClipboardContentFromMonitorProcessing'
    }
    It 'clears it after the timeout' { $R.AfterTimeout | Should -BeFalse }
    It "leaves the user's own later copy alone" {
        $R.OthersKeptHasText | Should -BeTrue -Because 'someone else copied text after us, so it must not be cleared'
        $R.OthersKeptIsCanary | Should -BeFalse
    }
    It 'clears it immediately on lock' { $R.AfterLock | Should -BeFalse }
}
