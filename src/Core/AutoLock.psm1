#Requires -Version 7.6
<#
.SYNOPSIS
    Automatic locking (spec 8): after N minutes without keyboard or mouse input to the app,
    when Windows locks, disconnects or goes to sleep, and optionally when minimised.

.DESCRIPTION
    Runs entirely on the WPF dispatcher thread:
      - InputManager.PreProcessInput records the time of the last input to any app window.
      - SessionLockWatcher (compiled core) flags lock/disconnect/suspend messages, and a
        1-second DispatcherTimer polls that flag and the idle time.
    The lock itself is done by the OnLock callback (the shell closes and Main wipes keys).
#>
Set-StrictMode -Version Latest

$script:AL = $null

function Test-PVIdleExpired {
    <# .SYNOPSIS Pure check, so it can be unit-tested: has the idle time reached the limit? #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][long] $LastInputTick, [Parameter(Mandatory)][long] $NowTick, [Parameter(Mandatory)][int] $Minutes)
    if ($Minutes -le 0) { return $false }
    return ($NowTick - $LastInputTick) -ge ([long]$Minutes * 60000)
}

function Start-PVAutoLock {
    <#
    .SYNOPSIS Starts watching. OnLock is called once, as & $OnLock <reason>.
    .PARAMETER Reason values: Idle, SessionLock, ConsoleDisconnect, RemoteDisconnect, Suspend, Minimized.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Window,
        [Parameter(Mandatory)][ValidateRange(1, 1440)][int] $Minutes,
        [bool] $LockOnMinimize = $false,
        [Parameter(Mandatory)][scriptblock] $OnLock
    )
    Stop-PVAutoLock
    $script:AL = @{
        Window = $Window; Minutes = $Minutes; LockOnMinimize = $LockOnMinimize; OnLock = $OnLock
        LastInput = [Environment]::TickCount64; Fired = $false; Watcher = $null; Timer = $null; InputHandler = $null; StateHandler = $null
    }

    $script:AL.InputHandler = [System.Windows.Input.PreProcessInputEventHandler] { $script:AL.LastInput = [Environment]::TickCount64 }
    [System.Windows.Input.InputManager]::Current.add_PreProcessInput($script:AL.InputHandler)

    $hwnd = [System.Windows.Interop.WindowInteropHelper]::new($Window).Handle
    $script:AL.Watcher = [PasswordVault.Core.SessionLockWatcher]::new($hwnd)

    $script:AL.StateHandler = [System.EventHandler] {
        if ($script:AL -and $script:AL.LockOnMinimize -and $script:AL.Window.WindowState -eq [System.Windows.WindowState]::Minimized) {
            Invoke-PVAutoLockFire 'Minimized'
        }
    }
    $Window.add_StateChanged($script:AL.StateHandler)

    $script:AL.Timer = [System.Windows.Threading.DispatcherTimer]::new()
    $script:AL.Timer.Interval = [TimeSpan]::FromSeconds(1)
    $script:AL.Timer.Add_Tick({
        $al = $script:AL
        if ($null -eq $al -or $al.Fired) { return }
        if ($al.Watcher.LockRequested) { Invoke-PVAutoLockFire $al.Watcher.Reason; return }
        if (Test-PVIdleExpired -LastInputTick $al.LastInput -NowTick ([Environment]::TickCount64) -Minutes $al.Minutes) {
            Invoke-PVAutoLockFire 'Idle'
        }
    })
    $script:AL.Timer.Start()
}

function Invoke-PVAutoLockFire {
    param([string] $Reason)
    $al = $script:AL
    if ($null -eq $al -or $al.Fired) { return }
    $al.Fired = $true
    $al.Timer.Stop()
    & $al.OnLock $Reason
}

function Update-PVAutoLockSettings {
    <# .SYNOPSIS Applies changed settings without restarting (from the Settings page). #>
    [CmdletBinding()]
    param([ValidateRange(1, 1440)][int] $Minutes, [bool] $LockOnMinimize)
    if ($null -eq $script:AL) { return }
    if ($PSBoundParameters.ContainsKey('Minutes')) { $script:AL.Minutes = $Minutes }
    if ($PSBoundParameters.ContainsKey('LockOnMinimize')) { $script:AL.LockOnMinimize = $LockOnMinimize }
    $script:AL.LastInput = [Environment]::TickCount64
}

function Stop-PVAutoLock {
    [CmdletBinding()]
    param()
    $al = $script:AL
    if ($null -eq $al) { return }
    if ($al.Timer) { $al.Timer.Stop() }
    if ($al.InputHandler) { [System.Windows.Input.InputManager]::Current.remove_PreProcessInput($al.InputHandler) }
    if ($al.StateHandler) { $al.Window.remove_StateChanged($al.StateHandler) }
    if ($al.Watcher) { $al.Watcher.Dispose() }
    $script:AL = $null
}

Export-ModuleMember -Function Test-PVIdleExpired, Start-PVAutoLock, Update-PVAutoLockSettings, Stop-PVAutoLock
