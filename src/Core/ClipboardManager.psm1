#Requires -Version 7.6
<#
.SYNOPSIS
    Secure clipboard handling (spec 4.5): copy one value at a time, exclude it from Windows
    clipboard history and cloud sync, clear it after a timeout, but only if it is still ours.

.DESCRIPTION
    Best effort, and documented as such: any program running in the session can read the
    clipboard while the value is on it.

    Windows formats used (documented by Microsoft for clipboard managers):
      ExcludeClipboardContentFromMonitorProcessing  - present: monitors should ignore it
      CanIncludeInClipboardHistory = DWORD 0          - keep out of Win+V history
      CanUploadToCloudClipboard    = DWORD 0          - keep out of cloud clipboard sync
#>
Set-StrictMode -Version Latest

$script:Clip = @{
    Sequence  = [uint32]0
    Owned     = $false
    ClearAt   = [DateTime]::MinValue
    Timer     = $null
    OnTick    = $null
    Label     = ''
}

function New-PVDwordStream {
    param([int] $Value)
    return [System.IO.MemoryStream]::new([BitConverter]::GetBytes($Value))
}

function Set-PVClipboardText {
    <#
    .SYNOPSIS Puts text on the clipboard with history/cloud exclusion and starts the clear timer.
    .PARAMETER Label   What was copied, for the status text ("Password", "Username").
    .PARAMETER OnTick  Script block called each second as & $OnTick <secondsLeft> <label>; 0 means cleared or no longer ours.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string] $Text,
        [Parameter(Mandatory)][ValidateRange(5, 300)][int] $ClearAfterSeconds,
        [string] $Label = 'Value',
        [scriptblock] $OnTick
    )
    if ([string]::IsNullOrEmpty($Text)) { return }

    $data = [System.Windows.DataObject]::new()
    $data.SetData([System.Windows.DataFormats]::UnicodeText, $Text)
    $data.SetData('ExcludeClipboardContentFromMonitorProcessing', (New-PVDwordStream 1))
    $data.SetData('CanIncludeInClipboardHistory', (New-PVDwordStream 0))
    $data.SetData('CanUploadToCloudClipboard', (New-PVDwordStream 0))
    [System.Windows.Clipboard]::SetDataObject($data, $true)

    $script:Clip.Sequence = [PasswordVault.Core.WindowsInterop]::ClipboardSequenceNumber
    $script:Clip.Owned = $true
    $script:Clip.ClearAt = [DateTime]::UtcNow.AddSeconds($ClearAfterSeconds)
    $script:Clip.OnTick = $OnTick
    $script:Clip.Label = $Label

    if ($null -eq $script:Clip.Timer) {
        $script:Clip.Timer = [System.Windows.Threading.DispatcherTimer]::new()
        $script:Clip.Timer.Interval = [TimeSpan]::FromSeconds(1)
        $script:Clip.Timer.Add_Tick({ Update-PVClipboardTimer })
    }
    $script:Clip.Timer.Stop()
    $script:Clip.Timer.Start()
    if ($OnTick) { & $OnTick $ClearAfterSeconds $Label }
}

function Test-PVClipboardStillOurs {
    <# .SYNOPSIS True when nobody has replaced the clipboard since we set it. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    return $script:Clip.Owned -and ([PasswordVault.Core.WindowsInterop]::ClipboardSequenceNumber -eq $script:Clip.Sequence)
}

function Update-PVClipboardTimer {
    $c = $script:Clip
    $left = [int][Math]::Ceiling(($c.ClearAt - [DateTime]::UtcNow).TotalSeconds)
    if (-not (Test-PVClipboardStillOurs)) {
        # Someone else copied something since: leave their content alone (spec 4.5).
        $c.Owned = $false
        $c.Timer.Stop()
        if ($c.OnTick) { & $c.OnTick 0 $c.Label }
        return
    }
    if ($left -le 0) {
        Clear-PVClipboardIfOwned
        return
    }
    if ($c.OnTick) { & $c.OnTick $left $c.Label }
}

function Clear-PVClipboardIfOwned {
    <# .SYNOPSIS Clears the clipboard now, but only if it still holds what we put there. Called on timeout, lock and exit. #>
    [CmdletBinding()]
    param()
    $c = $script:Clip
    if ($c.Timer) { $c.Timer.Stop() }
    if (Test-PVClipboardStillOurs) {
        try { [System.Windows.Clipboard]::Clear() } catch { }
    }
    $c.Owned = $false
    if ($c.OnTick) { & $c.OnTick 0 $c.Label }
}

function Get-PVClipboardPolicy {
    <# .SYNOPSIS Effective clipboard settings for this vault (from the context's SecuritySettings; safe defaults if missing). #>
    [CmdletBinding()]
    param($Context)
    $enabled = $true; $seconds = 30
    if ($Context -and $Context.PSObject.Properties.Name -contains 'SecuritySettings' -and $Context.SecuritySettings) {
        $s = $Context.SecuritySettings
        if ($s.ContainsKey('security.clipboardEnabled')) { $enabled = [bool]$s['security.clipboardEnabled'] }
        if ($s.ContainsKey('security.clipboardClearSeconds')) { $seconds = [int]$s['security.clipboardClearSeconds'] }
    }
    return [pscustomobject]@{ Enabled = $enabled; Seconds = $seconds }
}

Export-ModuleMember -Function Get-PVClipboardPolicy, Set-PVClipboardText, Clear-PVClipboardIfOwned, Test-PVClipboardStillOurs
