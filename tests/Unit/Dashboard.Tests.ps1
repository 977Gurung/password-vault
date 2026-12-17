#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Import-PVModuleUnderTest 'src/Core/DashboardService.psm1'
    function Ev([string] $Type, [string] $Time) { [pscustomobject]@{ EventType = $Type; Timestamp = $Time } }
    function New-Data([hashtable] $Over = @{}) {
        $d = [ordered]@{ Credentials = 3; FavoriteCount = 1; Categories = 10; Damaged = 0; NeedAttention = 0; Weak = 0; Reused = 0
                         Recent = @(); Favorites = @(); LastBackupUtc = [DateTime]::UtcNow.AddDays(-2); TamperWarning = $false
                         AutoLockMinutes = 5; ClipboardSeconds = 30; CaptureProtection = $false
                         Unlock = [pscustomobject]@{ PreviousUnlockUtc = $null; FailedSincePrevious = 0; Since = 'None' } }
        foreach ($k in $Over.Keys) { $d[$k] = $Over[$k] }
        return [pscustomobject]$d
    }
}

Describe 'Unlock history (newest event first)' {
    It 'finds the previous unlock and counts failures since then' {
        $h = Get-PVUnlockHistory -Events @(
            (Ev 'UnlockSuccess' '2026-12-10T10:00:00.0000000Z')
            (Ev 'UnlockFailure' '2026-12-10T09:59:00.0000000Z')
            (Ev 'UnlockFailure' '2026-12-10T09:58:00.0000000Z')
            (Ev 'AutoLock' '2026-12-09T18:00:00.0000000Z')
            (Ev 'UnlockSuccess' '2026-12-09T17:00:00.0000000Z')
            (Ev 'UnlockFailure' '2026-12-09T16:00:00.0000000Z'))
        $h.FailedSincePrevious | Should -Be 2
        $h.PreviousUnlockUtc | Should -Be ([DateTime]::new(2026, 12, 9, 17, 0, 0, [DateTimeKind]::Utc))
    }
    It 'stops at vault creation or a restore' {
        $h = Get-PVUnlockHistory -Events @((Ev 'UnlockSuccess' 'x'), (Ev 'UnlockFailure' 'x'), (Ev 'RestoreCompleted' 'x'), (Ev 'UnlockSuccess' '2026-01-01T00:00:00Z'))
        $h.FailedSincePrevious | Should -Be 1
        $h.PreviousUnlockUtc | Should -BeNullOrEmpty
        $h.Since | Should -Be 'RestoreCompleted'
    }
    It 'copes with no events' {
        (Get-PVUnlockHistory -Events @()).FailedSincePrevious | Should -Be 0
    }
}

Describe 'Security status lines' {
    It 'all good: only Ok lines' {
        $lines = @(Get-PVSecurityStatusLines -Data (New-Data))
        @($lines | Where-Object Level -ne 'Ok').Count | Should -Be 0
        ($lines.Text -join ' ') | Should -Match 'Last backup 2 days ago'
    }
    It 'warns about a missing or old backup, failed attempts and weak passwords' {
        $t = @(Get-PVSecurityStatusLines -Data (New-Data @{ LastBackupUtc = $null; Weak = 2; Reused = 1
            Unlock = [pscustomobject]@{ PreviousUnlockUtc = [DateTime]::UtcNow.AddDays(-1); FailedSincePrevious = 3; Since = 'UnlockSuccess' } }))
        @($t | Where-Object Level -eq 'Warning').Text -join '|' | Should -Match 'No backup yet.*3 failed unlock attempts.*2 weak, 1 reused'
        @(Get-PVSecurityStatusLines -Data (New-Data @{ LastBackupUtc = [DateTime]::UtcNow.AddDays(-45) }) | Where-Object Level -eq 'Warning').Text | Should -Match '45 days ago'
    }
    It 'reports tampering and damaged entries as danger, and drops the "passed" line' {
        $t = @(Get-PVSecurityStatusLines -Data (New-Data @{ TamperWarning = $true; Damaged = 2 }))
        @($t | Where-Object Level -eq 'Danger').Count | Should -Be 2
        ($t.Text -join ' ') | Should -Not -Match 'Integrity check passed'
    }
    It 'says when copying is turned off' {
        (@(Get-PVSecurityStatusLines -Data (New-Data @{ ClipboardSeconds = 0 })).Text -join ' ') | Should -Match 'turned off'
    }
}
