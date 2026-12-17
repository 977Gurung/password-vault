#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    The compiled list and search index (spec 5.6: search across title, username, website,
    category, tags and description; filter; sort).
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestCrypto
    function New-S([string] $Title, [string] $User = '', [string] $Url = '', [string[]] $Tags = @(), [string] $Desc = '', [bool] $Fav = $false, [int] $DaysAgo = 0, [string] $Type = 'Website') {
        $s = [PasswordVault.Core.CredentialSummary]::new()
        $s.Title = $Title; $s.Username = $User; $s.Url = $Url; $s.Description = $Desc; $s.Favorite = $Fav; $s.Type = $Type
        foreach ($t in $Tags) { $s.Tags.Add($t) }
        $s.ModifiedUtc = [DateTime]::UtcNow.AddDays(-$DaysAgo)
        return $s
    }
    function New-Index {
        $ix = [PasswordVault.Core.CredentialIndex]::new()
        $ix.SetTypeLabels(@{ Website = 'Website login'; Vpn = 'VPN account' })
        $ix.SetCategories(@{ C1 = 'Work'; C2 = 'Personal' })
        $null = $ix.Upsert('A', (New-S 'GitHub' 'yub' 'https://github.com' @('dev') 'code hosting' $true 3), 'C1')
        $null = $ix.Upsert('B', (New-S 'azure portal' 'admin@corp' 'https://portal.azure.com' @() 'cloud' $false 1 'Vpn'), 'C1')
        $null = $ix.Upsert('C', (New-S 'Bank' 'me' '' @('money') 'savings' $true 10), 'C2')
        $null = $ix.Upsert('D', (New-S 'Éclair shop' '' '' @() '' $false 0), '')
        $null = $ix.UpsertDamaged('E', 'C2')
        return $ix
    }
    function Ids($views) { return @($views | ForEach-Object IdHex) }
}

Describe 'Credential index' {
    It 'lists everything sorted by title, case-insensitively and accent-aware, damaged rows included' {
        $ix = New-Index
        Ids ($ix.QueryViews('', '', $false, $false, $false)) | Should -Be @('E', 'B', 'C', 'D', 'A')
    }

    It 'matches each of the six fields: <Term>' -TestCases @(
        @{ Term = 'github'; Expect = @('A') }, @{ Term = 'ADMIN@'; Expect = @('B') }, @{ Term = 'portal.azure'; Expect = @('B') }
        @{ Term = 'personal'; Expect = @('C') }, @{ Term = 'money'; Expect = @('C') }, @{ Term = 'hosting'; Expect = @('A') }
    ) {
        param($Term, $Expect)
        Ids ((New-Index).QueryViews($Term, '', $false, $false, $false)) | Should -Be $Expect
    }

    It 'requires every term to match (AND), in any field' {
        $ix = New-Index
        Ids ($ix.QueryViews('work cloud', '', $false, $false, $false)) | Should -Be @('B')
        @($ix.QueryViews('work money', '', $false, $false, $false)).Count | Should -Be 0
        Ids ($ix.QueryViews('  work   ', '', $false, $false, $false)) | Should -Be @('B', 'A')
    }

    It 'never matches damaged rows with a search, and never matches type labels or other hidden text' {
        $ix = New-Index
        @($ix.QueryViews('damaged', '', $false, $false, $false)).Count | Should -Be 0
        @($ix.QueryViews('VPN account', '', $false, $false, $false)).Count | Should -Be 0
    }

    It 'filters by category and by favourites' {
        $ix = New-Index
        Ids ($ix.QueryViews('', 'C2', $false, $false, $false)) | Should -Be @('E', 'C')
        Ids ($ix.QueryViews('', '', $true, $false, $false)) | Should -Be @('C', 'A')
    }

    It 'sorts by modified date, newest first' {
        Ids ((New-Index).QueryViews('', '', $false, $true, $true)) | Select-Object -First 4 | Should -Be @('D', 'B', 'A', 'C')
    }

    It 'fills the row fields the list shows' {
        $v = (New-Index).Get('B')
        $v.TypeLabel | Should -Be 'VPN account'
        $v.Category | Should -Be 'Work'
        $v.Favorite | Should -BeFalse
        $v.Modified | Should -Match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$'
        (New-Index).Get('A').FavoriteGlyph | Should -Be ([string][char]0xE735)
        (New-Index).Get('E').Title | Should -Be '(damaged entry: failed its integrity check)'
    }

    It 'updates rows and search text when a category is renamed' {
        $ix = New-Index
        $ix.SetCategories(@{ C1 = 'Office'; C2 = 'Personal' })
        $ix.Get('A').Category | Should -Be 'Office'
        Ids ($ix.QueryViews('office', '', $false, $false, $false)) | Should -Be @('B', 'A')
        @($ix.QueryViews('work', '', $false, $false, $false)).Count | Should -Be 0
    }

    It 'replaces, removes and counts' {
        $ix = New-Index
        $ix.Count | Should -Be 5
        $ix.FavoriteCount | Should -Be 2
        $ix.DamagedCount | Should -Be 1
        $null = $ix.Upsert('A', (New-S 'GitLab'), 'C1')
        $ix.Get('A').Title | Should -Be 'GitLab'
        $ix.FavoriteCount | Should -Be 1
        $ix.Remove('C') | Should -BeTrue
        $ix.Count | Should -Be 4
        $ix.Clear()
        $ix.Count | Should -Be 0
    }

    It 'searches 10,000 entries in well under 100 ms' {
        $ix = [PasswordVault.Core.CredentialIndex]::new()
        for ($i = 0; $i -lt 10000; $i++) { $null = $ix.Upsert("id$i", (New-S "entry $i" "user$i" "https://site$i.example"), '') }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        foreach ($q in 'entry', 'user99', 'nothing', 'site1 example') { $null = $ix.QueryViews($q, '', $false, $false, $false) }
        ($sw.Elapsed.TotalMilliseconds / 4) | Should -BeLessThan 100
    }
}
