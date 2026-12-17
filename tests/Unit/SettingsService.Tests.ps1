#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Import-PVModuleUnderTest 'src/Services/SettingsService.psm1'
    $Defaults = Join-Path (Get-PVRepoRoot) 'config/DefaultSettings.json'

    function Write-UserSettings([string] $Json) {
        $path = Join-Path $TestDrive ('settings-{0}.json' -f [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $path -Value $Json -Encoding utf8NoBOM
        return $path
    }
}

Describe 'Default settings' {
    It 'loads every schema key from DefaultSettings.json with no issues' {
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath (Join-Path $TestDrive 'missing.json')
        $s.Issues | Should -BeNullOrEmpty
        foreach ($name in Get-PVSettingNames) { $s.Values.Contains($name) | Should -BeTrue }
    }

    It 'uses the spec defaults: 5 min auto-lock, 30 s clipboard, clipboard enabled' {
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath (Join-Path $TestDrive 'missing.json')
        Get-PVSetting $s 'security.autoLockMinutes'       | Should -Be 5
        Get-PVSetting $s 'security.clipboardClearSeconds' | Should -Be 30
        Get-PVSetting $s 'security.clipboardEnabled'      | Should -BeTrue
    }

    It 'treats an invalid defaults file as fatal' {
        $bad = Join-Path $TestDrive 'bad-defaults.json'
        Set-Content -LiteralPath $bad -Value '{ "ui": { "theme": "Dark" } }'
        { Import-PVSettings -DefaultsPath $bad -UserPath (Join-Path $TestDrive 'x.json') } | Should -Throw '*PV-SET-010*'
    }
}

Describe 'User overrides' {
    It 'applies a valid user-scope override' {
        $u = Write-UserSettings '{ "ui": { "theme": "Light", "windowWidth": 1600 } }'
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath $u
        Get-PVSetting $s 'ui.theme'       | Should -Be 'Light'
        Get-PVSetting $s 'ui.windowWidth' | Should -Be 1600
        $s.Issues | Should -BeNullOrEmpty
    }

    It 'ignores security.* keys in settings.json and reports NotUserEditable' {
        $u = Write-UserSettings '{ "security": { "autoLockMinutes": 1440, "clipboardEnabled": true } }'
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath $u
        Get-PVSetting $s 'security.autoLockMinutes' | Should -Be 5
        @($s.Issues | Where-Object Issue -eq 'NotUserEditable').Count | Should -Be 2
    }

    It 'ignores unknown keys without echoing their names' {
        $u = Write-UserSettings '{ "ui": { "canaryKeyName12345": 1 } }'
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath $u
        $s.Issues.Count | Should -Be 1
        $s.Issues[0].Issue   | Should -Be 'UnknownSetting'
        $s.Issues[0].Setting | Should -Be 'unknown'
    }

    It 'rejects out-of-range and wrongly typed values, keeping defaults' -TestCases @(
        @{ Json = '{ "ui": { "windowWidth": 10 } }';         Name = 'ui.windowWidth'; Expected = 1280 }
        @{ Json = '{ "ui": { "windowWidth": "wide" } }';     Name = 'ui.windowWidth'; Expected = 1280 }
        @{ Json = '{ "ui": { "theme": "Neon" } }';           Name = 'ui.theme';       Expected = 'Dark' }
        @{ Json = '{ "ui": { "theme": "dark" } }';           Name = 'ui.theme';       Expected = 'Dark' }
        @{ Json = '{ "logging": { "retentionDays": 0 } }';   Name = 'logging.retentionDays'; Expected = 7 }
    ) {
        param($Json, $Name, $Expected)
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath (Write-UserSettings $Json)
        Get-PVSetting $s $Name | Should -Be $Expected
        @($s.Issues | Where-Object Issue -eq 'InvalidValue').Count | Should -Be 1
    }

    It 'falls back to defaults when settings.json is corrupt' {
        $u = Write-UserSettings '{ this is not json'
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath $u
        Get-PVSetting $s 'ui.theme' | Should -Be 'Dark'
        $s.Issues[0].Issue | Should -Be 'Unreadable'
    }
}

Describe 'Changing and saving settings' {
    It 'refuses to set a vault-scope setting through the user API' {
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath (Join-Path $TestDrive 'a.json')
        { Set-PVSetting $s 'security.autoLockMinutes' 60 } | Should -Throw '*PV-SET-005*'
    }

    It 'validates values on set' {
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath (Join-Path $TestDrive 'b.json')
        { Set-PVSetting $s 'ui.theme' 'Purple' } | Should -Throw '*PV-SET-003*'
        { Set-PVSetting $s 'nope.nope' 1 }       | Should -Throw '*PV-SET-001*'
    }

    It 'round-trips user settings and writes no security keys' {
        $path = Join-Path $TestDrive 'roundtrip/settings.json'
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath $path
        Set-PVSetting $s 'ui.theme' 'Light'
        Set-PVSetting $s 'ui.windowHeight' 900
        Save-PVUserSettings -Settings $s

        $raw = Get-Content -LiteralPath $path -Raw
        $raw | Should -Not -Match 'security'
        $again = Import-PVSettings -DefaultsPath $Defaults -UserPath $path
        Get-PVSetting $again 'ui.theme'        | Should -Be 'Light'
        Get-PVSetting $again 'ui.windowHeight' | Should -Be 900
        $again.Issues | Should -BeNullOrEmpty
    }

    It 'overwrites an existing file atomically and leaves no temp files' {
        $dir = Join-Path $TestDrive 'atomic'
        $path = Join-Path $dir 'settings.json'
        $s = Import-PVSettings -DefaultsPath $Defaults -UserPath $path
        Save-PVUserSettings -Settings $s
        Set-PVSetting $s 'ui.theme' 'Light'
        Save-PVUserSettings -Settings $s
        (Get-ChildItem -LiteralPath $dir -Force).Name | Should -Be @('settings.json')
        (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).ui.theme | Should -Be 'Light'
    }
}
