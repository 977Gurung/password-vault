#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeDiscovery {
    $uiRoot = Join-Path $PSScriptRoot '../../src/UI'
    $XamlFiles = Get-ChildItem -LiteralPath $uiRoot -Recurse -Filter '*.xaml' | ForEach-Object { @{ Path = $_.FullName; Name = $_.Name } }
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    $UiRoot = Join-Path (Get-PVRepoRoot) 'src/UI'

    function Get-XamlKeys([string] $Path) {
        [xml]$x = Get-Content -LiteralPath $Path -Raw
        $ns = [System.Xml.XmlNamespaceManager]::new($x.NameTable)
        $ns.AddNamespace('x', 'http://schemas.microsoft.com/winfx/2006/xaml')
        return @($x.SelectNodes('//*[@x:Key]', $ns) | ForEach-Object { $_.GetAttribute('Key', 'http://schemas.microsoft.com/winfx/2006/xaml') }) | Sort-Object
    }
}

Describe 'XAML files are well-formed (any OS)' {
    It '<Name> parses as XML with no DTD' -TestCases $XamlFiles {
        param($Path)
        $settings = [System.Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $reader = [System.Xml.XmlReader]::Create($Path, $settings)
        try { { while ($reader.Read()) { } } | Should -Not -Throw }
        finally { $reader.Dispose() }
    }

    It '<Name> has no x:Class and no inline event handlers' -TestCases $XamlFiles {
        param($Path)
        $text = Get-Content -LiteralPath $Path -Raw
        $text | Should -Not -Match 'x:Class='
        $text | Should -Not -Match '\s(Click|Loaded|SelectionChanged|KeyDown|TextChanged)="'
    }
}

Describe 'Themes' {
    It 'Light and Dark define exactly the same resource keys' {
        $light = Get-XamlKeys (Join-Path $UiRoot 'Themes/Light.xaml')
        $dark  = Get-XamlKeys (Join-Path $UiRoot 'Themes/Dark.xaml')
        $light | Should -Be $dark
    }

    It 'every Brush.* referenced anywhere in the UI is defined by the themes' {
        $defined = Get-XamlKeys (Join-Path $UiRoot 'Themes/Dark.xaml')
        $used = Get-ChildItem -LiteralPath $UiRoot -Recurse -Include '*.xaml', '*.psm1' |
            ForEach-Object { [regex]::Matches((Get-Content -LiteralPath $_.FullName -Raw), 'Brush\.[A-Za-z]+') } |
            ForEach-Object Value | Sort-Object -Unique
        foreach ($key in $used) { $defined | Should -Contain $key }
    }
}

Describe 'Shell window' {
    It 'declares the eight navigation pages in spec order' {
        [xml]$x = Get-Content -LiteralPath (Join-Path $UiRoot 'ShellWindow.xaml') -Raw
        $tags = @($x.SelectNodes("//*[local-name()='ListBoxItem']") | ForEach-Object { $_.GetAttribute('Tag') })
        $tags | Should -Be @('Dashboard', 'AllCredentials', 'Favorites', 'Categories', 'Generator', 'Health', 'Backup', 'Settings')
    }

    It 'loads the shell, login, editor and pages through the WPF XamlReader with both themes' -Skip:(-not $IsWindows) {
        # WPF needs an STA thread, so run the check in a child pwsh started with -STA.
        $script = Join-Path $TestDrive 'xaml-load.ps1'
        @"
`$ErrorActionPreference = 'Stop'
Import-Module '$((Join-Path (Get-PVRepoRoot) 'src/UI/Shell.psm1'))' -Force
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
`$w = Import-PVXaml -Path '$((Join-Path $UiRoot 'ShellWindow.xaml'))'
Set-PVTheme -Window `$w -Theme Dark  -ThemeDirectory '$((Join-Path $UiRoot 'Themes'))'
Set-PVTheme -Window `$w -Theme Light -ThemeDirectory '$((Join-Path $UiRoot 'Themes'))'
if (`$null -eq `$w.FindName('NavList') -or `$w.Resources.MergedDictionaries.Count -ne 2) { exit 2 }
if (`$null -eq `$w.Icon -or `$w.Icon.PixelWidth -lt 16) { exit 3 }   # app icon on every themed window
# Every other window and page must load too, inside a themed window.
foreach (`$f in 'LoginWindow.xaml', 'CredentialEditor.xaml', 'VaultPage.xaml', 'CategoriesPage.xaml', 'GeneratorPage.xaml', 'HealthPage.xaml', 'SettingsPage.xaml', 'BackupPage.xaml', 'RestoreDialog.xaml', 'DashboardPage.xaml', 'DialogWindow.xaml') {
    `$x = Import-PVXaml -Path (Join-Path '$UiRoot' `$f)
    if (`$x -is [System.Windows.Window]) { Set-PVTheme -Window `$x -Theme Dark -ThemeDirectory '$((Join-Path $UiRoot 'Themes'))'; if (`$null -eq `$x.Icon) { exit 4 } }
    else { `$w.FindName('PageHost').Content = `$x; `$null = `$w.FindName('PageHost').Content }
}
exit 0
"@ | Set-Content -LiteralPath $script
        $pwsh = (Get-Process -Id $PID).Path
        & $pwsh -NoProfile -STA -File $script
        $LASTEXITCODE | Should -Be 0
    }
}
