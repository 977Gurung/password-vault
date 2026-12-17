#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    $Repo = Get-PVRepoRoot
    function Read-IcoSizes([string] $Path) {
        $b = [IO.File]::ReadAllBytes($Path)
        if ($b[0] -ne 0 -or $b[1] -ne 0 -or $b[2] -ne 1 -or $b[3] -ne 0) { throw 'not an ICO file' }
        $count = $b[4] + 256 * $b[5]
        return @(for ($i = 0; $i -lt $count; $i++) { $w = $b[6 + 16 * $i]; if ($w -eq 0) { 256 } else { [int]$w } }) | Sort-Object
    }
}

Describe 'App icon' {
    It 'ships one .ico with every Windows size from 16 to 256 pixels (<Path>)' -TestCases @(
        @{ Path = 'src/UI/Assets/PasswordVault.ico' }, @{ Path = 'assets/icon/PasswordVault.ico' }
    ) {
        param($Path)
        Read-IcoSizes (Join-Path $Repo $Path) | Should -Be @(16, 20, 24, 32, 40, 48, 64, 128, 256)
    }

    It 'the app copy is identical to the source copy' {
        (Get-FileHash (Join-Path $Repo 'src/UI/Assets/PasswordVault.ico')).Hash | Should -Be (Get-FileHash (Join-Path $Repo 'assets/icon/PasswordVault.ico')).Hash
    }

    It 'has a vector version for use inside the app (Icon.App)' {
        [xml]$x = Get-Content -LiteralPath (Join-Path $Repo 'src/UI/Themes/Styles.xaml') -Raw
        $ns = [System.Xml.XmlNamespaceManager]::new($x.NameTable); $ns.AddNamespace('x', 'http://schemas.microsoft.com/winfx/2006/xaml')
        @($x.SelectNodes('//*[@x:Key="Icon.App"]', $ns)).Count | Should -Be 1
    }

    It 'is used by the sidebar, the login window and the About dialog' {
        foreach ($f in 'ShellWindow.xaml', 'LoginWindow.xaml', 'DialogWindow.xaml') {
            Get-Content -LiteralPath (Join-Path $Repo "src/UI/$f") -Raw | Should -Match '\{DynamicResource Icon\.App\}' -Because $f
        }
    }
}
