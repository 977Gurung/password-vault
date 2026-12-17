#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Import-PVModuleUnderTest 'src/UI/Shell.psm1'
}

Describe 'About dialog' {
    It 'shows only the name, version, a one-line description and the copyright' {
        $product = [pscustomobject]@{
            productName = 'Rebrand Test Vault'
            copyright   = "$([char]0x00A9) 2099 Example Author"
            description = 'offline, encrypted password manager'
        }
        $shown = & (Get-Module Shell) {
            param($product)
            $script:Captured = $null
            function Show-PVDialog { param($Heading, $Message, $Kind) $script:Captured = @{ Heading = $Heading; Message = $Message; Kind = $Kind }; 'OK' }
            $script:Shell = @{ AppVersion = '9.9.9-test'; Product = $product }
            try { Show-PVAbout; $script:Captured } finally { $script:Shell = $null; Remove-Item function:Show-PVDialog }
        } $product

        # Heading and copyright come from the product info, so a rebrand needs no code change.
        $shown.Heading | Should -Be 'Rebrand Test Vault'
        $shown.Kind | Should -Be 'App'
        $lines = @($shown.Message -split "`n" | Where-Object { $_ })
        $lines.Count | Should -Be 3
        $lines[0] | Should -Be 'Version 9.9.9-test'
        $lines[2] | Should -Be "$([char]0x00A9) 2099 Example Author"
    }

    It 'falls back to defaults when no product info is supplied' {
        $shown = & (Get-Module Shell) {
            $script:Captured = $null
            function Show-PVDialog { param($Heading, $Message, $Kind) $script:Captured = @{ Heading = $Heading; Message = $Message; Kind = $Kind }; 'OK' }
            $script:Shell = @{ AppVersion = '9.9.9-test' }
            try { Show-PVAbout; $script:Captured } finally { $script:Shell = $null; Remove-Item function:Show-PVDialog }
        }
        $shown.Heading | Should -Be 'Password Vault'
        @($shown.Message -split "`n" | Where-Object { $_ }).Count | Should -Be 3
    }
}
