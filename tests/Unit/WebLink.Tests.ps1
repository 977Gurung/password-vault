#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    The website link only ever opens absolute http/https addresses.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Import-PVModuleUnderTest 'src/Core/WebLink.psm1'
}

Describe 'Website links' {
    It 'opens <Text> as <Expected>' -TestCases @(
        @{ Text = 'https://github.com'; Expected = 'https://github.com/' }
        @{ Text = 'http://intranet.corp.example/login?x=1'; Expected = 'http://intranet.corp.example/login?x=1' }
        @{ Text = '  https://portal.azure.com/#home  '; Expected = 'https://portal.azure.com/#home' }
        @{ Text = 'github.com'; Expected = 'https://github.com/' }
        @{ Text = 'mail.example.org:8443/owa'; Expected = 'https://mail.example.org:8443/owa' }
        @{ Text = 'HTTPS://EXAMPLE.COM/Path'; Expected = 'https://example.com/Path' }
    ) {
        param($Text, $Expected)
        (ConvertTo-PVWebUri $Text).AbsoluteUri | Should -Be $Expected
    }

    It 'treats a file-like name as a web address, never as a program: <Text>' -TestCases @(
        @{ Text = 'calc.exe' }, @{ Text = 'setup.msi' }, @{ Text = 'report.pdf' }
    ) {
        param($Text)
        (ConvertTo-PVWebUri $Text).Scheme | Should -Be 'https'
    }

    It 'never opens <Text>' -TestCases @(
        @{ Text = '' }, @{ Text = '   ' }, @{ Text = 'not a url' }, @{ Text = 'localhost' }
        @{ Text = 'file:///C:/Windows/System32/calc.exe' }, @{ Text = 'C:\Windows\System32\cmd.exe' }, @{ Text = '\\server\share\file.exe' }
        @{ Text = 'javascript:alert(1)' }, @{ Text = 'ms-settings:privacy' }, @{ Text = 'search-ms:query=x' }, @{ Text = 'mailto:a@b.com' }
        @{ Text = 'ftp://files.example.com' }, @{ Text = 'cmd.exe /c calc' }
        @{ Text = "https://example.com/`nsecond-line" }, @{ Text = 'https://exa mple.com' }, @{ Text = 'https://' }, @{ Text = 'https:///path' }
        @{ Text = 'https://example.com/"onclick' }
    ) {
        param($Text)
        ConvertTo-PVWebUri $Text | Should -BeNullOrEmpty
        Open-PVWebLink $Text | Should -BeFalse
    }
}
