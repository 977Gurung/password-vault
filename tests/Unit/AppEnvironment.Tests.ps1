#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Import-PVModuleUnderTest 'src/Core/AppEnvironment.psm1'
}

Describe 'Runtime identifier' {
    It 'returns a supported RID for this machine' {
        Get-PVRuntimeIdentifier | Should -BeIn @('win-x64', 'win-arm64', 'linux-x64', 'linux-arm64')
    }
}

Describe 'Data root' {
    It 'uses .\data next to the app in portable mode' {
        $app = Join-Path $TestDrive 'portable-app'
        $null = New-Item -ItemType Directory -Path $app
        Set-Content -LiteralPath (Join-Path $app 'portable.flag') -Value ''
        $root = Resolve-PVDataRoot -AppRoot $app
        $root | Should -Be (Join-Path $app 'data')
        Test-Path -LiteralPath $root -PathType Container | Should -BeTrue
    }

    It 'restricts a new data folder to the current user and SYSTEM' -Skip:(-not $IsWindows) {
        $app = Join-Path $TestDrive 'acl-app'
        $null = New-Item -ItemType Directory -Path $app
        Set-Content -LiteralPath (Join-Path $app 'portable.flag') -Value ''
        $root = Resolve-PVDataRoot -AppRoot $app

        $acl = [System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.DirectoryInfo]::new($root))
        $acl.AreAccessRulesProtected | Should -BeTrue
        $sids = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $sids | Should -Be (@($me, 'S-1-5-18') | Sort-Object)
    }
}

Describe 'Single instance' {
    It 'blocks a second holder of the same mutex name' {
        $name = 'Local\PV-Test-{0}' -f [guid]::NewGuid().ToString('N')
        $first = Enter-PVSingleInstance -Name $name
        try {
            $first | Should -Not -BeNullOrEmpty
            # A second acquisition from another thread must fail.
            $job = Start-ThreadJob -ScriptBlock {
                param($n)
                $created = $false
                $m = [System.Threading.Mutex]::new($true, $n, [ref] $created)
                $m.Dispose()
                $created
            } -ArgumentList $name
            ($job | Wait-Job | Receive-Job) | Should -BeFalse
        }
        finally { Exit-PVSingleInstance -Mutex $first }
    }
}

Describe 'Dependency manifest' {
    BeforeEach {
        $lib = Join-Path $TestDrive ('lib-{0}' -f [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $lib
        Set-Content -LiteralPath (Join-Path $lib 'a.dll') -Value 'alpha' -NoNewline
        $hash = (Get-FileHash -LiteralPath (Join-Path $lib 'a.dll') -Algorithm SHA256).Hash
        @{ files = @(@{ name = 'a.dll'; sha256 = $hash }) } | ConvertTo-Json -Depth 3 |
            Set-Content -LiteralPath (Join-Path $lib 'manifest.json')
    }

    It 'accepts an untouched folder' {
        { Test-PVDependencyManifest -LibDirectory $lib } | Should -Not -Throw
    }
    It 'rejects a modified file' {
        Set-Content -LiteralPath (Join-Path $lib 'a.dll') -Value 'tampered' -NoNewline
        { Test-PVDependencyManifest -LibDirectory $lib } | Should -Throw '*PV-DEP-003*'
    }
    It 'rejects an extra file (DLL planting)' {
        Set-Content -LiteralPath (Join-Path $lib 'evil.dll') -Value 'x'
        { Test-PVDependencyManifest -LibDirectory $lib } | Should -Throw '*PV-DEP-004*'
    }
    It 'rejects a missing file' {
        Remove-Item -LiteralPath (Join-Path $lib 'a.dll')
        { Test-PVDependencyManifest -LibDirectory $lib } | Should -Throw '*PV-DEP-002*'
    }
    It 'rejects a folder with no manifest' {
        Remove-Item -LiteralPath (Join-Path $lib 'manifest.json')
        { Test-PVDependencyManifest -LibDirectory $lib } | Should -Throw '*PV-DEP-001*'
    }
}
