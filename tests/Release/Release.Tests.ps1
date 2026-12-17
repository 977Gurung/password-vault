#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Phase 8: release tooling and the host EXE's integrity rules. The host's C# is compiled here
    with PowerShell's own compiler, so this runs without the .NET SDK.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    $Repo = Get-PVRepoRoot
    Import-Module (Join-Path $Repo 'build/ReleaseTools.psm1') -Force
    $Rid = if ($IsWindows) { 'win-x64' } else { 'linux-x64' }
    # Compiled in memory: a DLL file would stay locked on Windows while loaded, and block cleanup.
    if (-not ('PasswordVault.Host.AppIntegrity' -as [type])) {
        Add-Type -Path (Get-ChildItem (Join-Path $Repo 'host/PasswordVault.Host') -Filter '*.cs').FullName -IgnoreWarnings
    }

    function New-Stage {
        # The full staged tree, before sealing (src still on disk): used for staging checks.
        $dir = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        $null = New-Item -ItemType Directory -Path (Join-Path $dir "lib/$Rid") -Force
        Copy-PVAppFiles -RepoRoot $Repo -Destination $dir -RuntimeIdentifier $Rid
        return $dir
    }
    function New-Install {
        # What actually ships: src is sealed into a blob and removed from disk, then the manifest
        # is written over the on-disk files (bin, lib, config, docs).
        $dir = New-Stage
        $sealed = New-PVSealedCode -SrcDir (Join-Path $dir 'src') -OutFile (Join-Path $TestDrive ('sealed-' + [guid]::NewGuid().ToString('N').Substring(0, 6)))
        Remove-Item (Join-Path $dir 'src') -Recurse -Force
        $hash = New-PVAppManifest -Root $dir -Version 'test'
        return [pscustomobject]@{ Dir = $dir; Hash = $hash; Blob = [IO.File]::ReadAllBytes($sealed.BlobPath); Key = [Convert]::FromBase64String($sealed.KeyBase64) }
    }
    function Invoke-Verify([string] $Dir, [string] $Hash) {
        try { $null = [PasswordVault.Host.AppIntegrity]::Verify($Dir, $Hash); return 'OK' }
        catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; return $e.Message }
    }
}

Describe 'Release version' {
    It 'comes from src/Main.ps1 and gives the EXE a 4-part file version' {
        $v = Get-PVReleaseVersion -MainPath (Join-Path $Repo 'src/Main.ps1')
        $v.Full | Should -Match '^\d+\.\d+\.\d+'
        $v.File | Should -Match '^\d+\.\d+\.\d+\.0$'
    }
}

Describe 'Branding is centralized in config/Product.json' {
    BeforeAll {
        $Product = Get-PVProductInfo -RepoRoot $Repo
    }

    It 'reads product name, author and copyright from the one config file' {
        $Product.ProductName | Should -Not -BeNullOrEmpty
        $Product.Author | Should -Not -BeNullOrEmpty
        $Product.Copyright | Should -Match '\d{4}'
    }

    It 'does not hardcode the author name anywhere in code (it must come from the config)' {
        # Every code/build file must read identity from config/Product.json. If the author's
        # name is pasted into a script, a .cs file or a csproj, a rebrand would miss it.
        $name = $Product.Author
        $codeDirs = 'src', 'build', 'host', 'packaging', 'csharp'
        $hits = foreach ($d in $codeDirs) {
            $root = Join-Path $Repo $d
            if (-not (Test-Path $root)) { continue }
            Get-ChildItem -LiteralPath $root -Recurse -File -Include *.ps1, *.psm1, *.psd1, *.cs, *.csproj -ErrorAction SilentlyContinue |
                Where-Object { (Get-Content -LiteralPath $_.FullName -Raw) -like "*$name*" } |
                ForEach-Object { $_.FullName.Substring($Repo.Length + 1) }
        }
        $hits = @($hits)
        if ($hits.Count) { Write-Host "Author name hardcoded in: $($hits -join ', ')" }
        $hits.Count | Should -Be 0
    }

    It 'ships Product.json inside the app package so the running app can read it' {
        $stage = New-Stage
        Test-Path -LiteralPath (Join-Path $stage 'config/Product.json') | Should -BeTrue
    }

    It 'has an MIT LICENSE file at the repo root' {
        $license = Join-Path $Repo 'LICENSE'
        Test-Path -LiteralPath $license | Should -BeTrue
        (Get-Content -LiteralPath $license -Raw) | Should -Match 'MIT License'
    }
}

Describe 'Staging' {
    BeforeAll { $Stage = New-Stage }
    It 'ships the app code, configuration and documents' {
        foreach ($p in 'src/Main.ps1', 'src/UI/Assets/PasswordVault.ico', 'bin/PasswordVault.Core.dll', 'bin/manifest.json', 'config/DefaultSettings.json', 'docs/THIRD-PARTY-NOTICES.md') {
            Test-Path (Join-Path $Stage $p) | Should -BeTrue -Because $p
        }
    }
    It 'never ships tests, build tools, user data or the portable flag' {
        foreach ($p in 'tests', 'build', 'out', 'data', 'portable.flag', 'Run-Dev.cmd', 'csharp', 'host') { Test-Path (Join-Path $Stage $p) | Should -BeFalse -Because $p }
        @(Get-ChildItem $Stage -Recurse -File | Where-Object { $_.Extension -in '.pvdb', '.pvbak', '.log', '.tmp' }).Count | Should -Be 0
    }
}

Describe 'Sealed scripts' {
    BeforeAll {
        $Dir = New-Stage
        $Out = Join-Path $TestDrive ('blob-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        $Sealed = New-PVSealedCode -SrcDir (Join-Path $Dir 'src') -OutFile $Out
        $Blob = [IO.File]::ReadAllBytes($Out); $Key = [Convert]::FromBase64String($Sealed.KeyBase64)
        $Unsealed = [PasswordVault.Host.CodeSeal]::Unseal($Blob, $Key)
    }
    It 'packs every file under src with its path kept' {
        $Sealed.Files | Should -Be @(Get-ChildItem (Join-Path $Dir 'src') -Recurse -File).Count
        $Unsealed.ContainsKey('src/Main.ps1') | Should -BeTrue
        $Unsealed.ContainsKey('src/UI/ShellWindow.xaml') | Should -BeTrue
        $Unsealed.ContainsKey('src/Data/Schema.sql') | Should -BeTrue
    }
    It 'round-trips byte for byte' {
        $orig = [IO.File]::ReadAllBytes((Join-Path $Dir 'src/Core/VaultManager.psm1'))
        [System.Linq.Enumerable]::SequenceEqual([byte[]]$orig, [byte[]]$Unsealed['src/Core/VaultManager.psm1']) | Should -BeTrue
    }
    It 'is ciphertext, with no readable script text' {
        $text = [Text.Encoding]::ASCII.GetString($Blob)
        $text | Should -Not -Match 'function |Import-Module|PasswordVault'
    }
    It 'refuses a tampered blob or a wrong key' {
        $bad = [byte[]]$Blob.Clone(); $bad[$bad.Length - 1] = $bad[$bad.Length - 1] -bxor 1
        { [PasswordVault.Host.CodeSeal]::Unseal($bad, $Key) } | Should -Throw '*PV-HOST-003*'
        { [PasswordVault.Host.CodeSeal]::Unseal($Blob, [byte[]]::new(32)) } | Should -Throw '*PV-HOST-003*'
    }
    It 'unseals into an owner-only temp folder and cleans it up' {
        $t = [PasswordVault.Host.CodeSeal]::UnsealToTemp($Blob, $Key)
        try { Test-Path (Join-Path $t 'src/Main.ps1') | Should -BeTrue }
        finally { [PasswordVault.Host.CodeSeal]::CleanUp($t) }
        Test-Path $t | Should -BeFalse
    }
}

Describe 'Integrity of the on-disk files (bin, lib, config)' {
    BeforeAll {
        $Install = New-Install
        $Manifest = Get-Content (Join-Path $Install.Dir 'app-manifest.json') -Raw | ConvertFrom-Json
    }
    It 'ships no PowerShell scripts on disk (they are sealed in the EXE)' {
        @(Get-ChildItem $Install.Dir -Recurse -File -Filter '*.psm1').Count | Should -Be 0
        Test-Path (Join-Path $Install.Dir 'src') | Should -BeFalse
    }
    It 'lists the on-disk files with their SHA-256' {
        @($Manifest.files).Count | Should -Be @(Get-ChildItem $Install.Dir -Recurse -File | Where-Object Name -ne 'app-manifest.json').Count
        ($Manifest.files | Where-Object path -eq 'bin/PasswordVault.Core.dll').role | Should -Be 'code'
        ($Manifest.files | Where-Object path -eq 'docs/THIRD-PARTY-NOTICES.md').role | Should -Be 'doc'
    }
    It 'accepts the genuine files' { Invoke-Verify $Install.Dir $Install.Hash | Should -Be 'OK' }
    It 'refuses a build without an embedded hash' { Invoke-Verify $Install.Dir '' | Should -Match 'PV-HOST-002' }
    It 'refuses a manifest that does not match the EXE' { Invoke-Verify $Install.Dir ('AB' * 32) | Should -Match 'PV-HOST-003' }
    It 'refuses a changed configuration or library' {
        foreach ($rel in 'config/DefaultSettings.json', 'bin/PasswordVault.Core.dll') {
            $c = New-Install
            [IO.File]::AppendAllText((Join-Path $c.Dir $rel), ' ')
            Invoke-Verify $c.Dir $c.Hash | Should -Match "PV-HOST-003.*changed \($([regex]::Escape($rel))\)" -Because $rel
        }
    }
    It 'refuses a missing on-disk file' {
        $c = New-Install
        Remove-Item (Join-Path $c.Dir 'config/DefaultSettings.json')
        Invoke-Verify $c.Dir $c.Hash | Should -Match 'PV-HOST-003.*missing'
    }
    It 'refuses a planted script or library in a code folder' {
        foreach ($rel in 'config/evil.ps1', 'lib/Extra.dll', 'bin/evil.psm1') {
            $c = New-Install
            $null = New-Item -ItemType Directory -Path (Split-Path (Join-Path $c.Dir $rel)) -Force
            Set-Content (Join-Path $c.Dir $rel) 'x'
            Invoke-Verify $c.Dir $c.Hash | Should -Match 'PV-HOST-003.*unexpected' -Because $rel
        }
    }
    It 'allows extra documents and user data next to the app' {
        $c = New-Install
        Set-Content (Join-Path $c.Dir 'docs/notes.md') 'mine'
        $null = New-Item -ItemType Directory (Join-Path $c.Dir 'data/logs') -Force
        Set-Content (Join-Path $c.Dir 'data/vault.pvdb') 'x'
        Set-Content (Join-Path $c.Dir 'portable.flag') 'x'
        Invoke-Verify $c.Dir $c.Hash | Should -Be 'OK'
    }
}

Describe 'Host options' {
    It 'accepts no options, --self-test and --report' {
        ([PasswordVault.Host.HostOptions]::Parse(@())).SelfTest | Should -BeFalse
        $o = [PasswordVault.Host.HostOptions]::Parse(@('--self-test', '--report', 'r.txt'))
        $o.SelfTest | Should -BeTrue
        $o.ReportPath | Should -Be 'r.txt'
    }
    It 'refuses anything else' {
        { [PasswordVault.Host.HostOptions]::Parse(@('-Command', 'Get-Process')) } | Should -Throw '*PV-HOST-001*'
    }
}

Describe 'Host start-up diagnostics' {
    It 'describes the exception chain, so a start-up failure shows its cause' {
        $inner = [System.IO.FileNotFoundException]::new('libsodium.dll was not found')
        $outer = [System.InvalidOperationException]::new('Loading failed', $inner)
        $text = [PasswordVault.Host.HostCore]::Describe($outer)
        $text | Should -Match 'InvalidOperationException: Loading failed'
        $text | Should -Match 'caused by FileNotFoundException: libsodium\.dll was not found'
    }
    It 'loads the built-in commands from the bundled assemblies (CreateDefault, not CreateDefault2)' {
        $core = Get-Content (Join-Path $Repo 'host/PasswordVault.Host/HostCore.cs') -Raw
        $core | Should -Match 'InitialSessionState\.CreateDefault\(\)'
        $core | Should -Not -Match 'CreateDefault2\(\)'
    }
    It 'the build runs the packaged EXE self-test before zipping' {
        $b = Get-Content (Join-Path $Repo 'build/Build.ps1') -Raw
        $b.IndexOf("'--self-test'") | Should -BeGreaterThan 0
        $b.IndexOf("'--self-test'") | Should -BeLessThan $b.IndexOf('Compress-Archive')
    }
}

Describe 'Host source rules' {
    BeforeAll { $Program = Get-Content (Join-Path $Repo 'host/PasswordVault.Host/Program.cs') -Raw }
    It 'turns PowerShell telemetry and the update check off before any PowerShell code runs' {
        $i = $Program.IndexOf('POWERSHELL_TELEMETRY_OPTOUT')
        $i | Should -BeGreaterThan 0
        $i | Should -BeLessThan $Program.IndexOf('HostCore.Execute')
        $Program.IndexOf('POWERSHELL_UPDATECHECK') | Should -BeLessThan $Program.IndexOf('HostCore.Execute')
    }
    It 'hardens DLL loading first' { $Program.IndexOf('HardenDllSearch()') | Should -BeLessThan $Program.IndexOf('HostCore.Execute') }
    It 'keeps every PowerShell type out of Program.cs (so nothing loads before the opt-out)' {
        $Program | Should -Not -Match 'System\.Management\.Automation|Runspace|PowerShell\.Create'
    }
    It 'embeds no secrets: only a public hash and a flag' {
        $all = (Get-ChildItem (Join-Path $Repo 'host') -Recurse -File | ForEach-Object { Get-Content $_.FullName -Raw }) -join "`n"
        $all | Should -Not -Match '(?i)(password|secret|apikey|private key)\s*=\s*"[^"]+"'
    }
    It 'restores packages from nuget.org only, whatever else the PC has configured' {
        [xml]$cfg = Get-Content (Join-Path $Repo 'nuget.config') -Raw
        $cfg.SelectSingleNode('/configuration/packageSources/clear') | Should -Not -BeNullOrEmpty
        @($cfg.configuration.packageSources.add).Count | Should -Be 1
        $cfg.configuration.packageSources.add.value | Should -Be 'https://api.nuget.org/v3/index.json'
        Get-Content (Join-Path $Repo 'build/Build.ps1') -Raw | Should -Match '--configfile.+nugetConfig'
    }

    It 'builds a self-contained, per-user (asInvoker), DPI-aware app with the icon and version info' {
        $proj = Get-Content (Join-Path $Repo 'host/PasswordVault.Host/PasswordVault.Host.csproj') -Raw
        $proj | Should -Match '<SelfContained>true</SelfContained>'
        $proj | Should -Match 'PasswordVault\.ico'
        $proj | Should -Match 'RestorePackagesWithLockFile>true'
        $mf = Get-Content (Join-Path $Repo 'host/PasswordVault.Host/app.manifest') -Raw
        $mf | Should -Match 'level="asInvoker"'
        $mf | Should -Match 'PerMonitorV2'
    }
    It 'runs the sealed scripts: Program reads the embedded blob and key and calls ExecuteSealed' {
        $Program | Should -Match 'HostCore\.ExecuteSealed'
        $Program | Should -Match 'GetManifestResourceStream\("PasswordVault\.sealed"\)'
        $Program | Should -Match 'PVSealKey'
    }
    It 'embeds the sealed scripts and key in the EXE at build time' {
        $proj = Get-Content (Join-Path $Repo 'host/PasswordVault.Host/PasswordVault.Host.csproj') -Raw
        $proj | Should -Match 'LogicalName="PasswordVault\.sealed"'
        $proj | Should -Match 'Include="PVSealKey"'
        Get-Content (Join-Path $Repo 'build/Build.ps1') -Raw | Should -Match 'PVSealedPath=.+PVSealKey='
    }
    It 'checks only on-disk folders (src is not on disk)' {
        [PasswordVault.Host.AppIntegrity]::CodeFolders | Should -Be @('bin', 'lib', 'config')
    }
    It 'does not sign scripts one by one (they are sealed), only the installer, core and EXE' {
        $b = Get-Content (Join-Path $Repo 'build/Build.ps1') -Raw
        $b | Should -Match 'Sealing the scripts into the EXE'
        $b | Should -Match "Remove-Item -LiteralPath \(Join-Path \`$app 'src'\)"
    }
}

Describe 'Scripts that run on a clean PC work on Windows PowerShell 5.1' {
    It '<Name> uses no PowerShell 7-only syntax' -TestCases @(
        @{ Name = 'packaging/Install-PasswordVault.ps1' }, @{ Name = 'packaging/Uninstall-PasswordVault.ps1' }, @{ Name = 'build/Test-Release.ps1' }
    ) {
        param($Name)
        $path = Join-Path $Repo $Name
        $t = $null; $e = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref] $t, [ref] $e)
        @($e).Count | Should -Be 0
        Find-PVPs7OnlySyntax -Path $path | Should -BeNullOrEmpty
    }
    It 'the checker catches PowerShell 7-only syntax (negative control)' {
        $f = Join-Path $TestDrive 'ps7.ps1'
        Set-Content $f @'
$a = $b ?? 'x'
$c = $d ? 1 : 2
Get-Thing && Get-Other
1..3 | ForEach-Object -Parallel { $_ }
'@
        @(Find-PVPs7OnlySyntax -Path $f).Count | Should -BeGreaterThan 3
    }
}

Describe 'Checksum list' {
    It 'records every file and detects a change' {
        $d = Join-Path $TestDrive 'sums'; $null = New-Item -ItemType Directory "$d/sub" -Force
        Set-Content "$d/a.txt" 'a'; Set-Content "$d/sub/b.txt" 'b'
        $null = New-PVHashList -Root $d
        @(Test-PVHashList -Root $d).Count | Should -Be 0
        Set-Content "$d/sub/b.txt" 'changed'
        Test-PVHashList -Root $d | Should -Be @('Changed: sub/b.txt')
    }
}
