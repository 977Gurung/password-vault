#Requires -Version 7.6
<#
.SYNOPSIS
    Building blocks for build\Build.ps1: version, staging, integrity manifest, file hash list,
    signing and checks. Kept separate so they can be tested without the .NET SDK.
#>
Set-StrictMode -Version Latest

# Code that the app loads. The host checks these at every start (AppIntegrity.cs).
$script:CodeFolders = @('bin', 'lib', 'config')   # on-disk code; src ships sealed inside the EXE

function Get-PVReleaseVersion {
    <#
    .SYNOPSIS Reads $script:AppVersion from src\Main.ps1, the single source of the version.
    .OUTPUTS @{ Full = '1.0.0-rc.1'; Numeric = '1.0.0'; File = '1.0.0.0' }
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $MainPath)
    $m = [regex]::Match((Get-Content -LiteralPath $MainPath -Raw), "\`$script:AppVersion\s*=\s*'((\d+)\.(\d+)\.(\d+)[^']*)'")
    if (-not $m.Success) { throw "No `$script:AppVersion = 'x.y.z...' found in $MainPath." }
    $numeric = '{0}.{1}.{2}' -f $m.Groups[2].Value, $m.Groups[3].Value, $m.Groups[4].Value
    return [pscustomobject]@{ Full = $m.Groups[1].Value; Numeric = $numeric; File = "$numeric.0" }
}

function Get-PVProductInfo {
    <#
    .SYNOPSIS Reads config\Product.json, the single source of product identity.
    .DESCRIPTION
        One place holds product name, author, company, copyright, description and
        repository URL. The build (EXE metadata, installer Publisher, signing-cert
        subject) and the running app (About dialog) all read from here, so rebranding
        a fork means editing only config\Product.json. The version is separate: it
        lives in src\Main.ps1 ($script:AppVersion), read by Get-PVReleaseVersion.
    .OUTPUTS pscustomobject with ProductName, ShortName, Author, Company, Copyright, Description, RepositoryUrl
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $RepoRoot)

    $defaults = [ordered]@{
        ProductName   = 'Password Vault'
        ShortName     = 'PasswordVault'
        Author        = ''
        Company       = ''
        Copyright     = "$([char]0x00A9) $((Get-Date).Year)"
        Description   = 'Offline, encrypted password manager'
        RepositoryUrl = ''
    }
    $path = Join-Path $RepoRoot 'config/Product.json'
    if (-not (Test-Path -LiteralPath $path)) { throw "config/Product.json is missing from $RepoRoot." }
    $json = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    $map = @{ ProductName='productName'; ShortName='shortName'; Author='author'; Company='company';
              Copyright='copyright'; Description='description'; RepositoryUrl='repositoryUrl' }
    foreach ($key in @($defaults.Keys)) {
        $value = $json.($map[$key])
        if ($null -ne $value -and "$value".Trim()) { $defaults[$key] = "$value" }
    }
    # Company falls back to Author so a fork that fills only "author" still brands fully.
    if (-not $defaults.Company -and $defaults.Author) { $defaults.Company = $defaults.Author }
    [pscustomobject]$defaults
}

function Copy-PVAppFiles {
    <#
    .SYNOPSIS
        Copies what the app needs at run time, and its documents, into Destination:
        src\, bin\, lib\<rid>\, config\, docs and notices. Never copies tests, build tools,
        user data, logs, portable.flag or development leftovers.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $RepoRoot,
        [Parameter(Mandatory)][string] $Destination,
        [Parameter(Mandatory)][string] $RuntimeIdentifier,
        [string[]] $Documents = @('README.md', 'THIRD-PARTY-NOTICES.md', 'docs/UserGuide.md', 'docs/ReleaseNotes.md', 'docs/SecurityAssessment.md')
    )
    $null = New-Item -ItemType Directory -Path $Destination -Force
    $copy = @(
        @{ From = 'src'; To = 'src' }
        @{ From = 'bin'; To = 'bin' }
        @{ From = "lib/$RuntimeIdentifier"; To = "lib/$RuntimeIdentifier" }
        @{ From = 'config'; To = 'config' }
    )
    foreach ($c in $copy) {
        $from = Join-Path $RepoRoot $c.From
        if (-not (Test-Path -LiteralPath $from -PathType Container)) { throw "Missing $($c.From). Run Restore-Dependencies.ps1 and Build-Core.ps1 first." }
        $to = Join-Path $Destination $c.To
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $to) -Force
        Copy-Item -LiteralPath $from -Destination $to -Recurse -Force
    }
    $docsDir = Join-Path $Destination 'docs'
    $null = New-Item -ItemType Directory -Path $docsDir -Force
    foreach ($d in $Documents) {
        $p = Join-Path $RepoRoot $d
        if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p -Destination (Join-Path $docsDir (Split-Path -Leaf $d)) -Force }
    }
    # Leftovers that must never ship.
    Get-ChildItem -LiteralPath $Destination -Recurse -Force -File |
        Where-Object { $_.Name -in 'portable.flag', '.DS_Store', 'Thumbs.db' -or $_.Extension -in '.tmp', '.log', '.pvdb', '.pvbak', '.pdb' } |
        Remove-Item -Force
}

function Get-PVRelativePath {
    param([string] $Root, [string] $Path)
    return [IO.Path]::GetRelativePath($Root, $Path).Replace('\', '/')
}

function New-PVAppManifest {
    <#
    .SYNOPSIS
        Writes app-manifest.json in Root (SHA-256 of every file under Root, sorted by path) and
        returns the SHA-256 (hex) of the manifest file itself, to embed in the host EXE.
        Run it after signing: signing changes the scripts.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Root, [Parameter(Mandatory)][string] $Version)
    $files = Get-ChildItem -LiteralPath $Root -Recurse -File |
        Where-Object { $_.Name -ne 'app-manifest.json' } |
        ForEach-Object {
            $rel = Get-PVRelativePath $Root $_.FullName
            [ordered]@{
                path   = $rel
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
                role   = $(if ($script:CodeFolders -contains $rel.Split('/')[0]) { 'code' } else { 'doc' })
            }
        } | Sort-Object { $_.path }
    $doc = [ordered]@{ format = 1; product = 'Password Vault'; version = $Version; files = @($files) }
    $path = Join-Path $Root 'app-manifest.json'
    [IO.File]::WriteAllText($path, ($doc | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
}

function New-PVHashList {
    <# .SYNOPSIS Writes SHA256SUMS.txt for every file under Root ("<hash> *<path>", the sha256sum format). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Root, [string] $FileName = 'SHA256SUMS.txt')
    $lines = Get-ChildItem -LiteralPath $Root -Recurse -File | Where-Object { $_.Name -ne $FileName } |
        Sort-Object { Get-PVRelativePath $Root $_.FullName } |
        ForEach-Object { '{0} *{1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), (Get-PVRelativePath $Root $_.FullName) }
    $out = Join-Path $Root $FileName
    [IO.File]::WriteAllLines($out, [string[]]@($lines), [Text.UTF8Encoding]::new($false))
    return $out
}

function Test-PVHashList {
    <# .SYNOPSIS Checks a SHA256SUMS.txt. Returns the problems found (empty when all match). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Root, [string] $FileName = 'SHA256SUMS.txt')
    $problems = [System.Collections.Generic.List[string]]::new()
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $Root $FileName))) {
        if ($line -notmatch '^([0-9a-f]{64}) \*(.+)$') { $problems.Add("Bad line: $line"); continue }
        $p = Join-Path $Root $Matches[2]
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $problems.Add("Missing: $($Matches[2])"); continue }
        if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne $Matches[1].ToUpperInvariant()) { $problems.Add("Changed: $($Matches[2])") }
    }
    return $problems.ToArray()
}

function Find-PVPs7OnlySyntax {
    <#
    .SYNOPSIS
        Finds syntax Windows PowerShell 5.1 can't run, in scripts that must work on a clean PC
        (the installer and the release check). Returns "line: construct" strings.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref] $tokens, [ref] $errors)
    $found = [System.Collections.Generic.List[string]]::new()
    foreach ($t in $tokens) {
        $kind = $t.Kind.ToString()
        if ($kind -in 'QuestionQuestion', 'QuestionQuestionEquals', 'QuestionDot', 'QuestionLBracket', 'AndAnd', 'OrOr') {
            $found.Add("$($t.Extent.StartLineNumber): $($t.Text)")
        }
    }
    foreach ($n in $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.TernaryExpressionAst] -or $x -is [System.Management.Automation.Language.PipelineChainAst] }, $true)) {
        $found.Add("$($n.Extent.StartLineNumber): $($n.GetType().Name -replace 'Ast$')")
    }
    $text = Get-Content -LiteralPath $Path -Raw
    foreach ($p in @('ForEach-Object\s+-Parallel', '#Requires\s+-Version\s+[6-9]', '\$IsWindows', '\$IsLinux', 'ConvertFrom-Json\s+[^\r\n]*-AsHashtable', 'Get-Content\s+[^\r\n]*-AsByteStream', '\[System\.IO\.Path\]::GetRelativePath', '\[IO\.Path\]::GetRelativePath')) {
        foreach ($mm in [regex]::Matches($text, $p)) {
            $line = ($text.Substring(0, $mm.Index) -split "`n").Count
            $found.Add("${line}: $($mm.Value.Trim())")
        }
    }
    return $found.ToArray()
}

function Set-PVSignature {
    <#
    .SYNOPSIS Authenticode-signs files with a code-signing certificate and an RFC 3161 timestamp. Throws if any signature isn't valid afterwards.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string[]] $Path,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [string] $TimestampServer = 'http://timestamp.digicert.com'
    )
    foreach ($p in $Path) {
        if (-not $PSCmdlet.ShouldProcess($p, 'Sign')) { continue }
        $sigArgs = @{ LiteralPath = $p; Certificate = $Certificate; HashAlgorithm = 'SHA256' }
        if ($TimestampServer) { $sigArgs.TimestampServer = $TimestampServer }
        $r = Set-AuthenticodeSignature @sigArgs
        if ($r.Status -ne 'Valid') { throw "Signing failed for $p : $($r.Status) $($r.StatusMessage)" }
    }
}

function Update-PVCoreManifest {
    <#
    .SYNOPSIS
        Refreshes bin\manifest.json after the security core is signed. The app checks the DLL
        against this hash at start-up, and signing changes the file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $AppRoot)
    $bin = Join-Path $AppRoot 'bin'
    $path = Join-Path $bin 'manifest.json'
    $m = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    foreach ($f in $m.files) { $f.sha256 = (Get-FileHash -LiteralPath (Join-Path $bin $f.name) -Algorithm SHA256).Hash }
    [IO.File]::WriteAllText($path, ($m | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
}

function New-PVSealedCode {
    <#
    .SYNOPSIS
        Packs and AES-256-GCM-encrypts every file under SrcDir into one blob, in the format the
        release host reads (CodeSeal.cs). Returns @{ BlobPath; KeyBase64; Files }.
        The key is random and goes into the EXE; this hides the scripts from casual reading, it is
        not secrecy against someone who runs the EXE.
    .DESCRIPTION
        Blob = "PVSEAL1\n" (8 bytes) | nonce[12] | tag[16] | ciphertext.
        Plaintext (little-endian) = u32 count, then per file: u16 pathLen, path (UTF-8, '/'), u32 dataLen, data.
        AAD = the 8-byte magic.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $SrcDir, [Parameter(Mandatory)][string] $OutFile)
    $magic = [Text.Encoding]::ASCII.GetBytes("PVSEAL1`n")
    $root = (Resolve-Path -LiteralPath $SrcDir).Path
    $plain = [System.IO.MemoryStream]::new()
    $w = [System.IO.BinaryWriter]::new($plain, [Text.UTF8Encoding]::new($false))
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File)
    $w.Write([int]$files.Count)
    foreach ($f in $files) {
        $rel = 'src/' + (Get-PVRelativePath $root $f.FullName)
        $pathBytes = [Text.Encoding]::UTF8.GetBytes($rel)
        $data = [IO.File]::ReadAllBytes($f.FullName)
        $w.Write([uint16]$pathBytes.Length); $w.Write($pathBytes); $w.Write([int]$data.Length); $w.Write($data)
    }
    $w.Flush()
    $plaintext = $plain.ToArray(); $w.Dispose(); $plain.Dispose()

    $key = [byte[]]::new(32); [System.Security.Cryptography.RandomNumberGenerator]::Fill($key)
    $nonce = [byte[]]::new(12); [System.Security.Cryptography.RandomNumberGenerator]::Fill($nonce)
    $cipher = [byte[]]::new($plaintext.Length); $tag = [byte[]]::new(16)
    $gcm = [System.Security.Cryptography.AesGcm]::new($key, 16)
    try { $gcm.Encrypt($nonce, $plaintext, $cipher, $tag, $magic) } finally { $gcm.Dispose() }

    $out = [System.IO.MemoryStream]::new()
    $out.Write($magic, 0, $magic.Length); $out.Write($nonce, 0, 12); $out.Write($tag, 0, 16); $out.Write($cipher, 0, $cipher.Length)
    [IO.File]::WriteAllBytes($OutFile, $out.ToArray()); $out.Dispose()
    return [pscustomobject]@{ BlobPath = $OutFile; KeyBase64 = [Convert]::ToBase64String($key); Files = $files.Count }
}

function Get-PVSignableFiles {
    <# .SYNOPSIS Our own files to sign under Root: scripts and our assemblies (not third-party libraries). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Root)
    Get-ChildItem -LiteralPath $Root -Recurse -File | Where-Object {
        $_.Extension -in '.ps1', '.psm1', '.psd1' -or $_.Name -in 'PasswordVault.exe', 'PasswordVault.dll', 'PasswordVault.Core.dll'
    } | ForEach-Object FullName
}

Export-ModuleMember -Function Get-PVReleaseVersion, Copy-PVAppFiles, New-PVAppManifest, New-PVHashList, Test-PVHashList,
    Find-PVPs7OnlySyntax, Set-PVSignature, Update-PVCoreManifest, New-PVSealedCode, Get-PVSignableFiles,
    Get-PVProductInfo
