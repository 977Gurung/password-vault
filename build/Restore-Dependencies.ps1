#Requires -Version 7.6
<#
.SYNOPSIS
    Downloads the pinned third-party packages from NuGet, verifies them against
    dependencies.lock.json, and extracts the needed files into lib/<rid>/.

.DESCRIPTION
    No .NET SDK is needed. The script:
      1. Reads the top-level packages from dependencies.json.
      2. Downloads each .nupkg (cached in build/.packages) and computes its SHA-512.
      3. Checks the hash against dependencies.lock.json. A package that is missing
         from the lock file, or whose hash doesn't match, stops the restore
         unless -UpdateLock is given.
      4. Reads each .nuspec and follows dependencies for the best matching
         target framework (packages the runtime already provides are skipped).
      5. Copies managed DLLs (lib/<tfm>) and native engines (runtimes/<rid>/native)
         into lib/<rid>/, and writes lib/<rid>/manifest.json with SHA-256 hashes.
         At startup the app refuses to load anything that doesn't match that manifest.
      6. On Windows, checks that every Microsoft.* assembly carries a valid
         Microsoft Authenticode signature.

    This is the only script in the project that uses the network. src/ has none
    (enforced by tests/Security/StaticAnalysis.Tests.ps1).

.PARAMETER RuntimeIdentifier
    One or more of: win-x64, win-arm64, linux-x64 (linux-x64 is for running the test suite only).

.PARAMETER UpdateLock
    Record new or changed package hashes in dependencies.lock.json. Use it the first
    time, or after deliberately changing dependencies.json. Review the diff before committing.

.EXAMPLE
    pwsh -NoProfile -File .\build\Restore-Dependencies.ps1 -UpdateLock
.EXAMPLE
    pwsh -NoProfile -File .\build\Restore-Dependencies.ps1 -RuntimeIdentifier win-x64, win-arm64
#>
[CmdletBinding()]
param(
    [string[]] $RuntimeIdentifier = @('win-x64'),

    [switch] $UpdateLock,

    [string] $PackageSource = 'https://api.nuget.org/v3-flatcontainer'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# 'pwsh -File' passes "win-x64,win-arm64" as one string, so split and validate here.
$RuntimeIdentifier = @($RuntimeIdentifier -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($r in $RuntimeIdentifier) {
    if ($r -notin 'win-x64', 'win-arm64', 'linux-x64') { throw "Unsupported runtime identifier '$r'. Use win-x64, win-arm64 or linux-x64." }
}

$root       = Split-Path -Parent $PSScriptRoot
$configPath = Join-Path $root 'dependencies.json'
$lockPath   = Join-Path $root 'dependencies.lock.json'
$cacheDir   = Join-Path $PSScriptRoot '.packages'
$null = New-Item -ItemType Directory -Path $cacheDir -Force

$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -AsHashtable
$tfmPreference = [string[]]$config['targetFrameworks']
$frameworkPrefixes = [string[]]$config['frameworkProvided']

$lock = @{}
if (Test-Path -LiteralPath $lockPath) {
    foreach ($p in (Get-Content -LiteralPath $lockPath -Raw | ConvertFrom-Json -AsHashtable)['packages']) {
        $lock["$($p['id'].ToLowerInvariant())/$($p['version'].ToLowerInvariant())"] = $p['sha512']
    }
}

Add-Type -AssemblyName System.IO.Compression.FileSystem

function ConvertTo-ShortTfm([string] $tfm) {
    $t = $tfm.Trim()
    if ($t -match '^\.NETStandard(\d+\.\d+)$') { return "netstandard$($Matches[1])" }
    if ($t -match '^\.NETCoreApp(\d+\.\d+)$') {
        $v = [version]$Matches[1]
        if ($v.Major -ge 5) { return "net$($Matches[1])" } else { return "netcoreapp$($Matches[1])" }
    }
    return $t.ToLowerInvariant()
}

function Get-TfmRank([string] $tfm, [string] $rid) {
    # Lower is better. Returns $null if the TFM is unusable for this runtime.
    $short = ConvertTo-ShortTfm $tfm
    $base, $platform = $short.Split('-', 2)
    if ($platform) {
        if (-not ($rid.StartsWith('win') -and $platform.StartsWith('windows'))) { return $null }
    }
    $index = [Array]::IndexOf($tfmPreference, $base)
    if ($index -lt 0) { return $null }
    # Prefer a platform-specific build over the plain one at the same version.
    return ($index * 2) + $(if ($platform) { 0 } else { 1 })
}

function Get-VersionLowerBound([string] $range) {
    # NuGet ranges: "1.2.3" (minimum), "[1.2.3, )", "[1.2.3]", "(1.0, 2.0]" ...
    $r = $range.Trim()
    if ($r -match '^[\[\(]\s*([^,\]\)]+)') { return $Matches[1].Trim() }
    return $r
}

function Compare-PackageVersion([string] $a, [string] $b) {
    $va = [version]($a -replace '-.*$', '')
    $vb = [version]($b -replace '-.*$', '')
    return $va.CompareTo($vb)
}

function Get-Package([string] $id, [string] $version) {
    $idL = $id.ToLowerInvariant(); $vL = $version.ToLowerInvariant()
    $file = Join-Path $cacheDir "$idL.$vL.nupkg"
    if (-not (Test-Path -LiteralPath $file)) {
        Write-Host "  downloading $id $version"
        $tmp = "$file.download"
        Invoke-WebRequest -Uri "$PackageSource/$idL/$vL/$idL.$vL.nupkg" -OutFile $tmp -UseBasicParsing
        Move-Item -LiteralPath $tmp -Destination $file -Force
    }

    $sha = [System.Security.Cryptography.SHA512]::HashData([System.IO.File]::ReadAllBytes($file))
    $hash = [Convert]::ToBase64String($sha)
    $key = "$idL/$vL"
    if ($lock.ContainsKey($key)) {
        if ($lock[$key] -ne $hash) {
            throw "Package $id $version does not match its locked SHA-512. Refusing to continue."
        }
    }
    elseif (-not $UpdateLock) {
        throw "Package $id $version is not in dependencies.lock.json. Review it, then rerun with -UpdateLock."
    }
    return [pscustomobject]@{ Id = $id; Version = $version; Path = $file; Sha512 = $hash }
}

function Get-NuspecDependencies($zip, [string] $rid) {
    $entry = $zip.Entries | Where-Object { $_.FullName -notmatch '/' -and $_.Name -like '*.nuspec' } | Select-Object -First 1
    $reader = [System.IO.StreamReader]::new($entry.Open())
    try { [xml]$xml = $reader.ReadToEnd() } finally { $reader.Dispose() }

    $groups = @($xml.SelectNodes("//*[local-name()='dependencies']/*[local-name()='group']"))
    $nodes = @()
    if ($groups.Count -gt 0) {
        $best = $null; $bestRank = [int]::MaxValue
        foreach ($g in $groups) {
            $tfmAttr = $g.GetAttribute('targetFramework')
            if (-not $tfmAttr) { continue }
            $rank = Get-TfmRank $tfmAttr $rid
            if ($null -ne $rank -and $rank -lt $bestRank) { $best = $g; $bestRank = $rank }
        }
        if ($best) { $nodes = @($best.SelectNodes("*[local-name()='dependency']")) }
    }
    else {
        $nodes = @($xml.SelectNodes("//*[local-name()='dependencies']/*[local-name()='dependency']"))
    }
    foreach ($n in $nodes) {
        [pscustomobject]@{ Id = $n.GetAttribute('id'); Version = (Get-VersionLowerBound $n.GetAttribute('version')) }
    }
}

function Select-PackageFiles($zip, [string] $rid) {
    $ridCandidates = @($rid)
    if ($rid.StartsWith('win')) { $ridCandidates += 'win' }
    if ($rid.StartsWith('linux')) { $ridCandidates += 'linux', 'unix' }

    $selected = [System.Collections.Generic.List[object]]::new()

    # Managed: runtimes/<rid>/lib/<tfm>/ takes priority over lib/<tfm>/.
    $managedSets = @()
    foreach ($candidate in $ridCandidates) {
        $managedSets += , @($zip.Entries | Where-Object { $_.FullName -like "runtimes/$candidate/lib/*/*.dll" })
    }
    $managedSets += , @($zip.Entries | Where-Object { $_.FullName -like 'lib/*/*.dll' })

    foreach ($set in $managedSets) {
        if ($set.Count -eq 0) { continue }
        $best = $null; $bestRank = [int]::MaxValue
        foreach ($tfm in ($set | ForEach-Object { $_.FullName.Split('/')[-2] } | Select-Object -Unique)) {
            $rank = Get-TfmRank $tfm $rid
            if ($null -ne $rank -and $rank -lt $bestRank) { $best = $tfm; $bestRank = $rank }
        }
        if ($best) {
            $set | Where-Object { $_.FullName.Split('/')[-2] -eq $best } | ForEach-Object { $selected.Add($_) }
            break
        }
    }

    # Native: runtimes/<rid>/native/*
    foreach ($candidate in $ridCandidates) {
        $native = @($zip.Entries | Where-Object { $_.FullName -like "runtimes/$candidate/native/*" -and $_.Name })
        if ($native.Count -gt 0) { $native | ForEach-Object { $selected.Add($_) }; break }
    }
    return $selected
}

# --- Resolve the package graph -------------------------------------------------
Write-Host 'Resolving packages...'
$resolved = [ordered]@{}   # id(lower) -> version
$queue = [System.Collections.Generic.Queue[object]]::new()
foreach ($p in $config['packages']) { $queue.Enqueue([pscustomobject]@{ Id = $p['id']; Version = $p['version'] }) }

$packages = @{}
while ($queue.Count -gt 0) {
    $item = $queue.Dequeue()
    $idL = $item.Id.ToLowerInvariant()
    if ($frameworkPrefixes | Where-Object { $item.Id.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }) { continue }
    if ($resolved.Contains($idL) -and (Compare-PackageVersion $resolved[$idL] $item.Version) -ge 0) { continue }

    $resolved[$idL] = $item.Version
    $pkg = Get-Package $item.Id $item.Version
    $packages[$idL] = $pkg

    $zip = [System.IO.Compression.ZipFile]::OpenRead($pkg.Path)
    try {
        # Use the first RID for the dependency graph. These packages don't vary their dependencies by RID.
        foreach ($d in (Get-NuspecDependencies $zip $RuntimeIdentifier[0])) { $queue.Enqueue($d) }
    }
    finally { $zip.Dispose() }
}

# --- Extract per RID -----------------------------------------------------------
foreach ($rid in $RuntimeIdentifier) {
    Write-Host "Extracting for $rid..."
    $target  = Join-Path (Join-Path $root 'lib') $rid
    $staging = "$target.staging"
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
    $null = New-Item -ItemType Directory -Path $staging -Force

    $manifestFiles = [System.Collections.Generic.List[object]]::new()
    foreach ($idL in $resolved.Keys) {
        $pkg = $packages[$idL]
        $zip = [System.IO.Compression.ZipFile]::OpenRead($pkg.Path)
        try {
            foreach ($entry in (Select-PackageFiles $zip $rid)) {
                $dest = Join-Path $staging $entry.Name
                if (Test-Path -LiteralPath $dest) {
                    throw "Two packages provide '$($entry.Name)' for $rid. Resolve the conflict in dependencies.json."
                }
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $dest)
                $manifestFiles.Add([ordered]@{
                    name    = $entry.Name
                    sha256  = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
                    package = $pkg.Id
                    version = $pkg.Version
                    source  = $entry.FullName
                })
            }
        }
        finally { $zip.Dispose() }
    }

    if ($IsWindows -and $rid.StartsWith('win')) {
        foreach ($f in $manifestFiles | Where-Object { $_.name -like 'Microsoft.*.dll' }) {
            $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $staging $f.name)
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
                throw "$($f.name) is not validly signed by Microsoft. Refusing to install it."
            }
        }
    }

    $manifest = [ordered]@{
        generatedUtc      = [DateTime]::UtcNow.ToString('o')
        runtimeIdentifier = $rid
        files             = $manifestFiles
    }
    $manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $staging 'manifest.json') -Encoding utf8NoBOM

    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
    Move-Item -LiteralPath $staging -Destination $target
    Write-Host "  $($manifestFiles.Count) files -> lib/$rid"
    $manifestFiles | ForEach-Object { Write-Host ("    {0,-45} {1} {2}" -f $_.name, $_.package, $_.version) }
}

# --- Lock file -----------------------------------------------------------------
if ($UpdateLock) {
    $lockOut = [ordered]@{
        comment  = 'SHA-512 (base64) of each .nupkg, as published on nuget.org. Generated by build/Restore-Dependencies.ps1 -UpdateLock. Review changes before committing.'
        packages = @($resolved.Keys | Sort-Object | ForEach-Object {
            [ordered]@{ id = $packages[$_].Id; version = $packages[$_].Version; sha512 = $packages[$_].Sha512 }
        })
    }
    $lockOut | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $lockPath -Encoding utf8NoBOM
    Write-Host "Lock file updated: $lockPath"
}

Write-Host 'Restore complete.'
