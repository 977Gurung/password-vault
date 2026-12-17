#Requires -Version 7.6
<#
.SYNOPSIS
    Builds a release of Password Vault: PasswordVault.exe (self-contained, no PowerShell 7 or
    .NET needed on the target PC), a portable ZIP and a per-user install ZIP.

.DESCRIPTION
    Steps (design, "Packaging"):
      1. Check prerequisites: Windows, .NET 10 SDK, restored dependencies, security core.
      2. Run the full test suite. Any failure stops the build (-SkipTests only for trial builds).
      3. Stage the app files (src, bin, lib\<rid>, config, docs) in out\build\app.
      4. Sign our scripts and assemblies (with -CertificateThumbprint).
      5. Write app-manifest.json and take its SHA-256.
      6. dotnet publish the host: self-contained, version info and icon from this repo, with the
         manifest hash and the "scripts must be signed" flag embedded. NuGet restore runs in
         locked mode once packages.lock.json exists.
      7. Sign PasswordVault.exe.
      8. Assemble out\release\PasswordVault-<version>-<rid>\, write SHA256SUMS.txt, and zip:
           PasswordVault-<version>-<rid>.zip           install with Install-PasswordVault.ps1
           PasswordVault-<version>-<rid>-portable.zip  run from anywhere, data in .\data
         plus SHA256SUMS.txt for the two ZIPs.

    Unsigned builds work (the integrity manifest still protects the files) but are marked as
    such. For a signed build, see build\New-CodeSigningCertificate.ps1 or use your own
    code-signing certificate.

.EXAMPLE
    pwsh -NoProfile -File .\build\Build.ps1
.EXAMPLE
    pwsh -NoProfile -File .\build\Build.ps1 -CertificateThumbprint 0123456789ABCDEF0123456789ABCDEF01234567
#>
[CmdletBinding()]
param(
    [ValidateSet('win-x64', 'win-arm64')][string] $RuntimeIdentifier = 'win-x64',
    [string] $CertificateThumbprint,
    [string] $TimestampServer = 'http://timestamp.digicert.com',
    [switch] $SkipTests
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Import-Module (Join-Path $PSScriptRoot 'ReleaseTools.psm1') -Force
$env:POWERSHELL_TELEMETRY_OPTOUT = '1'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'      # the .NET SDK has its own telemetry
$env:DOTNET_NOLOGO = '1'

function Step([string] $Text) { Write-Host "`n== $Text" -ForegroundColor Cyan }

# ---------------------------------------------------------------------------- 1. prerequisites
Step 'Checking prerequisites'
if (-not $IsWindows) { throw 'Release builds need Windows (WPF, Authenticode).' }
$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
if (-not $dotnet) { throw '.NET 10 SDK not found. Install it with: winget install Microsoft.DotNet.SDK.10' }
$sdkVersion = (& dotnet --version).Trim()
if ([int]($sdkVersion.Split('.')[0]) -lt 10) { throw ".NET SDK $sdkVersion found; 10 or later is needed (winget install Microsoft.DotNet.SDK.10)." }
$version = Get-PVReleaseVersion -MainPath (Join-Path $repo 'src/Main.ps1')
$product = Get-PVProductInfo -RepoRoot $repo
Write-Host "Product: $($product.ProductName) by $($product.Company) ($($product.Copyright))"
$libDir = Join-Path $repo "lib/$RuntimeIdentifier"
if (-not (Test-Path (Join-Path $libDir 'manifest.json'))) { throw "Dependencies for $RuntimeIdentifier not restored. Run: build\Restore-Dependencies.ps1 -RuntimeIdentifier $RuntimeIdentifier" }
& (Join-Path $PSScriptRoot 'Build-Core.ps1')
$cert = $null
if ($CertificateThumbprint) {
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert | Where-Object Thumbprint -eq $CertificateThumbprint.Replace(' ', '').ToUpperInvariant() | Select-Object -First 1
    if (-not $cert) { throw "No code-signing certificate with thumbprint $CertificateThumbprint in CurrentUser\My or LocalMachine\My." }
    if (-not $cert.HasPrivateKey) { throw 'The certificate has no private key on this PC.' }
}
Write-Host "Version $($version.Full) ($($version.File)), $RuntimeIdentifier, .NET SDK $sdkVersion, $(if ($cert) { "signed by $($cert.Subject)" } else { 'UNSIGNED' })"

# ---------------------------------------------------------------------------- 2. tests
if ($SkipTests) { Write-Warning 'Tests skipped (-SkipTests). Do not publish this build.' }
else {
    Step 'Running the test suite'
    & (Join-Path $PSScriptRoot 'Invoke-Tests.ps1')
    if ($LASTEXITCODE) { throw "Tests failed (see out\test-summary.txt). The build stopped." }
}

# ---------------------------------------------------------------------------- 3. stage
$outBuild = Join-Path $repo 'out/build'
$outRelease = Join-Path $repo 'out/release'
foreach ($d in $outBuild, $outRelease) { if (Test-Path $d) { Remove-Item $d -Recurse -Force } }
$app = Join-Path $outBuild 'app'
Step 'Staging application files'
Copy-PVAppFiles -RepoRoot $repo -Destination $app -RuntimeIdentifier $RuntimeIdentifier
Copy-Item -LiteralPath (Join-Path $repo 'packaging/Install-PasswordVault.ps1'), (Join-Path $repo 'packaging/Uninstall-PasswordVault.ps1') -Destination $app

# ---------------------------------------------------------------------------- 4. seal the scripts
# Every file under src\ is packed into one encrypted blob embedded in the EXE, so no PowerShell
# file ships on disk. The install folder keeps only the EXE, bin\, lib\ and config\.
Step 'Sealing the scripts into the EXE'
$sealed = New-PVSealedCode -SrcDir (Join-Path $app 'src') -OutFile (Join-Path $outBuild 'PasswordVault.sealed')
Remove-Item -LiteralPath (Join-Path $app 'src') -Recurse -Force
Write-Host "Sealed $($sealed.Files) script files ($([int]((Get-Item $sealed.BlobPath).Length / 1KB)) KiB)"
# What still ships on disk and is signed: the installer scripts and the security core.
if ($cert) {
    Step 'Signing the installer scripts and the security core'
    Set-PVSignature -Path (Get-PVSignableFiles -Root $app) -Certificate $cert -TimestampServer $TimestampServer
    Update-PVCoreManifest -AppRoot $app      # signing changed PasswordVault.Core.dll's hash
}

# ---------------------------------------------------------------------------- 5. integrity manifest
# Covers the on-disk files (bin\, lib\, config\). The sealed scripts are authenticated by AES-GCM
# and protected by the EXE's signature.
Step 'Writing the integrity manifest'
$manifestHash = New-PVAppManifest -Root $app -Version $version.Full
Write-Host "app-manifest.json SHA-256: $manifestHash"

# ---------------------------------------------------------------------------- 6. publish host
Step 'Publishing PasswordVault.exe (self-contained)'
$project = Join-Path $repo 'host/PasswordVault.Host/PasswordVault.Host.csproj'
$lock = Join-Path $repo 'host/PasswordVault.Host/packages.lock.json'
$publish = Join-Path $outBuild 'publish'
$nugetConfig = Join-Path $repo 'nuget.config'
if (-not (Test-Path $nugetConfig)) { throw 'nuget.config is missing from the project folder.' }
$restoreArgs = @('restore', $project, '-r', $RuntimeIdentifier, '--configfile', $nugetConfig)
$locked = Test-Path $lock
if ($locked) { $restoreArgs += '--locked-mode' }
else { Write-Warning 'No packages.lock.json yet: this restore records the package hashes. Review and keep host\PasswordVault.Host\packages.lock.json.' }
& dotnet @restoreArgs
if ($LASTEXITCODE) {
    if ($locked) { throw 'NuGet restore failed in locked mode. If the errors say a package hash or version changed, investigate before deleting packages.lock.json.' }
    throw 'NuGet restore failed. Check that this PC can reach https://api.nuget.org (open it in a browser; a company proxy or firewall may block it), then run the build again.'
}
& dotnet publish $project -c Release -r $RuntimeIdentifier --self-contained true --no-restore -o $publish `
    "-p:Version=$($version.Numeric)" "-p:FileVersion=$($version.File)" "-p:InformationalVersion=$($version.Full)" `
    "-p:Product=$($product.ProductName)" "-p:AssemblyTitle=$($product.ProductName)" "-p:Description=$($product.Description)" `
    "-p:Company=$($product.Company)" "-p:Authors=$($product.Author)" "-p:Copyright=$($product.Copyright)" `
    "-p:PVAppManifestSha256=$manifestHash" "-p:PVRequireSignatures=$(([bool]$cert).ToString().ToLowerInvariant())" `
    "-p:PVSealedPath=$($sealed.BlobPath)" "-p:PVSealKey=$($sealed.KeyBase64)"
if ($LASTEXITCODE) { throw 'dotnet publish failed.' }
$exe = Join-Path $publish 'PasswordVault.exe'
if (-not (Test-Path $exe)) { throw 'PasswordVault.exe was not produced.' }

# ---------------------------------------------------------------------------- 7. sign host
if ($cert) {
    Step 'Signing PasswordVault.exe and PasswordVault.dll'
    Set-PVSignature -Path (Get-PVSignableFiles -Root $publish) -Certificate $cert -TimestampServer $TimestampServer
}

# ---------------------------------------------------------------------------- 8. assemble and zip
Step 'Assembling the release'
$name = "PasswordVault-$($version.Full)-$RuntimeIdentifier"
$folder = Join-Path $outRelease $name
$null = New-Item -ItemType Directory -Path $folder -Force
Copy-Item -Path (Join-Path $publish '*') -Destination $folder -Recurse -Force
foreach ($item in Get-ChildItem -LiteralPath $app -Force) {
    if (Test-Path (Join-Path $folder $item.Name)) { throw "Name clash between the host output and the app files: $($item.Name)" }
    Copy-Item -LiteralPath $item.FullName -Destination $folder -Recurse
}
$null = New-PVHashList -Root $folder
$bad = @(Test-PVHashList -Root $folder)
if ($bad.Count) { throw "Release folder self-check failed: $($bad -join '; ')" }

# Smoke test: the packaged EXE must pass its own self-test before anything is zipped.
Step 'Running the packaged EXE (self-test)'
$smoke = Join-Path $outBuild 'smoke'
Copy-Item -LiteralPath $folder -Destination $smoke -Recurse
Set-Content -LiteralPath (Join-Path $smoke 'portable.flag') -Value 'smoke test'      # keep its data in the test copy
$report = Join-Path $outBuild 'smoke-report.txt'
$p = Start-Process -FilePath (Join-Path $smoke 'PasswordVault.exe') -ArgumentList @('--self-test', '--report', "`"$report`"") -Wait -PassThru -WindowStyle Hidden
$smokeText = if (Test-Path $report) { Get-Content -LiteralPath $report -Raw } else { '(no report written)' }
Write-Host $smokeText
if ($p.ExitCode -ne 0 -or $smokeText -notmatch 'SELF-TEST PASSED') {
    throw "The packaged PasswordVault.exe failed its self-test (exit $($p.ExitCode)). Details above and in $report."
}
Remove-Item -LiteralPath $smoke -Recurse -Force

$installZip = Join-Path $outRelease "$name.zip"
Compress-Archive -Path (Join-Path $folder '*') -DestinationPath $installZip -CompressionLevel Optimal

# Portable: same files without the installer, plus portable.flag (data goes to .\data).
$portableDir = Join-Path $outBuild "portable/$name"
Copy-Item -LiteralPath $folder -Destination $portableDir -Recurse
Remove-Item (Join-Path $portableDir 'Install-PasswordVault.ps1'), (Join-Path $portableDir 'Uninstall-PasswordVault.ps1'), (Join-Path $portableDir 'SHA256SUMS.txt')
Set-Content -LiteralPath (Join-Path $portableDir 'portable.flag') -Value 'Portable mode: the vault, settings and logs are kept in the data folder next to PasswordVault.exe.'
$null = New-PVHashList -Root $portableDir
$portableZip = Join-Path $outRelease "$name-portable.zip"
Compress-Archive -Path (Join-Path $portableDir '*') -DestinationPath $portableZip -CompressionLevel Optimal

# The clean-PC check travels next to the ZIPs.
$check = Join-Path $outRelease 'Test-Release.ps1'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Test-Release.ps1') -Destination $check
if ($cert) { Set-PVSignature -Path $check -Certificate $cert -TimestampServer $TimestampServer }

$sums = foreach ($z in $installZip, $portableZip, $check) { '{0} *{1}' -f (Get-FileHash $z -Algorithm SHA256).Hash.ToLowerInvariant(), (Split-Path -Leaf $z) }
[IO.File]::WriteAllLines((Join-Path $outRelease 'SHA256SUMS.txt'), [string[]]$sums)

Step 'Done'
$sizeMB = [Math]::Round((Get-ChildItem $folder -Recurse -File | Measure-Object Length -Sum).Sum / 1MB)
Write-Host "Release folder:  $folder  ($sizeMB MB)"
Write-Host "Install ZIP:     $installZip"
Write-Host "Portable ZIP:    $portableZip"
Write-Host "Checksums:       $(Join-Path $outRelease 'SHA256SUMS.txt')"
if (-not $cert) { Write-Warning 'This build is UNSIGNED. Windows SmartScreen will warn, and AllSigned/WDAC machines will refuse it.' }
Write-Host "Next: validate on a clean PC or VM with  powershell -ExecutionPolicy Bypass -File .\Test-Release.ps1 -Release <zip>  (see docs\Phase8-Report.md)."
