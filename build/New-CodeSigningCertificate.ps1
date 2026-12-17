#Requires -Version 7.6
<#
.SYNOPSIS
    Creates a personal code-signing certificate for Password Vault builds and trusts it for
    your Windows account, so signed builds run under the AllSigned policy the EXE enforces.

.DESCRIPTION
    - The private key is created in your certificate store and marked non-exportable.
    - The public certificate is added to your account's Trusted Root and Trusted Publishers.
      Windows asks you to confirm the Trusted Root step.
    - A .cer copy (public part only) is written to out\, for other PCs you want to run your
      builds on: import it there into Trusted Root and Trusted Publishers.

    This suits builds for yourself or a small trusted group. To give builds to other people,
    use a certificate from a public certificate authority instead.

.EXAMPLE
    pwsh -NoProfile -File .\build\New-CodeSigningCertificate.ps1
    # then: .\build\Build.ps1 -CertificateThumbprint <printed thumbprint>
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # Leave empty to build the subject from config/Product.json (the single source of
    # product identity). Pass -Subject to override.
    [string] $Subject = '',
    [ValidateRange(1, 5)][int] $ValidYears = 3
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Code signing certificates are a Windows feature.' }

if (-not $Subject) {
    Import-Module (Join-Path $PSScriptRoot 'ReleaseTools.psm1') -Force
    $product = Get-PVProductInfo -RepoRoot (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $who = if ($product.Company) { " ($($product.Company))" } else { '' }
    $Subject = "CN=$($product.ProductName) code signing$who"
}
if (-not $PSCmdlet.ShouldProcess($Subject, 'Create and trust a code-signing certificate')) { return }

$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
    -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
    -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears($ValidYears)

$out = Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..')).Path 'out'
$null = New-Item -ItemType Directory -Path $out -Force
$cer = Join-Path $out 'PasswordVault-CodeSigning.cer'
$null = Export-Certificate -Cert $cert -FilePath $cer -Type CERT

foreach ($store in 'Root', 'TrustedPublisher') {
    $null = Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\CurrentUser\$store"
}

Write-Host "Created and trusted for this account: $($cert.Subject)"
Write-Host "Thumbprint: $($cert.Thumbprint)"
Write-Host "Expires:    $($cert.NotAfter.ToString('d'))"
Write-Host "Public certificate for other PCs: $cer"
Write-Host "Build a signed release with:  .\build\Build.ps1 -CertificateThumbprint $($cert.Thumbprint)"
