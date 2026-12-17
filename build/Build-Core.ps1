#Requires -Version 7.6
<#
.SYNOPSIS
    Compiles the C# security core (csharp/PasswordVault.Core/*.cs) into
    bin/PasswordVault.Core.dll and writes bin/manifest.json with its SHA-256.

.DESCRIPTION
    Uses the C# compiler built into PowerShell 7 (Add-Type -OutputAssembly), so no .NET
    SDK is needed. The compile runs in a child pwsh process: Add-Type would otherwise load
    the new assembly into this session, and a rebuild in the same session would fail.

    At start-up the app checks the DLL against bin/manifest.json and refuses to load a
    modified file. Phase 8 adds Authenticode signing.

.EXAMPLE
    pwsh -NoProfile -File .\build\Build-Core.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root   = Split-Path -Parent $PSScriptRoot
$srcDir = Join-Path $root 'csharp/PasswordVault.Core'
$binDir = Join-Path $root 'bin'
$out    = Join-Path $binDir 'PasswordVault.Core.dll'

$sources = @(Get-ChildItem -LiteralPath $srcDir -Filter '*.cs' -File | Sort-Object Name | ForEach-Object FullName)
if ($sources.Count -eq 0) { throw "No C# sources found in $srcDir" }

$null = New-Item -ItemType Directory -Path $binDir -Force
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }

# Product identity (company, product name, copyright) comes from config/Product.json,
# the single source. Generate an extra assembly-metadata source and compile it in, so
# the personal name is never hardcoded in tracked C#. Falls back to neutral defaults.
function ConvertTo-CSharpLiteral([string] $s) {
    $sb = [System.Text.StringBuilder]::new()
    foreach ($ch in $s.ToCharArray()) {
        $code = [int][char]$ch
        switch ($ch) {
            '\' { [void]$sb.Append('\\') }
            '"' { [void]$sb.Append('\"') }
            default {
                if ($code -lt 32 -or $code -gt 126) { [void]$sb.AppendFormat('\u{0:X4}', $code) }
                else { [void]$sb.Append($ch) }
            }
        }
    }
    '"' + $sb.ToString() + '"'
}
$product = [ordered]@{ productName = 'Password Vault'; company = 'Password Vault'; copyright = "$([char]0x00A9) $((Get-Date).Year)" }
$productPath = Join-Path $root 'config/Product.json'
if (Test-Path -LiteralPath $productPath) {
    try {
        $pj = Get-Content -LiteralPath $productPath -Raw | ConvertFrom-Json
        if ($pj.productName -and "$($pj.productName)".Trim()) { $product.productName = "$($pj.productName)" }
        if ($pj.company -and "$($pj.company)".Trim())         { $product.company     = "$($pj.company)" }
        elseif ($pj.author -and "$($pj.author)".Trim())       { $product.company     = "$($pj.author)" }
        if ($pj.copyright -and "$($pj.copyright)".Trim())     { $product.copyright   = "$($pj.copyright)" }
    } catch { Write-Warning "Could not read config/Product.json; using neutral assembly metadata. $($_.Exception.Message)" }
}
$genDir  = Join-Path ([System.IO.Path]::GetTempPath()) ("pvcore_" + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $genDir -Force
$genFile = Join-Path $genDir 'ProductInfo.generated.cs'
@(
    '// Generated at build time from config/Product.json by build/Build-Core.ps1. Do not edit.'
    'using System.Reflection;'
    "[assembly: AssemblyCompany($(ConvertTo-CSharpLiteral $product.company))]"
    "[assembly: AssemblyProduct($(ConvertTo-CSharpLiteral $product.productName))]"
    "[assembly: AssemblyCopyright($(ConvertTo-CSharpLiteral $product.copyright))]"
) -join "`n" | Set-Content -LiteralPath $genFile -Encoding utf8NoBOM
$sources = @($sources) + $genFile

$compile = {
    param($Sources, $Out)
    $ErrorActionPreference = 'Stop'
    # PowerShell's default reference set (the full .NET reference assemblies) is sufficient.
    Add-Type -Path $Sources -OutputAssembly $Out -OutputType Library
}
$pwsh = (Get-Process -Id $PID).Path
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(
    "& { $compile } -Sources @('$($sources -join "','")') -Out '$out'"))
& $pwsh -NoProfile -NonInteractive -EncodedCommand $encoded
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $out) -or (Get-Item -LiteralPath $out).Length -eq 0) {
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
    throw 'Compilation failed.'
}

$manifest = [ordered]@{
    generatedUtc = [DateTime]::UtcNow.ToString('o')
    files        = @([ordered]@{
        name   = 'PasswordVault.Core.dll'
        sha256 = (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash
        source = 'csharp/PasswordVault.Core'
    })
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $binDir 'manifest.json') -Encoding utf8NoBOM

if ($genDir -and (Test-Path -LiteralPath $genDir)) { Remove-Item -LiteralPath $genDir -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host "Built $out"
