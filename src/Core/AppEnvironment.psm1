#Requires -Version 7.6
<#
.SYNOPSIS
    Application environment: paths, runtime identifier, single-instance guard,
    folder ACLs and loading of the pinned third-party assemblies.

.NOTES
    Part of Secure Personal Password Vault - Phase 1 (Foundation).
    No secrets pass through this module.
#>
Set-StrictMode -Version Latest

$script:ProductFolderName = 'PasswordVault'

function Get-PVRuntimeIdentifier {
    <#
    .SYNOPSIS Returns the .NET runtime identifier used for the lib/<rid> folder.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    $archPart = switch ($arch) {
        'X64'   { 'x64' }
        'Arm64' { 'arm64' }
        default { throw "PV-ENV-001: Unsupported processor architecture '$arch'." }
    }

    if ($IsWindows) { return "win-$archPart" }
    if ($IsLinux)   { return "linux-$archPart" }   # used only by the automated test suite
    throw 'PV-ENV-002: Unsupported operating system.'
}

function Test-PVStaThread {
    <#
    .SYNOPSIS True when the current thread is single-threaded apartment (required by WPF).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return [System.Threading.Thread]::CurrentThread.GetApartmentState() -eq [System.Threading.ApartmentState]::STA
}

function Set-PVOwnerOnlyAcl {
    <#
    .SYNOPSIS
        Restricts a directory to the current user and SYSTEM, with inheritance
        to children and inherited permissions removed. Windows only.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $Path
    )

    if (-not $IsWindows) { return }
    if (-not $PSCmdlet.ShouldProcess($Path, 'Restrict ACL to owner and SYSTEM')) { return }

    $userSid   = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new(
        [System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)

    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop    = [System.Security.AccessControl.PropagationFlags]::None
    $allow   = [System.Security.AccessControl.AccessControlType]::Allow
    $full    = [System.Security.AccessControl.FileSystemRights]::FullControl

    $security = [System.Security.AccessControl.DirectorySecurity]::new()
    $security.SetOwner($userSid)
    $security.SetAccessRuleProtection($true, $false)   # remove inherited rules, do not copy them
    $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($userSid,   $full, $inherit, $prop, $allow))
    $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($systemSid, $full, $inherit, $prop, $allow))

    $dirInfo = [System.IO.DirectoryInfo]::new($Path)
    [System.IO.FileSystemAclExtensions]::SetAccessControl($dirInfo, $security)
}

function Resolve-PVDataRoot {
    <#
    .SYNOPSIS
        Returns (and creates) the per-user data folder.
        Portable mode: a file named 'portable.flag' next to the app puts data in .\data.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string] $AppRoot
    )

    if (Test-Path -LiteralPath (Join-Path $AppRoot 'portable.flag') -PathType Leaf) {
        $root = Join-Path $AppRoot 'data'
    }
    elseif ($IsWindows) {
        $root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) $script:ProductFolderName
    }
    else {
        $root = Join-Path $HOME ".local/share/$($script:ProductFolderName)"
    }

    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $root -Force
        Set-PVOwnerOnlyAcl -Path $root
    }
    return $root
}

function Enter-PVSingleInstance {
    <#
    .SYNOPSIS
        Acquires a session-local named mutex. Returns the mutex when this is the
        only instance, or $null when another instance already holds it.
    #>
    [CmdletBinding()]
    param(
        [string] $Name = 'Local\PasswordVault.SingleInstance'
    )

    $createdNew = $false
    $mutex = [System.Threading.Mutex]::new($true, $Name, [ref] $createdNew)
    if (-not $createdNew) {
        $mutex.Dispose()
        return $null
    }
    return $mutex
}

function Exit-PVSingleInstance {
    [CmdletBinding()]
    param([System.Threading.Mutex] $Mutex)

    if ($null -eq $Mutex) { return }
    try { $Mutex.ReleaseMutex() } catch [System.ApplicationException] { }
    $Mutex.Dispose()
}

function Test-PVDependencyManifest {
    <#
    .SYNOPSIS
        Verifies every file listed in lib/<rid>/manifest.json against its SHA-256.
        Throws on a missing, extra or modified file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $LibDirectory
    )

    $manifestPath = Join-Path $LibDirectory 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw 'PV-DEP-001: Dependency manifest not found. Run build/Restore-Dependencies.ps1.'
    }

    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
    $listed = @{}
    foreach ($entry in $manifest['files']) {
        $file = Join-Path $LibDirectory $entry['name']
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "PV-DEP-002: Dependency file missing: $($entry['name'])"
        }
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        if ($actual -ne $entry['sha256']) {
            throw "PV-DEP-003: Dependency file does not match its manifest hash: $($entry['name'])"
        }
        $listed[$entry['name']] = $true
    }

    foreach ($file in Get-ChildItem -LiteralPath $LibDirectory -File) {
        if ($file.Name -eq 'manifest.json') { continue }
        if (-not $listed.ContainsKey($file.Name)) {
            throw "PV-DEP-004: Unexpected file in dependency folder: $($file.Name)"
        }
    }
    return $manifest
}

function Import-PVDependencies {
    <#
    .SYNOPSIS
        Verifies and loads the SQLite stack (Microsoft.Data.Sqlite + SQLitePCLRaw)
        from lib/<rid>. The native engine is loaded by full path first, so the
        DLL search order cannot substitute another copy.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $AppRoot,
        [string] $RuntimeIdentifier = (Get-PVRuntimeIdentifier)
    )

    $libDir = Join-Path (Join-Path $AppRoot 'lib') $RuntimeIdentifier
    if (-not (Test-Path -LiteralPath $libDir -PathType Container)) {
        throw "PV-DEP-005: Dependencies for '$RuntimeIdentifier' are not installed. Run build/Restore-Dependencies.ps1 -RuntimeIdentifier $RuntimeIdentifier."
    }

    $null = Test-PVDependencyManifest -LibDirectory $libDir

    # 1. Native SQLite engine, by absolute path.
    $nativeName = if ($IsWindows) { 'e_sqlite3.dll' } else { 'libe_sqlite3.so' }
    $nativePath = Join-Path $libDir $nativeName
    if (-not (Test-Path -LiteralPath $nativePath -PathType Leaf)) {
        throw "PV-DEP-006: Native SQLite engine '$nativeName' not found."
    }
    $null = [System.Runtime.InteropServices.NativeLibrary]::Load($nativePath)

    # 2. Managed assemblies, in dependency order.
    $assemblies = @(
        'SQLitePCLRaw.core.dll'
        'SQLitePCLRaw.provider.e_sqlite3.dll'
        'SQLitePCLRaw.batteries_v2.dll'
        'Microsoft.Data.Sqlite.dll'
    )
    $loaded = [System.AppDomain]::CurrentDomain.GetAssemblies() |
        Where-Object { -not $_.IsDynamic -and $_.Location } |
        ForEach-Object { [System.IO.Path]::GetFileName($_.Location) }

    foreach ($name in $assemblies) {
        if ($loaded -contains $name) { continue }
        $path = Join-Path $libDir $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "PV-DEP-007: Required assembly '$name' not found."
        }
        Add-Type -LiteralPath $path
    }

    # 3. Tell SQLitePCLRaw which provider to use.
    [SQLitePCL.Batteries_V2]::Init()

    return [pscustomobject]@{
        RuntimeIdentifier = $RuntimeIdentifier
        SqliteVersion     = [Microsoft.Data.Sqlite.SqliteConnection]::new().ServerVersion
    }
}

function Import-PVCryptoCore {
    <#
    .SYNOPSIS
        Verifies and loads the compiled security core (bin/PasswordVault.Core.dll), then
        initialises it with libsodium from lib/<rid>/ by full path. Initialisation runs the
        known-answer self-test. Any failure stops the app.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $AppRoot,
        [string] $RuntimeIdentifier = (Get-PVRuntimeIdentifier)
    )

    $binDir = Join-Path $AppRoot 'bin'
    if (-not (Test-Path -LiteralPath (Join-Path $binDir 'PasswordVault.Core.dll') -PathType Leaf)) {
        throw 'PV-DEP-008: The security core is not built. Run build/Build-Core.ps1.'
    }
    $null = Test-PVDependencyManifest -LibDirectory $binDir

    $libDir = Join-Path (Join-Path $AppRoot 'lib') $RuntimeIdentifier
    $sodiumName = if ($IsWindows) { 'libsodium.dll' } else { 'libsodium.so' }
    $sodiumPath = Join-Path $libDir $sodiumName
    if (-not (Test-Path -LiteralPath $sodiumPath -PathType Leaf)) {
        throw "PV-DEP-009: libsodium is not installed. Run build/Restore-Dependencies.ps1 -RuntimeIdentifier $RuntimeIdentifier -UpdateLock."
    }
    $null = Test-PVDependencyManifest -LibDirectory $libDir

    $alreadyLoaded = [System.AppDomain]::CurrentDomain.GetAssemblies() |
        Where-Object { -not $_.IsDynamic -and $_.GetName().Name -eq 'PasswordVault.Core' }
    if (-not $alreadyLoaded) {
        Add-Type -LiteralPath (Join-Path $binDir 'PasswordVault.Core.dll')
    }

    [PasswordVault.Core.CryptoRuntime]::Initialize((Resolve-Path -LiteralPath $sodiumPath).Path)

    return [pscustomobject]@{
        CoreVersion      = [PasswordVault.Core.CryptoRuntime]::CoreVersion
        LibsodiumVersion = [PasswordVault.Core.CryptoRuntime]::LibsodiumVersion
    }
}

function Get-PVProductInfo {
    <#
    .SYNOPSIS
        Reads config/Product.json, the single source of product identity (name,
        author, copyright, company, description, repository URL).
    .DESCRIPTION
        Every place that shows who made the app reads from here: the About dialog
        (via Main.ps1 -> Show-PVShell), the packaged EXE's file properties and the
        installer entry (via build/ReleaseTools.psm1 Get-PVProductInfo), and the
        code-signing certificate subject. Rebranding a fork means editing that one
        file. The app version is deliberately NOT here; it lives in $script:AppVersion
        in src/Main.ps1, the single source of the version.
        Missing file or field falls back to neutral defaults so the app still runs.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $AppRoot)

    $defaults = [ordered]@{
        productName   = 'Password Vault'
        shortName     = 'PasswordVault'
        author        = ''
        company       = ''
        copyright     = "$([char]0x00A9) $((Get-Date).Year)"
        description   = 'Offline, encrypted password manager'
        repositoryUrl = ''
    }
    $path = Join-Path $AppRoot 'config/Product.json'
    if (Test-Path -LiteralPath $path) {
        try {
            $json = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            foreach ($key in @($defaults.Keys)) {
                $value = $json.$key
                if ($null -ne $value -and "$value".Trim()) { $defaults[$key] = "$value" }
            }
        } catch {
            # A malformed Product.json must not stop the app; keep the defaults.
        }
    }
    [pscustomobject]$defaults
}

Export-ModuleMember -Function Get-PVRuntimeIdentifier, Test-PVStaThread, Set-PVOwnerOnlyAcl,
    Resolve-PVDataRoot, Enter-PVSingleInstance, Exit-PVSingleInstance,
    Test-PVDependencyManifest, Import-PVDependencies, Import-PVCryptoCore, Get-PVProductInfo
