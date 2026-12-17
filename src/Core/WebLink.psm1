#Requires -Version 7.6
<#
.SYNOPSIS
    Opens a credential's website in the default browser, safely.

.DESCRIPTION
    The website field is free text, and Windows will "open" far more than web pages: file paths,
    programs, and protocol handlers (ms-settings:, search-ms:, mailto:, and any installed app's).
    So only absolute http and https addresses are ever passed to the shell, rebuilt from the
    parsed URI. A bare host name ("github.com") gets https://. Anything else is shown as plain
    text and never opened.

    Opening a link starts the user's browser, a separate program. The vault itself still makes
    no network connection.
#>
Set-StrictMode -Version Latest

function ConvertTo-PVWebUri {
    <#
    .SYNOPSIS Returns a safe absolute http(s) [Uri] for the text, or $null if it isn't one.
    #>
    [CmdletBinding()]
    [OutputType([Uri])]
    param([AllowNull()][AllowEmptyString()][string] $Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $t = $Text.Trim()
    if ($t.Length -gt 2048 -or $t -match '[\s\x00-\x1F\x7F"<>\\^`{|}]') { return $null }
    # A bare host name (with an optional port and path) gets https://. Checked first, because
    # "host:8443" would otherwise look like a scheme. Whatever it is, only http(s) ever opens.
    if ($t -match '^[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)+(:\d{1,5})?([/?#].*)?$') {
        $t = "https://$t"
    }
    $uri = $null
    if (-not [Uri]::TryCreate($t, [UriKind]::Absolute, [ref] $uri)) { return $null }
    if ($uri.Scheme -notin 'http', 'https' -or [string]::IsNullOrEmpty($uri.Host) -or $uri.IsUnc -or $uri.IsFile) { return $null }
    return $uri
}

function Open-PVWebLink {
    <#
    .SYNOPSIS Opens the text in the default browser if it is a safe web address. Returns $true if it did.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string] $Text)
    $uri = ConvertTo-PVWebUri $Text
    if ($null -eq $uri) { return $false }
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $uri.AbsoluteUri        # re-serialised, percent-encoded, http(s) only
    $psi.UseShellExecute = $true
    $null = [System.Diagnostics.Process]::Start($psi)
    return $true
}

Export-ModuleMember -Function ConvertTo-PVWebUri, Open-PVWebLink
