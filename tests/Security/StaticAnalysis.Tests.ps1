#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Static checks that enforce the development rules on every file under src/.
    They run on any OS and need no dependencies.
#>

BeforeDiscovery {
    $src = Join-Path $PSScriptRoot '../../src'
    $ScriptFiles = Get-ChildItem -LiteralPath $src -Recurse -Include '*.ps1', '*.psm1' |
        ForEach-Object { @{ Path = $_.FullName; Name = $_.FullName.Substring((Resolve-Path $src).Path.Length + 1) } }
    $CSharpFiles = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '../../csharp') -Recurse -Filter '*.cs' |
        ForEach-Object { @{ Path = $_.FullName; Name = $_.Name } }
    $DataFiles = Get-ChildItem -LiteralPath (Join-Path $src 'Data') -Recurse -Include '*.psm1' |
        ForEach-Object { @{ Path = $_.FullName; Name = $_.Name } }
}

BeforeAll {
    function Get-CodeTokens([string] $Path) {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref] $tokens, [ref] $errors)
        return [pscustomobject]@{ Ast = $ast; Tokens = $tokens; Errors = $errors }
    }
    function Get-CodeWithoutComments([string] $Path) {
        $parsed = Get-CodeTokens $Path
        ($parsed.Tokens | Where-Object Kind -ne 'Comment' | ForEach-Object Text) -join ' '
    }
}

Describe 'Every script parses and is strict' {
    It '<Name> has no parse errors' -TestCases $ScriptFiles {
        param($Path)
        (Get-CodeTokens $Path).Errors | Should -BeNullOrEmpty
    }

    It '<Name> enables Set-StrictMode -Version Latest' -TestCases $ScriptFiles {
        param($Path)
        Get-Content -LiteralPath $Path -Raw | Should -Match 'Set-StrictMode -Version Latest'
    }
}

Describe 'No network access in the application (spec rules 7 and 8)' {
    It '<Name> references no networking API' -TestCases $ScriptFiles {
        param($Path)
        $code = Get-CodeWithoutComments $Path
        $code | Should -Not -Match '(?i)Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Net\.Http|HttpClient|WebClient|Net\.Sockets|TcpClient|UdpClient|Net\.Dns|Start-BitsTransfer|Send-MailMessage'
    }
}

Describe 'Forbidden constructs' {
    It '<Name> does not use Get-Random (spec 5.4: cryptographic RNG only)' -TestCases $ScriptFiles {
        param($Path)
        Get-CodeWithoutComments $Path | Should -Not -Match '(?i)Get-Random|System\.Random\b|\[Random\]'
    }

    It '<Name> touches the clipboard only through ClipboardManager (spec 4.5)' -TestCases ($ScriptFiles | Where-Object { $_.Name -ne 'ClipboardManager.psm1' }) {
        param($Path)
        Get-CodeWithoutComments $Path | Should -Not -Match '(?i)Set-Clipboard|Get-Clipboard|Windows\.Clipboard\]|Forms\.Clipboard\]'
    }

    It '<Name> starts no other program (only WebLink.psm1 may, for http/https links)' -TestCases ($ScriptFiles | Where-Object { $_.Name -notlike '*WebLink.psm1' }) {
        param($Path)
        Get-CodeWithoutComments $Path | Should -Not -Match '(?i)Start-Process|Process\]::Start|ProcessStartInfo|Invoke-Item|\bii\b|ShellExecute|explorer(\.exe)?\s'
    }

    It '<Name> uses the themed dialog, not the Windows message box (Main.ps1 keeps it for start-up failures only)' -TestCases ($ScriptFiles | Where-Object { $_.Name -ne 'Main.ps1' }) {
        param($Path)
        Get-CodeWithoutComments $Path | Should -Not -Match '(?i)MessageBox\]::Show'
    }

    It '<Name> does not use SecureString serialisation or Clixml (spec 2)' -TestCases $ScriptFiles {
        param($Path)
        Get-CodeWithoutComments $Path | Should -Not -Match '(?i)ConvertFrom-SecureString|ConvertTo-SecureString|Export-Clixml|Import-Clixml'
    }

    It '<Name> does not use Invoke-Expression or Add-Type with source code' -TestCases $ScriptFiles {
        param($Path)
        $code = Get-CodeWithoutComments $Path
        $code | Should -Not -Match '(?i)Invoke-Expression|\biex\b'
        $code | Should -Not -Match '(?i)Add-Type\s+-TypeDefinition|Add-Type\s+-MemberDefinition'
    }

    It '<Name> writes nothing to the console with Write-Output/Write-Verbose/Write-Debug of variables' -TestCases $ScriptFiles {
        param($Path)
        # Verbose and debug output must never carry values (transcription and logging risk).
        Get-CodeWithoutComments $Path | Should -Not -Match '(?i)Write-(Verbose|Debug)\s+[^''"]*\$'
    }
}

Describe 'SQL is never built from variables (spec 6: parameterized queries)' {
    It '<Name> passes no double-quoted string containing a variable as -Sql' -TestCases $DataFiles {
        param($Path)
        $parsed = Get-CodeTokens $Path
        $commands = $parsed.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
        foreach ($cmd in $commands) {
            $elements = $cmd.CommandElements
            for ($i = 0; $i -lt $elements.Count - 1; $i++) {
                if ($elements[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $elements[$i].ParameterName -eq 'Sql') {
                    $arg = $elements[$i + 1]
                    if ($arg -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                        $arg.NestedExpressions.Count | Should -Be 0 -Because "line $($arg.Extent.StartLineNumber) must use parameters"
                    }
                }
            }
        }
    }

    It '<Name> assigns no interpolated string to CommandText' -TestCases $DataFiles {
        param($Path)
        Get-CodeWithoutComments $Path | Should -Not -Match 'CommandText\s*=\s*"[^"]*\$'
    }
}

Describe 'No hardcoded secrets (spec rule 11)' {
    It '<Name> contains no password, key or token literals' -TestCases $ScriptFiles {
        param($Path)
        $text = Get-Content -LiteralPath $Path -Raw
        $text | Should -Not -Match '(?i)(password|passwd|pwd|secret|apikey|api_key|token)\s*=\s*[''"][^''"]{4,}[''"]'
        $text | Should -Not -Match '-----BEGIN [A-Z ]*PRIVATE KEY-----'
    }
}

Describe 'Secrets never travel as strings (design decision D1)' {
    It '<Name> types every password/secret parameter as SecureBuffer or SecureString' -TestCases $ScriptFiles {
        param($Path)
        $parsed = Get-CodeTokens $Path
        $params = $parsed.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ParameterAst] }, $true)
        foreach ($p in $params) {
            if ($p.Name.VariablePath.UserPath -match '(?i)password|passphrase|secret|confirm') {
                # Read the declared type name from the source, so the check doesn't depend on
                # whether the core DLL happens to be loaded in this process.
                $declared = @($p.Attributes | Where-Object { $_ -is [System.Management.Automation.Language.TypeConstraintAst] } |
                    ForEach-Object { $_.TypeName.FullName })
                # A switch or boolean can't carry a secret (e.g. -PasswordChanged).
                ($declared -join ',') | Should -BeIn @('PasswordVault.Core.SecureBuffer', 'System.Security.SecureString',
                    'System.Security.SecureString[]', 'switch', 'bool', 'System.Boolean', 'System.Management.Automation.SwitchParameter') `
                    -Because "parameter `$$($p.Name.VariablePath.UserPath) on line $($p.Extent.StartLineNumber) could carry a secret"
            }
        }
    }
}

Describe 'C# security core rules' {
    It '<Name> uses no non-cryptographic randomness' -TestCases $CSharpFiles {
        param($Path)
        Get-Content -LiteralPath $Path -Raw | Should -Not -Match 'new Random\(|System\.Random\b|Random\.Shared'
    }

    It '<Name> writes nothing to the console or debug output' -TestCases $CSharpFiles {
        param($Path)
        Get-Content -LiteralPath $Path -Raw | Should -Not -Match 'Console\.Write|Debug\.Write|Trace\.Write'
    }

    It '<Name> uses no unsafe code' -TestCases $CSharpFiles {
        param($Path)
        Get-Content -LiteralPath $Path -Raw | Should -Not -Match '\bunsafe\b'
    }

    It '<Name> compares secrets in constant time only (no SequenceEqual on key material)' -TestCases $CSharpFiles {
        param($Path)
        # SequenceEqual is allowed for the non-secret VaultID only.
        $hits = Select-String -LiteralPath $Path -Pattern 'SequenceEqual' | Where-Object { $_.Line -notmatch 'VaultId' }
        $hits | Should -BeNullOrEmpty
    }
}

Describe 'No network at start-up (spec 8: no telemetry, no external connectivity)' {
    It 'Run-Dev.cmd turns off PowerShell telemetry and the online update check before starting pwsh' {
        $cmd = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../Run-Dev.cmd') -Raw
        $pwshAt = $cmd.IndexOf('pwsh -NoProfile')
        $cmd.IndexOf('set POWERSHELL_TELEMETRY_OPTOUT=1') | Should -BeGreaterThan -1
        $cmd.IndexOf('set POWERSHELL_TELEMETRY_OPTOUT=1') | Should -BeLessThan $pwshAt
        $cmd.IndexOf('set POWERSHELL_UPDATECHECK=Off') | Should -BeGreaterThan -1
        $cmd.IndexOf('set POWERSHELL_UPDATECHECK=Off') | Should -BeLessThan $pwshAt
    }
}

Describe 'Module loading' {
    It '<Name> does not import other modules (Main.ps1 is the only composition root)' -TestCases ($ScriptFiles | Where-Object { $_.Path -like '*.psm1' }) {
        param($Path)
        # Import-Module -Force inside a module removes the session's copy of that module,
        # which broke the shell after login (PV-APP-000, Phase 3).
        Get-CodeWithoutComments $Path | Should -Not -Match '(?i)\bImport-Module\b'
    }
}
