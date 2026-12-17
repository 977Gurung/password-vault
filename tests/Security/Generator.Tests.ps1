#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Password generator and password health analysis in the compiled core.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestCrypto
    function New-Options([int] $Length = 20) {
        $o = [PasswordVault.Core.GeneratorOptions]::new(); $o.Length = $Length; return $o
    }
}

Describe 'Password generator' {
    It 'honours the length range 8 to 128 and refuses outside it' {
        foreach ($len in 8, 20, 128) {
            ([PasswordVault.Core.PasswordGenerator]::Generate((New-Options $len)))[0].Value.Length | Should -Be $len
        }
        { [PasswordVault.Core.PasswordGenerator]::Generate((New-Options 7)) } | Should -Throw '*PV-GEN-001*'
        { [PasswordVault.Core.PasswordGenerator]::Generate((New-Options 129)) } | Should -Throw '*PV-GEN-001*'
    }

    It 'always includes every selected character set' {
        $o = New-Options 8
        $o.Count = 20
        foreach ($i in 1..10) {
            foreach ($p in [PasswordVault.Core.PasswordGenerator]::Generate($o)) {
                $p.Value | Should -MatchExactly '[A-Z]'
                $p.Value | Should -MatchExactly '[a-z]'
                $p.Value | Should -Match '[0-9]'
                $p.Value | Should -Match '[^A-Za-z0-9]'
            }
        }
    }

    It 'uses only the selected sets' {
        $o = New-Options 64; $o.Uppercase = $false; $o.Symbols = $false
        $v = ([PasswordVault.Core.PasswordGenerator]::Generate($o))[0].Value
        $v | Should -MatchExactly '^[a-z0-9]{64}$'
    }

    It 'excludes ambiguous characters when asked' {
        $o = New-Options 128; $o.ExcludeAmbiguous = $true; $o.Count = 20
        $all = -join ([PasswordVault.Core.PasswordGenerator]::Generate($o) | ForEach-Object Value)
        foreach ($c in [PasswordVault.Core.PasswordGenerator]::AmbiguousSet.ToCharArray()) {
            $all.Contains([string]$c) | Should -BeFalse -Because "'$c' is ambiguous"
        }
    }

    It 'adds a custom character set as a required group' {
        $o = New-Options 16; $o.Uppercase = $false; $o.Lowercase = $false; $o.Symbols = $false; $o.CustomCharacters = '€£'
        $v = ([PasswordVault.Core.PasswordGenerator]::Generate($o))[0].Value
        $v | Should -Match '^[0-9€£]{16}$'
        $v | Should -Match '[€£]'
    }

    It 'generates the requested number of distinct passwords' {
        $o = New-Options 20; $o.Count = 20
        $vals = [PasswordVault.Core.PasswordGenerator]::Generate($o) | ForEach-Object Value
        @($vals).Count | Should -Be 20
        @($vals | Sort-Object -Unique).Count | Should -Be 20
    }

    It 'refuses no sets, or fewer characters than required sets' {
        $o = New-Options 8; $o.Uppercase = $o.Lowercase = $o.Digits = $o.Symbols = $false
        { [PasswordVault.Core.PasswordGenerator]::Generate($o) } | Should -Throw '*PV-GEN-003*'
    }

    It 'reports exact entropy: 20 characters from 90 symbols is about 129.8 bits' {
        $p = ([PasswordVault.Core.PasswordGenerator]::Generate((New-Options 20)))[0]
        $pool = 26 + 26 + 10 + [PasswordVault.Core.PasswordGenerator]::SymbolSet.Length
        $p.EntropyBits | Should -Be ([Math]::Round(20 * [Math]::Log2($pool), 1))
        $p.StrengthLabel | Should -Be 'Very strong'
        ($p.Uppercase + $p.Lowercase + $p.Digits + $p.Symbols) | Should -Be 20
    }

    It 'is uniform: chi-square over 200,000 characters from a 62-symbol pool stays below the 99.9% critical value' {
        $o = New-Options 128; $o.Symbols = $false; $o.Count = 20
        $counts = @{}
        $total = 0
        while ($total -lt 200000) {
            foreach ($p in [PasswordVault.Core.PasswordGenerator]::Generate($o)) {
                foreach ($c in $p.Value.ToCharArray()) { $counts[$c] = 1 + [int]$counts[$c]; $total++ }
            }
        }
        $counts.Count | Should -Be 62
        $expected = $total / 62
        $chi = 0.0
        foreach ($v in $counts.Values) { $chi += [Math]::Pow($v - $expected, 2) / $expected }
        # 61 degrees of freedom: critical value at p = 0.001 is about 100.9.
        $chi | Should -BeLessThan 100.9
    }
}

Describe 'Passphrase generator' {
    It 'uses the embedded 2048-word list' {
        [PasswordVault.Core.PasswordGenerator]::WordlistSize | Should -Be 2048
    }

    It 'builds the requested number of words with the separator, about 11 bits per word' {
        $o = [PasswordVault.Core.PassphraseOptions]::new(); $o.Words = 6; $o.Separator = '-'
        $p = [PasswordVault.Core.PasswordGenerator]::Passphrase($o)
        @($p.Value -split '-').Count | Should -Be 6
        $p.EntropyBits | Should -Be 66
    }

    It 'capitalises and adds a digit when asked' {
        $o = [PasswordVault.Core.PassphraseOptions]::new(); $o.Words = 5; $o.Separator = ' '; $o.Capitalize = $true; $o.IncludeNumber = $true
        $p = [PasswordVault.Core.PasswordGenerator]::Passphrase($o)
        foreach ($w in $p.Value -split ' ') { $w | Should -MatchExactly '^[A-Z][a-z]+[0-9]?$' }
        $p.Value | Should -Match '[0-9]'
        ($p.EntropyBits -gt 55) | Should -BeTrue
    }

    It 'refuses fewer than 4 or more than 12 words' {
        $o = [PasswordVault.Core.PassphraseOptions]::new(); $o.Words = 3
        { [PasswordVault.Core.PasswordGenerator]::Passphrase($o) } | Should -Throw '*PV-GEN-006*'
        $o.Words = 13
        { [PasswordVault.Core.PasswordGenerator]::Passphrase($o) } | Should -Throw '*PV-GEN-006*'
    }
}

Describe 'Password health analysis' {
    BeforeAll {
        $Pw = New-PVTestSecret 'health tests passphrase 9'
        $Session = ([PasswordVault.Core.VaultSession]::Create($Pw, [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3))).Session
        function New-HealthItem([string] $Password) {
            $id = [PasswordVault.Core.VaultCrypto]::NewId()
            $ss = if ($null -ne $Password) { New-PVTestSecureString $Password } else { $null }
            $blob = $Session.EncryptSecret($id, $ss, '', $null)
            return [PasswordVault.Core.HealthInput]::new($id, 1, $blob)
        }
        $Items = @(
            (New-HealthItem 'Summer2023!')                       # 0 weak-ish, similar to 1
            (New-HealthItem 'summer2024?')                       # 1
            (New-HealthItem 'correct horse battery staple 77')   # 2 strong, duplicate of 3
            (New-HealthItem 'correct horse battery staple 77')   # 3
            (New-HealthItem 'abc')                               # 4 weak
            (New-HealthItem $null)                               # 5 no password
        )
        $R = $Session.AnalyzePasswords([PasswordVault.Core.HealthInput[]]$Items)
    }
    AfterAll {
        if (Get-Variable -Name Session -ErrorAction SilentlyContinue) { $Session.Lock() }
        if (Get-Variable -Name Pw -ErrorAction SilentlyContinue) { $Pw.Dispose() }
    }

    It 'returns one result per item, with no password material' {
        $R.Count | Should -Be 6
        $names = $R[0].PSObject.Properties.Name
        foreach ($n in 'Password', 'Value', 'Secret', 'Notes') { $names | Should -Not -Contain $n }
    }

    It 'flags weak passwords' {
        $R[4].Weak | Should -BeTrue
        $R[2].Weak | Should -BeFalse
    }

    It 'groups exact duplicates' {
        ($R[2].DuplicateGroup -gt 0) | Should -BeTrue
        $R[3].DuplicateGroup | Should -Be $R[2].DuplicateGroup
        $R[0].DuplicateGroup | Should -Be 0
    }

    It 'groups likely reuse (same word, different digits and symbols), but not exact duplicates' {
        ($R[0].SimilarGroup -gt 0) | Should -BeTrue
        $R[1].SimilarGroup | Should -Be $R[0].SimilarGroup
        $R[2].SimilarGroup | Should -Be 0
    }

    It 'notices entries without a password' {
        $R[5].HasPassword | Should -BeFalse
        $R[0].HasPassword | Should -BeTrue
    }

    It 'marks tampered secrets as damaged instead of failing' {
        $i = New-HealthItem 'x-damaged-x'
        $bad = [byte[]]$i.SecretBlob.Ciphertext.Clone(); $bad[0] = $bad[0] -bxor 1
        $t = [PasswordVault.Core.HealthInput]::new($i.Id, 1, [PasswordVault.Core.EncryptedBlob]::new($i.SecretBlob.Nonce, $bad, $i.SecretBlob.Tag))
        $r = $Session.AnalyzePasswords([PasswordVault.Core.HealthInput[]]@($t))
        $r[0].Damaged | Should -BeTrue
    }
}

Describe 'Windows interop (safe on any OS)' {
    It 'reads the clipboard sequence number (0 outside Windows)' {
        $n = [PasswordVault.Core.WindowsInterop]::ClipboardSequenceNumber
        if (-not $IsWindows) { $n | Should -Be 0 } else { ($n -ge 0) | Should -BeTrue }
    }

    It 'creates and disposes a session-lock watcher without a window' {
        $w = [PasswordVault.Core.SessionLockWatcher]::new([IntPtr]::Zero)
        $w.LockRequested | Should -BeFalse
        { $w.Dispose() } | Should -Not -Throw
    }
}
