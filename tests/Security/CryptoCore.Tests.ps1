#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Security tests for the compiled core (bin/PasswordVault.Core.dll) with the real libsodium.
    Needs: build/Build-Core.ps1, and build/Restore-Dependencies.ps1 (for libsodium).
    No database is involved, so these run anywhere PowerShell 7.6 and libsodium run.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestCrypto

    # Floor settings keep the suite fast. The floor itself is what's being exercised.
    $Kdf = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)

    function Copy-Bytes([byte[]] $b) { return , [byte[]]$b.Clone() }
    function Get-RandomBytes([int] $n) { $b = [byte[]]::new($n); [System.Security.Cryptography.RandomNumberGenerator]::Fill($b); return , $b }
}

Describe 'Start-up self-test' {
    It 'passes every known-answer test (Argon2id, AES-256-GCM, HKDF)' {
        $results = [PasswordVault.Core.CryptoSelfTest]::Run()
        $results.Count | Should -Be 5
        @($results | Where-Object { -not $_.Passed }).Count | Should -Be 0
        [PasswordVault.Core.CryptoRuntime]::IsInitialized | Should -BeTrue
    }
}

Describe 'Key-derivation parameters' {
    It 'rejects Argon2id below the floor or above the ceiling' -TestCases @(
        @{ M = 32768; T = 3 }
        @{ M = 65536; T = 2 }
        @{ M = 8388608; T = 3 }
        @{ M = 65536; T = 65 }
    ) {
        param($M, $T)
        { [PasswordVault.Core.KdfParameters]::Argon2id($M, $T) } | Should -Throw '*PV-CRY-03*'
    }

    It 'rejects PBKDF2 below 600,000 iterations' {
        { [PasswordVault.Core.KdfParameters]::Pbkdf2Sha256(599999) } | Should -Throw '*PV-CRY-032*'
    }

    It 'round-trips through canonical JSON' {
        $p = [PasswordVault.Core.KdfParameters]::Argon2id(131072, 4)
        $p.ToJson() | Should -Be '{"alg":"argon2id","v":19,"m":131072,"t":4,"p":1}'
        $back = [PasswordVault.Core.KdfParameters]::FromJson($p.ToJson(), 'Argon2id')
        $back.MemoryKiB | Should -Be 131072
        $back.Iterations | Should -Be 4
    }

    It 'refuses stored parameters that are weakened, malformed or for another algorithm' -TestCases @(
        @{ Json = '{"alg":"argon2id","v":19,"m":1024,"t":1,"p":1}'; Alg = 'Argon2id' }
        @{ Json = '{"alg":"argon2id","v":16,"m":65536,"t":3,"p":1}'; Alg = 'Argon2id' }
        @{ Json = '{"alg":"argon2id","v":19,"m":65536,"t":3,"p":4}'; Alg = 'Argon2id' }
        @{ Json = '{"alg":"pbkdf2-sha256","iter":600000}';          Alg = 'Argon2id' }
        @{ Json = 'not json';                                       Alg = 'Argon2id' }
        @{ Json = '{"alg":"pbkdf2-sha256","iter":1000}';            Alg = 'Pbkdf2Sha256' }
    ) {
        param($Json, $Alg)
        { [PasswordVault.Core.KdfParameters]::FromJson($Json, $Alg) } | Should -Throw '*PV-CRY-03*'
    }

    It 'benchmarks to at least the floor' {
        $b = [PasswordVault.Core.KdfParameters]::Benchmark(200, 131072)
        $b.MemoryKiB | Should -BeIn @(65536, 131072)
        ($b.Iterations -ge 3) | Should -BeTrue
    }
}

Describe 'SecureBuffer' {
    It 'encodes a SecureString as strict UTF-8 (non-ASCII included)' {
        $b = New-PVTestSecret 'é€😀'
        try {
            $b.Length | Should -Be 9    # 2 + 3 + 4 bytes
            $expected = [System.Text.Encoding]::UTF8.GetBytes('é€😀')
            $copy = [PasswordVault.Core.SecureBuffer]::CopyFrom($expected)
            $b.ContentEquals($copy) | Should -BeTrue
            $copy.Dispose()
        }
        finally { $b.Dispose() }
    }

    It 'zeroes its memory on Dispose and refuses use afterwards' {
        $b = New-PVTestSecret 'wipe me please 123'
        $raw = Get-PVPrivateField $b '_data'
        @($raw | Where-Object { $_ -ne 0 }).Count | Should -BeGreaterThan 0
        $b.Dispose()
        @($raw | Where-Object { $_ -ne 0 }).Count | Should -Be 0
        $b.IsDisposed | Should -BeTrue
        { $b.ContentEquals($b) } | Should -Throw
    }

    It 'never reveals content or length through ToString (module-logging safety)' {
        $b = New-PVTestSecret 'secret-canary-ToString'
        "$b" | Should -Be 'SecureBuffer'
        $b.Dispose()
    }
}

Describe 'Vault creation and unlock' {
    BeforeAll {
        $Pw = New-PVTestSecret 'Correct Horse Battery Staple 42'
        $Creation = [PasswordVault.Core.VaultSession]::Create($Pw, $Kdf)
        $Header = $Creation.Header
        $Creation.Session.Lock()
    }
    AfterAll { $Pw.Dispose() }

    It 'produces a well-formed header' {
        $Header.VaultId.Length | Should -Be 16
        $Header.KdfSalt.Length | Should -Be 16
        $Header.EncryptedDek.Length | Should -Be 32
        $Header.DekNonce.Length | Should -Be 12
        $Header.DekTag.Length | Should -Be 16
        $Header.KdfParametersJson | Should -Be $Kdf.ToJson()
    }

    It 'unlocks with the right password' {
        $s = [PasswordVault.Core.VaultSession]::Unlock($Header, $Pw)
        $s.IsUnlocked | Should -BeTrue
        $s.Lock()
    }

    It 'rejects a wrong password' {
        $wrong = New-PVTestSecret 'Correct Horse Battery Staple 43'
        { [PasswordVault.Core.VaultSession]::Unlock($Header, $wrong) } | Should -Throw '*PV-CRY-001*'
        $wrong.Dispose()
    }

    It 'uses a fresh salt and VaultID for every vault' {
        $other = [PasswordVault.Core.VaultSession]::Create($Pw, $Kdf)
        [Convert]::ToHexString($other.Header.KdfSalt) | Should -Not -Be ([Convert]::ToHexString($Header.KdfSalt))
        [Convert]::ToHexString($other.Header.VaultId) | Should -Not -Be ([Convert]::ToHexString($Header.VaultId))
        $other.Session.Lock()
    }

    It 'rejects a header with any single bit flipped in <Field>' -TestCases @(
        @{ Field = 'EncryptedDek' }, @{ Field = 'DekNonce' }, @{ Field = 'DekTag' }, @{ Field = 'KdfSalt' }, @{ Field = 'VaultId' }
    ) {
        param($Field)
        $len = $Header.$Field.Length
        foreach ($i in 0, [int]($len / 2), ($len - 1)) {
            $h = $Header.Clone()
            $bytes = Copy-Bytes $h.$Field
            $bytes[$i] = $bytes[$i] -bxor 0x01
            $h.$Field = $bytes
            { [PasswordVault.Core.VaultSession]::Unlock($h, $Pw) } | Should -Throw '*PV-CRY-001*'
        }
    }

    It 'rejects a header whose KDF parameters were swapped for other valid ones' {
        $h = $Header.Clone()
        $h.KdfParametersJson = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 4).ToJson()
        { [PasswordVault.Core.VaultSession]::Unlock($h, $Pw) } | Should -Throw '*PV-CRY-001*'
    }

    It 'rejects a header with wrong field sizes before deriving anything' {
        $h = $Header.Clone()
        $h.DekNonce = [byte[]]::new(8)
        { [PasswordVault.Core.VaultSession]::Unlock($h, $Pw) } | Should -Throw '*PV-CRY-005*'
    }

    It 'also works with the PBKDF2-HMAC-SHA256 option' {
        $p = [PasswordVault.Core.KdfParameters]::Pbkdf2Sha256(600000)
        $c = [PasswordVault.Core.VaultSession]::Create($Pw, $p)
        $c.Session.Lock()
        $s = [PasswordVault.Core.VaultSession]::Unlock($c.Header, $Pw)
        $s.IsUnlocked | Should -BeTrue
        $s.Lock()
    }
}

Describe 'Record encryption' {
    BeforeAll {
        $Pw = New-PVTestSecret 'record tests passphrase 99'
        $Creation = [PasswordVault.Core.VaultSession]::Create($Pw, $Kdf)
        $Session = $Creation.Session
        $Id = [PasswordVault.Core.VaultCrypto]::NewId()
        $Plain = [PasswordVault.Core.SecureBuffer]::CopyFrom([System.Text.Encoding]::UTF8.GetBytes('{"password":"hunter2-canary"}'))
        $Blob = $Session.Encrypt('CredentialSecret', $Id, 1, $Plain)
    }
    AfterAll { $Session.Lock(); $Pw.Dispose(); $Plain.Dispose() }

    It 'round-trips' {
        $back = $Session.Decrypt('CredentialSecret', $Id, 1, $Blob)
        $back.ContentEquals($Plain) | Should -BeTrue
        $back.Dispose()
    }

    It 'does not contain the plaintext' {
        [System.Text.Encoding]::UTF8.GetString($Blob.Ciphertext) | Should -Not -Match 'hunter2-canary'
    }

    It 'pads to 64-byte blocks so ciphertext length hides the secret length' {
        $a = [PasswordVault.Core.SecureBuffer]::CopyFrom([byte[]]::new(1))
        $b = [PasswordVault.Core.SecureBuffer]::CopyFrom([byte[]]::new(60))
        $c = [PasswordVault.Core.SecureBuffer]::CopyFrom([byte[]]::new(64))
        $Session.Encrypt('CredentialSecret', $Id, 1, $a).Ciphertext.Length | Should -Be 64
        $Session.Encrypt('CredentialSecret', $Id, 1, $b).Ciphertext.Length | Should -Be 64
        $Session.Encrypt('CredentialSecret', $Id, 1, $c).Ciphertext.Length | Should -Be 128
        $a.Dispose(); $b.Dispose(); $c.Dispose()
    }

    It 'rejects every single-byte change in <Part>' -TestCases @(
        @{ Part = 'Nonce' }, @{ Part = 'Ciphertext' }, @{ Part = 'Tag' }
    ) {
        param($Part)
        $len = $Blob.$Part.Length
        for ($i = 0; $i -lt $len; $i++) {
            $n = Copy-Bytes $Blob.Nonce; $c = Copy-Bytes $Blob.Ciphertext; $t = Copy-Bytes $Blob.Tag
            switch ($Part) { 'Nonce' { $n[$i] = $n[$i] -bxor 0x80 } 'Ciphertext' { $c[$i] = $c[$i] -bxor 0x80 } 'Tag' { $t[$i] = $t[$i] -bxor 0x80 } }
            $bad = [PasswordVault.Core.EncryptedBlob]::new($n, $c, $t)
            { $Session.Decrypt('CredentialSecret', $Id, 1, $bad) } | Should -Throw '*PV-CRY-002*'
        }
    }

    It 'rejects a truncated ciphertext' {
        $c = [byte[]]$Blob.Ciphertext[0..($Blob.Ciphertext.Length - 2)]
        { $Session.Decrypt('CredentialSecret', $Id, 1, [PasswordVault.Core.EncryptedBlob]::new($Blob.Nonce, $c, $Blob.Tag)) } | Should -Throw '*PV-CRY-002*'
    }

    It 'rejects a blob moved to another record ID' {
        { $Session.Decrypt('CredentialSecret', [PasswordVault.Core.VaultCrypto]::NewId(), 1, $Blob) } | Should -Throw '*PV-CRY-002*'
    }

    It 'rejects a blob moved to another slot (secret read as summary)' {
        { $Session.Decrypt('CredentialSummary', $Id, 1, $Blob) } | Should -Throw '*PV-CRY-002*'
    }

    It 'rejects a blob presented with another format version' {
        { $Session.Decrypt('CredentialSecret', $Id, 2, $Blob) } | Should -Throw '*PV-CRY-002*'
    }

    It 'rejects a blob from another vault, even with the same password' {
        $other = [PasswordVault.Core.VaultSession]::Create($Pw, $Kdf)
        { $other.Session.Decrypt('CredentialSecret', $Id, 1, $Blob) } | Should -Throw '*PV-CRY-002*'
        $other.Session.Lock()
    }

    It 'uses a different nonce and ciphertext every time' {
        $x = $Session.Encrypt('CredentialSecret', $Id, 1, $Plain)
        $y = $Session.Encrypt('CredentialSecret', $Id, 1, $Plain)
        [Convert]::ToHexString($x.Nonce) | Should -Not -Be ([Convert]::ToHexString($y.Nonce))
        [Convert]::ToHexString($x.Ciphertext) | Should -Not -Be ([Convert]::ToHexString($y.Ciphertext))
    }

    It 'counts every encryption (nonce budget)' {
        $before = $Session.EncryptionCounter
        $null = $Session.Encrypt('CategoryName', $Id, 1, $Plain)
        $Session.EncryptionCounter | Should -Be ($before + 1)
    }
}

Describe 'Nonce generation' {
    It 'produces 1,000,000 unique 96-bit nonces' {
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        for ($i = 0; $i -lt 1000000; $i++) {
            $null = $seen.Add([Convert]::ToBase64String([PasswordVault.Core.VaultCrypto]::NewNonce()))
        }
        $seen.Count | Should -Be 1000000
    }
}

Describe 'Changing the master password' {
    BeforeAll {
        $Old = New-PVTestSecret 'the old master password 1'
        $New = New-PVTestSecret 'the new master password 2'
        $Creation = [PasswordVault.Core.VaultSession]::Create($Old, $Kdf)
        $Session = $Creation.Session
        $Id = [PasswordVault.Core.VaultCrypto]::NewId()
        $Plain = [PasswordVault.Core.SecureBuffer]::CopyFrom([byte[]](1..40))
        $Blob = $Session.Encrypt('CredentialSecret', $Id, 1, $Plain)
        $Updated = $Session.ChangePassword($Creation.Header, $Old, $New, $Kdf)
    }
    AfterAll { $Session.Lock(); $Old.Dispose(); $New.Dispose(); $Plain.Dispose() }

    It 'keeps the VaultID and re-salts' {
        [Convert]::ToHexString($Updated.VaultId) | Should -Be ([Convert]::ToHexString($Creation.Header.VaultId))
        [Convert]::ToHexString($Updated.KdfSalt) | Should -Not -Be ([Convert]::ToHexString($Creation.Header.KdfSalt))
    }

    It 'no longer accepts the old password' {
        { [PasswordVault.Core.VaultSession]::Unlock($Updated, $Old) } | Should -Throw '*PV-CRY-001*'
    }

    It 'accepts the new password, and existing records still decrypt (no re-encryption)' {
        $s = [PasswordVault.Core.VaultSession]::Unlock($Updated, $New)
        $back = $s.Decrypt('CredentialSecret', $Id, 1, $Blob)
        $back.ContentEquals($Plain) | Should -BeTrue
        $back.Dispose(); $s.Lock()
    }

    It 'refuses when the current password given is wrong' {
        $wrong = New-PVTestSecret 'not the current password'
        { $Session.ChangePassword($Creation.Header, $wrong, $New, $Kdf) } | Should -Throw '*PV-CRY-001*'
        $wrong.Dispose()
    }

    It 'can raise the KDF cost at the same time' {
        $stronger = [PasswordVault.Core.KdfParameters]::Argon2id(131072, 3)
        $h = $Session.ChangePassword($Creation.Header, $Old, $New, $stronger)
        $h.KdfParametersJson | Should -Be $stronger.ToJson()
        $s = [PasswordVault.Core.VaultSession]::Unlock($h, $New)
        $s.IsUnlocked | Should -BeTrue
        $s.Lock()
    }
}

Describe 'Locking' {
    It 'wipes the DEK and every subkey, and refuses further use' {
        $pw = New-PVTestSecret 'lock test passphrase 7'
        $c = [PasswordVault.Core.VaultSession]::Create($pw, $Kdf)
        $s = $c.Session
        $arrays = foreach ($f in '_dek', '_recordKey', '_metaKey', '_manifestKey') { , (Get-PVPrivateField (Get-PVPrivateField $s $f) '_data') }
        foreach ($a in $arrays) { @($a | Where-Object { $_ -ne 0 }).Count | Should -BeGreaterThan 0 }

        $s.Lock()
        foreach ($a in $arrays) { @($a | Where-Object { $_ -ne 0 }).Count | Should -Be 0 }
        $s.IsUnlocked | Should -BeFalse
        { $s.Encrypt('CredentialSecret', [PasswordVault.Core.VaultCrypto]::NewId(), 1, $pw) } | Should -Throw '*PV-CRY-003*'
        { $s.Decrypt('CredentialSecret', [PasswordVault.Core.VaultCrypto]::NewId(), 1, [PasswordVault.Core.EncryptedBlob]::new([byte[]]::new(12), [byte[]]::new(64), [byte[]]::new(16))) } | Should -Throw '*PV-CRY-003*'
        { $s.ComputeManifestMac($null, $null, $null, 0) } | Should -Throw '*PV-CRY-003*'
        $pw.Dispose()
    }

    It 'is safe to call twice' {
        $pw = New-PVTestSecret 'double lock passphrase'
        $c = [PasswordVault.Core.VaultSession]::Create($pw, $Kdf)
        $c.Session.Lock()
        { $c.Session.Lock() } | Should -Not -Throw
        $pw.Dispose()
    }
}

Describe 'Manifest MAC' {
    BeforeAll {
        $Pw = New-PVTestSecret 'manifest passphrase 5'
        $Creation = [PasswordVault.Core.VaultSession]::Create($Pw, $Kdf)
        $Session = $Creation.Session
        function New-Rec { [PasswordVault.Core.ManifestRecord]::new((Get-RandomBytes 16), (Get-RandomBytes 16), (Get-RandomBytes 16)) }
        $Creds = [PasswordVault.Core.ManifestRecord[]]@((New-Rec), (New-Rec), (New-Rec))
        $Cats = [PasswordVault.Core.ManifestRecord[]]@([PasswordVault.Core.ManifestRecord]::new((Get-RandomBytes 16), (Get-RandomBytes 16), $null))
        $Settings = @{ 'security.autoLockMinutes' = '5'; 'security.clipboardEnabled' = 'true' }
        $Mac = $Session.ComputeManifestMac($Creds, $Cats, $Settings, 10)
    }
    AfterAll { $Session.Lock(); $Pw.Dispose() }

    It 'is 32 bytes and verifies' {
        $Mac.Length | Should -Be 32
        $Session.VerifyManifestMac($Mac, $Creds, $Cats, $Settings, 10) | Should -BeTrue
    }

    It 'does not depend on row order' {
        $reversed = [PasswordVault.Core.ManifestRecord[]]@($Creds[2], $Creds[0], $Creds[1])
        $Session.VerifyManifestMac($Mac, $reversed, $Cats, $Settings, 10) | Should -BeTrue
    }

    It 'detects a deleted credential' {
        $Session.VerifyManifestMac($Mac, [PasswordVault.Core.ManifestRecord[]]@($Creds[0], $Creds[1]), $Cats, $Settings, 10) | Should -BeFalse
    }

    It 'detects an inserted credential' {
        $Session.VerifyManifestMac($Mac, [PasswordVault.Core.ManifestRecord[]]($Creds + (New-Rec)), $Cats, $Settings, 10) | Should -BeFalse
    }

    It 'detects a replaced record (different tag)' {
        $swapped = [PasswordVault.Core.ManifestRecord[]]@([PasswordVault.Core.ManifestRecord]::new($Creds[0].Id, (Get-RandomBytes 16), $Creds[0].TagB), $Creds[1], $Creds[2])
        $Session.VerifyManifestMac($Mac, $swapped, $Cats, $Settings, 10) | Should -BeFalse
    }

    It 'detects a weakened security setting' {
        $weak = @{ 'security.autoLockMinutes' = '1440'; 'security.clipboardEnabled' = 'true' }
        $Session.VerifyManifestMac($Mac, $Creds, $Cats, $weak, 10) | Should -BeFalse
    }

    It 'detects a rolled-back encryption counter' {
        $Session.VerifyManifestMac($Mac, $Creds, $Cats, $Settings, 9) | Should -BeFalse
    }

    It 'differs between vaults for identical contents (keyed by the vault)' {
        $other = [PasswordVault.Core.VaultSession]::Create($Pw, $Kdf)
        $other.Session.VerifyManifestMac($Mac, $Creds, $Cats, $Settings, 10) | Should -BeFalse
        $other.Session.Lock()
    }
}

Describe 'Master password policy' {
    It 'classifies <Text> as <Reason>' -TestCases @(
        @{ Text = 'short1!A';                     Reason = 'TooShort' }
        @{ Text = 'aaaaaaaaaaaaaaaaaaaa';         Reason = 'TooPredictable' }
        @{ Text = 'abcdefghijklmnop';             Reason = 'TooPredictable' }
        @{ Text = '123456789012';                 Reason = 'TooPredictable' }
        @{ Text = 'correct horse battery staple'; Reason = 'Ok' }
        @{ Text = 'Tr0ub4dor&3-x9!';              Reason = 'Ok' }
    ) {
        param($Text, $Reason)
        $ss = New-PVTestSecureString $Text
        ([PasswordVault.Core.PasswordPolicy]::Evaluate($ss)).Reason | Should -Be $Reason
        $ss.Dispose()
    }

    It 'compares two SecureStrings' {
        $a = New-PVTestSecureString 'same text 123'; $b = New-PVTestSecureString 'same text 123'; $c = New-PVTestSecureString 'same text 124'
        [PasswordVault.Core.PasswordPolicy]::AreEqual($a, $b) | Should -BeTrue
        [PasswordVault.Core.PasswordPolicy]::AreEqual($a, $c) | Should -BeFalse
        $a.Dispose(); $b.Dispose(); $c.Dispose()
    }
}
