#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    .pvbak v1 container in the security core: round trip and every rejection path.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestCrypto
    $Kdf = [PasswordVault.Core.KdfParameters]::Argon2id(65536, 3)
    $MasterPw = New-PVTestSecret 'backup tests master 2026'
    $BackupPw = New-PVTestSecret 'separate backup password 99'
    $Creation = [PasswordVault.Core.VaultSession]::Create($MasterPw, $Kdf)
    $Session = $Creation.Session

    # A record encrypted by the original session, to prove the restored DEK is the same key.
    $RecId = [PasswordVault.Core.VaultCrypto]::NewId()
    $S = [PasswordVault.Core.CredentialSummary]::new(); $S.Title = 'Backed up'; $S.Username = 'yub'
    $RecBlob = $Session.EncryptSummary($RecId, $S)

    # Payload over 2.5 chunks, with a recognisable pattern.
    $Big = [byte[]]::new(2.5 * 1MB)
    for ($i = 0; $i -lt $Big.Length; $i++) { $Big[$i] = [byte]($i % 251) }
    $Small = [Text.Encoding]::UTF8.GetBytes('{"format":1}')

    $BigFile = $Session.ExportBackup($Big, $BackupPw, $Kdf)
    $SmallFile = $Session.ExportBackup($Small, $BackupPw, $Kdf)
    $HeaderLength = $SmallFile.Length - 4 - $Small.Length - 16

    function Open-Backup([byte[]] $File, $Pw = $BackupPw) { return [PasswordVault.Core.BackupContainer]::Open($File, $Pw) }
    function Copy-Bytes([byte[]] $b) { return , [byte[]]$b.Clone() }
    function Get-ChunkOffsets([byte[]] $File) {
        $offsets = [System.Collections.Generic.List[int]]::new()
        $pos = $HeaderLength
        while ($pos -lt $File.Length) {
            $offsets.Add($pos)
            $len = ([int]$File[$pos] -shl 24) -bor ([int]$File[$pos + 1] -shl 16) -bor ([int]$File[$pos + 2] -shl 8) -bor [int]$File[$pos + 3]
            $pos += 4 + $len + 16
        }
        return , $offsets.ToArray()
    }
}
AfterAll {
    foreach ($n in 'Session', 'MasterPw', 'BackupPw') { if (Get-Variable -Name $n -ErrorAction SilentlyContinue) { (Get-Variable -Name $n -ValueOnly).Dispose() } }
}

Describe 'Backup container round trip' {
    It 'returns exactly the payload, for a small and a multi-chunk export' {
        $o = Open-Backup $SmallFile
        try { [Text.Encoding]::UTF8.GetString($o.Payload) | Should -BeExactly '{"format":1}' } finally { $o.Dispose() }
        $o = Open-Backup $BigFile
        try {
            $o.Payload.Length | Should -Be $Big.Length
            [System.Linq.Enumerable]::SequenceEqual($o.Payload, $Big) | Should -BeTrue
        } finally { $o.Dispose() }
    }

    It 'splits large payloads into 1 MiB chunks' {
        (Get-ChunkOffsets $BigFile).Count | Should -Be 3
        (Get-ChunkOffsets $SmallFile).Count | Should -Be 1
    }

    It 'exposes non-secret facts without the password' {
        $info = [PasswordVault.Core.BackupContainer]::ReadInfo($SmallFile)
        $info.FormatVersion | Should -Be 1
        $info.VaultIdHex | Should -Be ([Convert]::ToHexString($Session.VaultId))
        $info.Kdf.MemoryKiB | Should -Be 65536
        ([DateTime]::UtcNow - $info.CreatedUtc).TotalMinutes | Should -BeLessThan 5
    }

    It 'contains no payload plaintext' {
        $text = [Text.Encoding]::UTF8.GetString($SmallFile)
        $text | Should -Not -Match 'format'
    }

    It 'gives the same vault key back: a restored vault decrypts the original records and keeps the counter' {
        $o = Open-Backup $SmallFile
        $newPw = New-PVTestSecret 'new master after restore 1'
        try {
            $created = $o.CreateVault($newPw, $Kdf)
            $created.Header.VaultId | Should -Be $Session.VaultId
            $created.Header.EncryptionCounter | Should -Be $Session.EncryptionCounter
            $created.Session.DecryptSummary($RecId, 1, $RecBlob).Title | Should -Be 'Backed up'
            $created.Session.Lock()
            $again = [PasswordVault.Core.VaultSession]::Unlock($created.Header, $newPw)
            $again.DecryptSummary($RecId, 1, $RecBlob).Title | Should -Be 'Backed up'
            $again.Lock()
            { [PasswordVault.Core.VaultSession]::Unlock($created.Header, $MasterPw) } | Should -Throw '*PV-CRY-001*'
        }
        finally { $o.Dispose(); $newPw.Dispose() }
    }

    It 'uses a fresh salt and key for every backup' {
        $a = $Session.ExportBackup($Small, $BackupPw, $Kdf)
        $b = $Session.ExportBackup($Small, $BackupPw, $Kdf)
        [System.Linq.Enumerable]::SequenceEqual($a, $b) | Should -BeFalse
    }

    It 'checks the master password without exposing anything' {
        $Session.CheckMasterPassword($Creation.Header, $MasterPw) | Should -BeTrue
        $Session.CheckMasterPassword($Creation.Header, $BackupPw) | Should -BeFalse
    }
}

Describe 'Backup container rejects' {
    It 'a wrong backup password' {
        { Open-Backup $SmallFile $MasterPw } | Should -Throw '*PV-BAK-003*'
    }

    It 'a file that is not a backup' {
        { Open-Backup ([Text.Encoding]::UTF8.GetBytes('hello, not a backup at all')) } | Should -Throw '*PV-BAK-001*'
        { Open-Backup ([byte[]]::new(0)) } | Should -Throw '*PV-BAK-001*'
    }

    It 'a newer format version' {
        $f = Copy-Bytes $SmallFile; $f[5] = 2
        { Open-Backup $f } | Should -Throw '*PV-BAK-002*'
    }

    It 'KDF settings weakened below the floor' {
        # Rebuild the header with m=1024: parsing must refuse it before deriving anything.
        $json = [Text.Encoding]::UTF8.GetBytes($Kdf.ToJson())
        $at = 4 + 2 + 8 + 16 + 1 + 2
        $text = [Text.Encoding]::UTF8.GetString($SmallFile, $at, $json.Length)
        $weak = $text -replace '"m":65536', '"m":1024 '
        $weak.Length | Should -Be $text.Length
        $f = Copy-Bytes $SmallFile
        [Text.Encoding]::UTF8.GetBytes($weak).CopyTo($f, $at)
        { Open-Backup $f } | Should -Throw '*PV-BAK-001*'
    }

    It 'a flipped bit anywhere: header field <Name>' -TestCases @(
        @{ Name = 'created time'; Offset = 10 }
        @{ Name = 'vault ID'; Offset = 20 }
        @{ Name = 'salt'; Offset = -1 }
    ) {
        param($Name, $Offset)
        $f = Copy-Bytes $SmallFile
        $at = if ($Offset -ge 0) { $Offset } else { 4 + 2 + 8 + 16 + 1 + 2 + $Kdf.ToJson().Length + 3 }
        $f[$at] = $f[$at] -bxor 0x01
        { Open-Backup $f } | Should -Throw
    }

    It 'a flipped bit in every region of a multi-chunk file' {
        $offsets = Get-ChunkOffsets $BigFile
        $targets = @(
            ($HeaderLength - 20),                 # wrapped DEK / counter area
            ($HeaderLength - 5),                  # chunk size field / prefix
            ($offsets[0] + 10), ($offsets[1] + 4 + 1MB + 3), ($offsets[2] + 50), ($BigFile.Length - 1)
        )
        foreach ($t in $targets) {
            $f = Copy-Bytes $BigFile
            $f[$t] = $f[$t] -bxor 0x80
            { Open-Backup $f } | Should -Throw -Because "byte $t was changed"
        }
    }

    It 'a truncated file (last chunk missing, partial chunk, header only)' {
        $offsets = Get-ChunkOffsets $BigFile
        foreach ($cut in $offsets[2], ($offsets[2] + 100), $HeaderLength, ($HeaderLength - 3)) {
            $f = [byte[]]$BigFile[0..($cut - 1)]
            { Open-Backup $f } | Should -Throw -Because "cut at $cut"
        }
    }

    It 'reordered chunks' {
        $offsets = Get-ChunkOffsets $BigFile
        $c0 = $BigFile[$offsets[0]..($offsets[1] - 1)]; $c1 = $BigFile[$offsets[1]..($offsets[2] - 1)]
        $f = [byte[]]($BigFile[0..($HeaderLength - 1)] + $c1 + $c0 + $BigFile[$offsets[2]..($BigFile.Length - 1)])
        $f.Length | Should -Be $BigFile.Length
        { Open-Backup $f } | Should -Throw '*PV-CRY-002*'
    }

    It 'extra data or a duplicated chunk after the end' {
        $offsets = Get-ChunkOffsets $BigFile
        $f = [byte[]]($BigFile + $BigFile[$offsets[2]..($BigFile.Length - 1)])
        { Open-Backup $f } | Should -Throw '*PV-CRY-002*'
        $g = [byte[]]($SmallFile + [byte[]](1, 2, 3))
        { Open-Backup $g } | Should -Throw
    }

    It 'a header from another backup spliced onto this one' {
        $other = $Session.ExportBackup($Small, $BackupPw, $Kdf)
        $f = [byte[]]($other[0..($HeaderLength - 1)] + $SmallFile[$HeaderLength..($SmallFile.Length - 1)])
        { Open-Backup $f } | Should -Throw '*PV-CRY-002*'
    }
}
