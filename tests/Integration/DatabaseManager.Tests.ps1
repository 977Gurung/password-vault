#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
<#
    Integration tests against the real SQLite stack (Microsoft.Data.Sqlite + e_sqlite3).
    Needs: pwsh -File build/Restore-Dependencies.ps1 -RuntimeIdentifier <rid>
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Initialize-PVTestDependencies
    Import-PVModuleUnderTest 'src/Data/DatabaseManager.psm1'

    function New-TestDbPath { Join-Path $TestDrive ('v-{0}.pvdb' -f [guid]::NewGuid().ToString('N')) }
    function New-TestDb {
        $p = New-TestDbPath
        New-PVVaultDatabase -Path $p
        return $p
    }
    function Get-Bytes([int] $n) { $b = [byte[]]::new($n); [System.Security.Cryptography.RandomNumberGenerator]::Fill($b); return , $b }
}

Describe 'Creating a vault database' {
    It 'creates the file at the latest schema version with our application_id' {
        $p = New-TestDb
        $c = Open-PVVaultDatabase -Path $p
        try {
            Get-PVSchemaVersion -Connection $c | Should -Be (Get-PVLatestSchemaVersion)
            Get-PVApplicationId -Connection $c | Should -Be 0x50564442
        }
        finally { $c.Dispose() }
    }

    It 'creates every table from the design' {
        $c = Open-PVVaultDatabase -Path (New-TestDb)
        try {
            $tables = (Invoke-PVSqlQuery -Connection $c -Sql "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name;").name
            $tables | Should -Be @('ApplicationSettings', 'Categories', 'Credentials', 'SecurityEvents', 'UnlockThrottle', 'VaultMetadata')
        }
        finally { $c.Dispose() }
    }

    It 'has no plaintext name, title, tag or per-record date columns' {
        $c = Open-PVVaultDatabase -Path (New-TestDb)
        try {
            foreach ($t in 'Credentials', 'Categories') {
                $cols = (Invoke-PVSqlQuery -Connection $c -Sql 'SELECT name FROM pragma_table_info(@t);' -Parameters @{ t = $t }).name
                $cols | Where-Object { $_ -match '^(Title|Name|CategoryName|TagName|Description|Username|Password|Url|CreatedDate|ModifiedDate|CredentialType|IsFavorite)$' } |
                    Should -BeNullOrEmpty
            }
        }
        finally { $c.Dispose() }
    }

    It 'refuses to overwrite an existing file' {
        $p = New-TestDb
        { New-PVVaultDatabase -Path $p } | Should -Throw '*PV-DB-005*'
    }

    It 'seeds the unlock throttle row' {
        $c = Open-PVVaultDatabase -Path (New-TestDb)
        try { Invoke-PVSqlScalar -Connection $c -Sql 'SELECT FailedAttempts FROM UnlockThrottle WHERE SingleRow = 1;' | Should -Be 0 }
        finally { $c.Dispose() }
    }
}

Describe 'Connection security settings' {
    It 'applies <Pragma> = <Expected> on every connection' -TestCases @(
        @{ Pragma = 'foreign_keys';   Expected = '1' }
        @{ Pragma = 'secure_delete';  Expected = '1' }
        @{ Pragma = 'synchronous';    Expected = '2' }        # FULL
        @{ Pragma = 'journal_mode';   Expected = 'delete' }
        @{ Pragma = 'trusted_schema'; Expected = '0' }
    ) {
        param($Pragma, $Expected)
        $c = New-PVSqliteConnection -Path (New-TestDb)
        try {
            # Pragma names come from the static test table above.
            [string](Invoke-PVSqlScalar -Connection $c -Sql "PRAGMA $Pragma;") | Should -Be $Expected
        }
        finally { $c.Dispose() }
    }

    It 'releases the file handle on dispose (pooling disabled)' {
        $p = New-TestDb
        $c = Open-PVVaultDatabase -Path $p
        $c.Dispose()
        { Remove-Item -LiteralPath $p -ErrorAction Stop } | Should -Not -Throw
    }
}

Describe 'Constraints' {
    BeforeAll {
        $Conn = Open-PVVaultDatabase -Path (New-TestDb)
    }
    AfterAll { $Conn.Dispose() }

    It 'accepts a well-formed credential row' {
        $n = Invoke-PVSqlNonQuery -Connection $Conn -Sql @'
INSERT INTO Credentials (CredentialID, CategoryID, FormatVersion, SummaryCiphertext, SummaryNonce, SummaryTag, SecretCiphertext, SecretNonce, SecretTag)
VALUES (@id, NULL, 1, @sc, @sn, @st, @xc, @xn, @xt);
'@ -Parameters @{ id = (Get-Bytes 16); sc = (Get-Bytes 64); sn = (Get-Bytes 12); st = (Get-Bytes 16); xc = (Get-Bytes 64); xn = (Get-Bytes 12); xt = (Get-Bytes 16) }
        $n | Should -Be 1
    }

    It 'rejects a nonce that is not 12 bytes' {
        {
            Invoke-PVSqlNonQuery -Connection $Conn -Sql @'
INSERT INTO Credentials (CredentialID, FormatVersion, SummaryCiphertext, SummaryNonce, SummaryTag, SecretCiphertext, SecretNonce, SecretTag)
VALUES (@id, 1, @sc, @sn, @st, @xc, @xn, @xt);
'@ -Parameters @{ id = (Get-Bytes 16); sc = (Get-Bytes 64); sn = (Get-Bytes 8); st = (Get-Bytes 16); xc = (Get-Bytes 64); xn = (Get-Bytes 12); xt = (Get-Bytes 16) }
        } | Should -Throw
    }

    It 'rejects text where a BLOB is declared (STRICT tables)' {
        { Invoke-PVSqlNonQuery -Connection $Conn -Sql 'INSERT INTO Categories (CategoryID, NameCiphertext, NameNonce, NameTag) VALUES (@id, @name, @n, @t);' `
            -Parameters @{ id = (Get-Bytes 16); name = 'Plaintext Name'; n = (Get-Bytes 12); t = (Get-Bytes 16) } } | Should -Throw
    }

    It 'rejects a credential pointing at a missing category' {
        {
            Invoke-PVSqlNonQuery -Connection $Conn -Sql @'
INSERT INTO Credentials (CredentialID, CategoryID, FormatVersion, SummaryCiphertext, SummaryNonce, SummaryTag, SecretCiphertext, SecretNonce, SecretTag)
VALUES (@id, @cat, 1, @sc, @sn, @st, @xc, @xn, @xt);
'@ -Parameters @{ id = (Get-Bytes 16); cat = (Get-Bytes 16); sc = (Get-Bytes 64); sn = (Get-Bytes 12); st = (Get-Bytes 16); xc = (Get-Bytes 64); xn = (Get-Bytes 12); xt = (Get-Bytes 16) }
        } | Should -Throw
    }

    It 'sets CategoryID to NULL when its category is deleted' {
        $cat = Get-Bytes 16; $cred = Get-Bytes 16
        $null = Invoke-PVSqlNonQuery -Connection $Conn -Sql 'INSERT INTO Categories (CategoryID, NameCiphertext, NameNonce, NameTag) VALUES (@id, @c, @n, @t);' `
            -Parameters @{ id = $cat; c = (Get-Bytes 32); n = (Get-Bytes 12); t = (Get-Bytes 16) }
        $null = Invoke-PVSqlNonQuery -Connection $Conn -Sql @'
INSERT INTO Credentials (CredentialID, CategoryID, FormatVersion, SummaryCiphertext, SummaryNonce, SummaryTag, SecretCiphertext, SecretNonce, SecretTag)
VALUES (@id, @cat, 1, @sc, @sn, @st, @xc, @xn, @xt);
'@ -Parameters @{ id = $cred; cat = $cat; sc = (Get-Bytes 64); sn = (Get-Bytes 12); st = (Get-Bytes 16); xc = (Get-Bytes 64); xn = (Get-Bytes 12); xt = (Get-Bytes 16) }

        $null = Invoke-PVSqlNonQuery -Connection $Conn -Sql 'DELETE FROM Categories WHERE CategoryID = @id;' -Parameters @{ id = $cat }
        Invoke-PVSqlScalar -Connection $Conn -Sql 'SELECT CategoryID FROM Credentials WHERE CredentialID = @id;' -Parameters @{ id = $cred } |
            Should -BeNullOrEmpty
    }

    It 'only accepts known security event types' {
        { Invoke-PVSqlNonQuery -Connection $Conn -Sql "INSERT INTO SecurityEvents (EventType, Timestamp, Result) VALUES ('Hacked', '2026-01-01', 'Success');" } |
            Should -Throw
    }

    It 'keeps at most 1,000 security events' {
        Invoke-PVTransaction -Connection $Conn -ScriptBlock {
            for ($i = 0; $i -lt 1100; $i++) {
                $null = Invoke-PVSqlNonQuery -Connection $Conn -Sql "INSERT INTO SecurityEvents (EventType, Timestamp, Result) VALUES ('Lock', @ts, 'Success');" `
                    -Parameters @{ ts = '2026-01-01T00:00:00Z' }
            }
        }
        Invoke-PVSqlScalar -Connection $Conn -Sql 'SELECT COUNT(*) FROM SecurityEvents;' | Should -Be 1000
    }

    It 'treats parameter values as data, never as SQL' {
        $evil = "x'); DROP TABLE Credentials; --"
        $null = Invoke-PVSqlNonQuery -Connection $Conn -Sql 'INSERT INTO ApplicationSettings (SettingName, SettingValue) VALUES (@n, @v);' `
            -Parameters @{ n = 'injection-test'; v = $evil }
        Invoke-PVSqlScalar -Connection $Conn -Sql 'SELECT SettingValue FROM ApplicationSettings WHERE SettingName = @n;' -Parameters @{ n = 'injection-test' } |
            Should -Be $evil
        Invoke-PVSqlScalar -Connection $Conn -Sql "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'Credentials';" | Should -Be 1
    }
}

Describe 'Transactions' {
    BeforeAll { $Conn = Open-PVVaultDatabase -Path (New-TestDb) }
    AfterAll  { $Conn.Dispose() }

    It 'commits when the block succeeds' {
        Invoke-PVTransaction -Connection $Conn -ScriptBlock {
            $null = Invoke-PVSqlNonQuery -Connection $Conn -Sql "INSERT INTO ApplicationSettings VALUES ('commit-test', '1');"
        }
        Invoke-PVSqlScalar -Connection $Conn -Sql "SELECT COUNT(*) FROM ApplicationSettings WHERE SettingName = 'commit-test';" | Should -Be 1
    }

    It 'rolls back every statement when the block throws' {
        {
            Invoke-PVTransaction -Connection $Conn -ScriptBlock {
                $null = Invoke-PVSqlNonQuery -Connection $Conn -Sql "INSERT INTO ApplicationSettings VALUES ('rollback-test', '1');"
                throw 'simulated failure'
            }
        } | Should -Throw '*simulated failure*'
        Invoke-PVSqlScalar -Connection $Conn -Sql "SELECT COUNT(*) FROM ApplicationSettings WHERE SettingName = 'rollback-test';" | Should -Be 0
    }

    It 'refuses nested transactions' {
        {
            Invoke-PVTransaction -Connection $Conn -ScriptBlock {
                Invoke-PVTransaction -Connection $Conn -ScriptBlock { }
            }
        } | Should -Throw '*PV-DB-002*'
    }

    It 'can start a new transaction after a failed one' {
        { Invoke-PVTransaction -Connection $Conn -ScriptBlock { throw 'x' } } | Should -Throw
        { Invoke-PVTransaction -Connection $Conn -ScriptBlock { } } | Should -Not -Throw
    }
}

Describe 'Opening files that are not valid vaults' {
    It 'rejects a missing file' {
        { Open-PVVaultDatabase -Path (New-TestDbPath) } | Should -Throw '*PV-DB-007*'
    }

    It 'rejects a SQLite database that is not ours' {
        $p = New-TestDbPath
        $c = New-PVSqliteConnection -Path $p -Mode ReadWriteCreate
        $null = Invoke-PVSqlNonQuery -Connection $c -Sql 'CREATE TABLE t (x INTEGER);'
        $c.Dispose()
        { Open-PVVaultDatabase -Path $p } | Should -Throw '*PV-DB-009*'
    }

    It 'rejects a file of random bytes' {
        $p = New-TestDbPath
        [System.IO.File]::WriteAllBytes($p, (Get-Bytes 8192))
        { Open-PVVaultDatabase -Path $p } | Should -Throw '*PV-DB-00[18]*'
    }

    It 'rejects a vault from a newer version of the app' {
        $p = New-TestDb
        $c = New-PVSqliteConnection -Path $p
        $null = Invoke-PVSqlNonQuery -Connection $c -Sql 'PRAGMA user_version = 99;'
        $c.Dispose()
        { Open-PVVaultDatabase -Path $p } | Should -Throw '*PV-DB-003*'
    }
}

Describe 'Migrations' {
    It 'is a no-op when the schema is already current' {
        $c = Open-PVVaultDatabase -Path (New-TestDb)
        try {
            $r = Invoke-PVMigration -Connection $c
            $r.FromVersion | Should -Be $r.ToVersion
        }
        finally { $c.Dispose() }
    }

    It 'migrates an empty version-0 database and keeps a pre-migration copy' {
        $p = New-TestDbPath
        $c = New-PVSqliteConnection -Path $p -Mode ReadWriteCreate
        $null = Invoke-PVSqlNonQuery -Connection $c -Sql 'PRAGMA application_id = 1347830850;'
        $c.Dispose()

        $c = Open-PVVaultDatabase -Path $p
        try { Get-PVSchemaVersion -Connection $c | Should -Be (Get-PVLatestSchemaVersion) }
        finally { $c.Dispose() }
        Test-Path -LiteralPath ('{0}.pre-v{1}' -f $p, (Get-PVLatestSchemaVersion)) | Should -BeTrue
    }

    It 'leaves the schema untouched when a migration fails' {
        $p = New-TestDbPath
        $c = New-PVSqliteConnection -Path $p -Mode ReadWriteCreate
        $badDir = Join-Path $TestDrive ('badmig-{0}' -f [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $badDir
        Set-Content -LiteralPath (Join-Path $badDir 'Schema.sql') -Value 'CREATE TABLE ok_table (x INTEGER); THIS IS NOT SQL;'
        try {
            { Invoke-PVMigration -Connection $c -MigrationDirectory $badDir } | Should -Throw
            Get-PVSchemaVersion -Connection $c | Should -Be 0
            Invoke-PVSqlScalar -Connection $c -Sql "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'ok_table';" | Should -Be 0
        }
        finally { $c.Dispose() }
    }
}

Describe 'Integrity checks' {
    It 'reports a healthy new database' {
        $c = Open-PVVaultDatabase -Path (New-TestDb)
        try {
            $h = Test-PVVaultDatabaseIntegrity -Connection $c -Full
            $h.IsHealthy | Should -BeTrue
            $h.Check | Should -Be 'integrity_check'
        }
        finally { $c.Dispose() }
    }

    It 'refuses to open a database whose pages were corrupted' {
        $p = New-TestDb
        # Add enough rows to span several pages, then overwrite the middle of the file.
        $c = New-PVSqliteConnection -Path $p
        Invoke-PVTransaction -Connection $c -ScriptBlock {
            for ($i = 0; $i -lt 300; $i++) {
                $null = Invoke-PVSqlNonQuery -Connection $c -Sql 'INSERT INTO ApplicationSettings VALUES (@n, @v);' -Parameters @{ n = "k$i"; v = ('v' * 200) }
            }
        }
        $c.Dispose()

        $bytes = [System.IO.File]::ReadAllBytes($p)
        $junk = Get-Bytes 4096
        [Array]::Copy($junk, 0, $bytes, [int]($bytes.Length / 2), 4096)
        [System.IO.File]::WriteAllBytes($p, $bytes)

        { Open-PVVaultDatabase -Path $p } | Should -Throw '*PV-DB-0*'
    }
}

Describe 'No plaintext in the database file' {
    It 'never stores parameter text that was only used in a rolled-back transaction (secure_delete, rollback journal)' {
        $p = New-TestDb
        $c = Open-PVVaultDatabase -Path $p
        try {
            { Invoke-PVTransaction -Connection $c -ScriptBlock {
                $null = Invoke-PVSqlNonQuery -Connection $c -Sql 'INSERT INTO ApplicationSettings VALUES (@n, @v);' -Parameters @{ n = 'canary'; v = 'PLAINTEXT-CANARY-7f3a' }
                throw 'abort'
            } } | Should -Throw
        }
        finally { $c.Dispose() }
        $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($p))
        $text | Should -Not -Match 'PLAINTEXT-CANARY-7f3a'
        Test-Path -LiteralPath "$p-journal" | Should -BeFalse
        Test-Path -LiteralPath "$p-wal" | Should -BeFalse
    }
}
