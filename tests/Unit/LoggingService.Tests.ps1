#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Import-PVModuleUnderTest 'src/Services/LoggingService.psm1'

    function New-LogDir {
        $d = Join-Path $TestDrive ('logs-{0}' -f [guid]::NewGuid().ToString('N'))
        Initialize-PVLog -Directory $d -Level Debug -RetentionDays 7
        return $d
    }
    function Get-LogLines([string] $Dir) {
        Get-ChildItem -LiteralPath $Dir -Filter 'vault-*.jsonl' | ForEach-Object { Get-Content -LiteralPath $_.FullName }
    }
}

Describe 'Structured log output' {
    It 'writes one valid JSON object per line with the expected fields' {
        $d = New-LogDir
        Write-PVLog -EventCode DatabaseOpened -Module Data -Result Success -Fields @{ SchemaVersion = 1; DurationMs = 12 }
        $lines = @(Get-LogLines $d)
        $lines.Count | Should -Be 1
        $entry = $lines[0] | ConvertFrom-Json
        $entry.event  | Should -Be 'DatabaseOpened'
        $entry.module | Should -Be 'Data'
        $entry.result | Should -Be 'Success'
        $entry.fields.SchemaVersion | Should -Be 1
        $lines[0] | Should -Match '"ts":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z"'
    }

    It 'names the file vault-yyyyMMdd.jsonl (UTC)' {
        $d = New-LogDir
        Write-PVLog -EventCode AppStart -Module Main
        $expected = 'vault-{0}.jsonl' -f [DateTime]::UtcNow.ToString('yyyyMMdd')
        (Get-ChildItem -LiteralPath $d).Name | Should -Contain $expected
    }

    It 'respects the minimum level' {
        $d = Join-Path $TestDrive 'levels'
        Initialize-PVLog -Directory $d -Level Warning
        Write-PVLog -EventCode AppStart -Module Main -Level Information
        Write-PVLog -EventCode AppStart -Module Main -Level Error
        @(Get-LogLines $d).Count | Should -Be 1
    }
}

Describe 'Allow-list enforcement' {
    It 'never writes a free-text value, and records only a count of rejected fields' {
        $d = New-LogDir
        $canary = 'CANARY-p@ssw0rd Hunter2!'
        Write-PVLog -EventCode SettingsIssue -Module Settings -Fields @{ Setting = $canary; Count = 1 }
        $text = (Get-LogLines $d) -join "`n"
        $text | Should -Not -Match 'CANARY'
        $text | Should -Not -Match 'Hunter2'
        $notice = (Get-LogLines $d) | ConvertFrom-Json | Where-Object event -eq 'LogFieldRejected'
        $notice.fields.Count | Should -Be 1
    }

    It 'drops unknown field names without echoing the name' {
        $d = New-LogDir
        Write-PVLog -EventCode AppStart -Module Main -Fields @{ CanaryFieldName = 5 }
        ((Get-LogLines $d) -join "`n") | Should -Not -Match 'CanaryFieldName'
    }

    It 'rejects values that are not scalars' -TestCases @(
        @{ Value = @(1, 2) }
        @{ Value = @{ a = 1 } }
        @{ Value = [byte[]](1, 2, 3) }
        @{ Value = ('a' * 65) }
        @{ Value = 'has space' }
    ) {
        param($Value)
        $d = New-LogDir
        Write-PVLog -EventCode AppStart -Module Main -Fields @{ Count = $Value }
        $entry = (Get-LogLines $d)[0] | ConvertFrom-Json
        # @(...): with no fields left, .Name on an empty list throws under StrictMode.
        @($entry.fields.PSObject.Properties | ForEach-Object Name) | Should -Not -Contain 'Count'
    }

    It 'throws on an unknown event code, without echoing it' {
        $null = New-LogDir
        { Write-PVLog -EventCode 'MadeUpEvent' -Module Main } | Should -Throw '*PV-LOG-001*'
    }

    It 'throws on an unsafe module name' {
        $null = New-LogDir
        { Write-PVLog -EventCode AppStart -Module 'bad module' } | Should -Throw '*PV-LOG-002*'
    }
}

Describe 'Exception logging' {
    It 'logs type, HResult and PV error code, never the message text' {
        $d = New-LogDir
        $ex = [System.InvalidOperationException]::new('PV-DB-010: integrity failed SECRET-CANARY')
        Write-PVLogException -EventCode DatabaseError -Module Data -Exception $ex
        $text = (Get-LogLines $d) -join "`n"
        $text | Should -Not -Match 'SECRET-CANARY'
        $entry = $text | ConvertFrom-Json
        $entry.fields.ErrorCode     | Should -Be 'PV-DB-010'
        $entry.fields.ExceptionType | Should -Be 'System.InvalidOperationException'
        $entry.level  | Should -Be 'Error'
        $entry.result | Should -Be 'Failure'
    }

    It 'reduces generic type names to a safe code' {
        ConvertTo-PVSafeCode 'System.Collections.Generic.List`1[[System.String]]' | Should -Match '^[A-Za-z0-9_.\-]{1,64}$'
    }
}

Describe 'Retention' {
    It 'deletes files older than the retention period and keeps recent ones' {
        $d = Join-Path $TestDrive 'retention'
        $null = New-Item -ItemType Directory -Path $d
        $old    = 'vault-{0}.jsonl' -f [DateTime]::UtcNow.AddDays(-30).ToString('yyyyMMdd')
        $recent = 'vault-{0}.jsonl' -f [DateTime]::UtcNow.AddDays(-2).ToString('yyyyMMdd')
        $other  = 'notes.txt'
        foreach ($n in $old, $recent, $other) { Set-Content -LiteralPath (Join-Path $d $n) -Value '{}' }

        Initialize-PVLog -Directory $d -RetentionDays 7
        $names = (Get-ChildItem -LiteralPath $d).Name
        $names | Should -Not -Contain $old
        $names | Should -Contain $recent
        $names | Should -Contain $other
    }
}
