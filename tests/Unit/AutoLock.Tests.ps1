#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../TestHelpers.psm1') -Force
    Import-PVModuleUnderTest 'src/Core/AutoLock.psm1'
}

Describe 'Idle timeout check' {
    It 'locks at exactly the limit, not before' {
        Test-PVIdleExpired -LastInputTick 1000 -NowTick (1000 + 5 * 60000 - 1) -Minutes 5 | Should -BeFalse
        Test-PVIdleExpired -LastInputTick 1000 -NowTick (1000 + 5 * 60000) -Minutes 5 | Should -BeTrue
    }
    It 'never locks when the limit is 0 or less' {
        Test-PVIdleExpired -LastInputTick 0 -NowTick ([long]::MaxValue) -Minutes 0 | Should -BeFalse
    }
    It 'handles long-running machines (64-bit tick counts past 49.7 days)' {
        $start = [long][uint32]::MaxValue + 10
        Test-PVIdleExpired -LastInputTick $start -NowTick ($start + 60000) -Minutes 1 | Should -BeTrue
    }
}
