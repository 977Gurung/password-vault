# Phase 1 report: Foundation

Version `0.1.0-phase1` · 2026-12-10

Phase 1 is code-complete, but it isn't signed off yet. The suites that need Windows or the real SQLite packages haven't run, because the build environment couldn't reach NuGet or the PowerShell Gallery. Phase 1 is done once the gate checklist below passes on your Windows machine (spec rule 16).

## Verification so far

| Check | Where run | Result |
| --- | --- | --- |
| Every `.ps1`/`.psm1` parses with no errors | PowerShell 7.6.6, Linux | Pass (15 files) |
| Every `.xaml` file is well-formed XML | PowerShell 7.6.6, Linux | Pass (4 files) |
| `Schema.sql`: all 6 tables, application_id `0x50564442`, integrity_check ok | SQLite 3.53 | Pass |
| Schema constraints: wrong nonce length, missing FK, text in a BLOB column (STRICT), unknown event type all rejected; FK `ON DELETE SET NULL`; event cap at 1,000; throttle row seeded | SQLite 3.53 | Pass |
| Unit tests: Settings, Logging, AppEnvironment, XAML | PowerShell 7.6.6, Linux, through a stand-in for Pester 5 | 100 passed, 0 failed, 2 skipped (Windows-only) |
| Security static tests (network APIs, Get-Random, SecureString/Clixml, SQL interpolation, hardcoded secrets, StrictMode) | Same | Included in the 100 above |
| Restore script: graph resolution, TFM selection, Windows-specific provider build, framework packages skipped, lock file created and then enforced, tampered package rejected | Fake packages, Linux | Pass |
| App start-up manifest check: modified DLL rejected (PV-DEP-003) | Linux | Pass |
| `Main.ps1 -SelfTest` without dependencies: clear PV-DEP-005, exit code 1, logged | Linux | Pass |
| `Main.ps1` interactive on non-Windows: refuses with PV-ENV-003 | Linux | Pass |
| A `security.*` key in settings.json is ignored and logged as NotUserEditable | Linux | Pass |

Bugs found and fixed during verification:

1. The application ID constant was wrong by one digit (it encoded 'PVHB' instead of 'PVDB').
2. The test helper imported modules into its own scope, so tests couldn't see them.
3. The atomic settings save passed `''` instead of `null` to `File.Replace`, because PowerShell converts `$null` to an empty string for .NET string parameters.
4. The restore script rejected `-RuntimeIdentifier win-x64,win-arm64` when started with `pwsh -File`.
5. Found on Windows: setting `$builder.ForeignKeys` on the SQLite connection-string builder (a dictionary, so PowerShell sent the invalid keyword `ForeignKeys`). The code now uses the documented keywords `Data Source`, `Mode`, `Pooling` and `Foreign Keys`.
6. Found on Windows: a startup error dialog showed only the code. PV- messages are now shown in full, because they never contain user data.

## Not yet run (needs Windows and the real packages)

- `tests/Integration/DatabaseManager.Tests.ps1`: 33 tests against Microsoft.Data.Sqlite and e_sqlite3.
- Windows-only unit tests: data-folder ACL, WPF XamlReader load of the shell with both themes.
- `Restore-Dependencies.ps1` against nuget.org, including the Microsoft Authenticode check.
- Visual check of the shell.

## Phase 1 gate checklist (run on Windows)

- [ ] `build\Restore-Dependencies.ps1 -UpdateLock` completes and lists 6 packages / 5 files
- [ ] `src\Main.ps1 -SelfTest` prints `SELF-TEST PASSED`
- [ ] `build\Invoke-Tests.ps1` reports 0 failed
- [ ] `Run-Dev.cmd` opens the shell: 8 pages, theme toggle works, Ctrl+1…8 navigate
- [ ] Close and reopen: theme and window size are remembered
- [ ] A second `Run-Dev.cmd` shows "already running"
- [ ] `%LOCALAPPDATA%\PasswordVault` has access for your account and SYSTEM only (`icacls`)

## Changes from the design

None to the design itself. Implementation choices made in Phase 1:

- Security defaults (`security.*`) ship in `DefaultSettings.json`, but `settings.json` can't change them. From Phase 2 they move into the vault database, where the manifest MAC protects them.
- The single-instance guard is a session-local named mutex.
- Pending open questions keep their design defaults: one vault per user; Windows 10 22H2 and 11.

## Next: Phase 2 (security engine)

The C# core library `PasswordVault.Core` (Argon2id through NSec/libsodium, AES-256-GCM, HKDF, SecureBuffer, VaultSession), vault creation, unlock, lock, change password, plus known-answer and tamper tests. Building it needs the .NET 10 SDK on the build machine.
