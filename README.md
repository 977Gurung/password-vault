<img src="assets/icon/pv-128.png" width="96" alt="Password Vault icon" align="right">

# Secure Personal Password Vault

An offline password manager for Windows, built with PowerShell 7 and WPF.

**Status: 1.0.0-rc.1 (Phase 8, EXE packaging).** Feature-complete. `build\Build.ps1` produces `PasswordVault.exe`: self-contained, so target PCs need no PowerShell 7 or .NET. It ships as a per-user installer and a portable ZIP. Users start with `docs/UserGuide.md`. Keep at least one backup off this PC.

The approved design (architecture, threat model, crypto design, schema, roadmap) lives in the "Secure Personal Password Vault — Phase 0 Design" document.

## What Phase 8 adds

| Area | Delivered |
| --- | --- |
| `PasswordVault.exe` | A .NET 10 WPF host embedding the PowerShell 7.6 SDK (`host/PasswordVault.Host`), self-contained, with version info, the app icon and a per-monitor DPI manifest. It runs no admin. Before any PowerShell code runs, it turns off telemetry and the update check and hardens DLL loading. The scripts are **sealed (AES-256-GCM) inside the EXE** and unpacked to an owner-only temp folder at each start, so no PowerShell files ship on disk; the on-disk binaries and config are checked against an embedded integrity record. `--self-test [--report file]` runs the headless self-test. |
| Build | `build/Build.ps1`: tests, staging, Authenticode signing with timestamp, integrity manifest, locked NuGet restore, `dotnet publish`, SHA-256 lists, install ZIP and portable ZIP. `build/New-CodeSigningCertificate.ps1` makes a personal signing certificate. |
| Install | `Install-PasswordVault.ps1` and `Uninstall-PasswordVault.ps1` (Windows PowerShell 5.1): per-user, no admin, Start menu shortcut, Settings > Apps entry. Checksums are verified before installing, and upgrades swap atomically. Uninstall never deletes your vault. |
| Validation | `build/Test-Release.ps1` for a clean PC or VM: checksums, signatures, version info, self-test while watching network connections, refusal of changed and planted modules, install and uninstall. |
| Documents | `docs/UserGuide.md`, `docs/ReleaseNotes.md`, `docs/SecurityAssessment.md`, `docs/Phase8-Report.md` |

## What Phase 7 adds

| Area | Delivered |
| --- | --- |
| Test coverage | Every item in spec section 11 is mapped to an automated test, or to a manual check where only a person can do it (`docs/Phase7-Report.md`). New: canary-secret scan of every file and the Windows event log, auto-lock and sleep/lock simulation with key wiping, clipboard timeout, process killed in the middle of a database write, backup portability. |
| Performance | Search and the credential list now run in a compiled index. 10,000 credentials: search about 3 ms (was about 2.5 s), opening the vault well under the 1.5 s target. `tests/Performance/Measure-Performance.ps1` measures on your PC. |
| No network | Found during QA: `pwsh` sends start-up telemetry to Microsoft and checks for updates online. `Run-Dev.cmd` now turns both off. The self-test and dashboard warn if they weren't. |

## What Phase 6 adds

| Area | Delivered |
| --- | --- |
| Dashboard | Now the start page. Totals, entries that need attention, recently changed entries and favourites (click to open), quick actions, and a security status list: integrity at unlock, last backup, failed unlock attempts since the vault was last opened, auto-lock and clipboard settings, weak and reused passwords. Never shows passwords. |
| Dialogs | One themed dialog replaces the Windows message boxes (which ignored the dark theme). Destructive confirmations name the action ("Delete", "Restore") and default to Cancel, so Enter never confirms them. |
| Shortcuts | F1, or the Shortcuts button, lists every keyboard shortcut. Buttons show a keyboard-focus outline. |
| Layout | Minimum window 1024 × 640, with every page laid out to fit. Lists are no longer inside a page-wide scroll area, so they stay virtualised with thousands of entries. Tall panels scroll on their own. |

## What Phase 5 adds

| Area | Delivered |
| --- | --- |
| Backups | Encrypted `.pvbak` files, timestamped in a `backups` folder next to the vault, or saved anywhere with "Save as..." (for example a USB drive). Protected by your master password (re-checked first) or by a separate backup password. Each backup has its own salt and key. Written to a temporary file and renamed, so a backup is either complete or absent. A full database integrity check runs first. |
| Verify | Checks that a backup opens and that every entry in it is intact, without restoring anything. |
| Restore | From the Backup page, or from the login screen with "Restore from a backup..." (for a forgotten master password or a damaged vault). Every chunk is authenticated, every entry test-decrypted and the integrity record checked before anything is written. Then the new vault is swapped in atomically and the old one kept as `vault.pvdb.prev`. You choose the master password of the restored vault. |
| Status | The Backup page shows when the last backup was made and warns after 30 days or if there's none. |

## What Phase 4 adds

| Area | Delivered |
| --- | --- |
| Generator | Passwords of 8 to 128 characters from any mix of upper case, lower case, numbers, symbols and your own extra characters, with look-alikes optionally excluded. Every chosen set is guaranteed to appear. Passphrases of 4 to 12 words from the BIP-39 English list. Uses the OS cryptographic RNG with unbiased selection. Shows strength, bits and composition. |
| Clipboard | Copy username, password or a generated value. Kept out of Windows clipboard history and cloud sync. Cleared after 30 s (configurable), on lock and on exit, but only if nothing else has been copied since. Ctrl+C copies the password, Ctrl+B the username. |
| Auto-lock | After 5 minutes without input (configurable), when Windows locks, disconnects or sleeps, and optionally when minimised. |
| Password health | Weak, reused, likely reused (same word with different digits), not changed for over a year, and missing password, username or website. Checked locally only. |
| Settings | Security settings stored inside the vault and covered by its integrity record. Theme and start page. Change master password, with a fresh key-derivation benchmark. Optional hiding of the window from screenshots and screen sharing. |

## What Phase 3 adds

| Area | Delivered |
| --- | --- |
| Credentials | All 12 types, custom fields (plain or protected), tags, notes, favourite. Create, edit, duplicate, delete with confirmation. |
| Storage | Summary blob (decrypted at unlock for search) plus secret blob (password, notes and protected fields, decrypted on demand). Passwords never become managed strings in the core. |
| Categories | 10 defaults, add, rename and delete. Names are encrypted. |
| Find | Search as you type across title, username, website, category, tags and description. Filter by category or favourites. Sort by title or modified date. |
| UI | All Credentials, Favorites and Categories pages. Editor dialog. Timed reveal. Ctrl+F, Ctrl+N, Ctrl+D, Enter, Del. |

## What Phase 2 adds

| Area | Delivered |
| --- | --- |
| Security core | `bin/PasswordVault.Core.dll`, compiled from `csharp/PasswordVault.Core/*.cs` by `build/Build-Core.ps1` (no .NET SDK needed) |
| Key derivation | Argon2id via libsodium, benchmarked per PC, floor 64 MiB / t = 3. PBKDF2-HMAC-SHA256 (600,000+) as an explicit option. |
| Encryption | AES-256-GCM (.NET/CNG), envelope encryption (random DEK wrapped by a password-derived KEK), HKDF purpose subkeys, 64-byte padding, AAD binding |
| Self-test | Known-answer tests for Argon2id, AES-GCM and HKDF run at every start. The app won't run if one fails. |
| Key lifecycle | SecureBuffer (pinned, zeroed, best-effort page-locked); Lock wipes the DEK and all subkeys |
| Vault service | Create, unlock, lock, change master password; progressive unlock delay stored in the vault; optional exit after N failures; manifest MAC tamper warning; security events |
| UI | Create/unlock window with strength meter, show/hide, forgotten-password info, countdown; Lock button and Ctrl+L |

## What Phase 1 delivers

| Area | Delivered |
| --- | --- |
| Project structure | Layered folders: `src/Core`, `Data`, `Services`, `UI`, `Models`; plus `tests/`, `build/`, `config/`, `docs/` |
| WPF shell | Sidebar with the 8 spec pages, top search bar (disabled until Phase 3), status bar, Light/Dark themes, Ctrl+1…8 navigation, window size remembered |
| SQLite storage | Full v1 schema (`src/Data/Schema.sql`, STRICT tables, no plaintext columns), hardened connection pragmas, parameterized helpers, transactions, versioned migrations, integrity checks |
| Configuration | Validated defaults (`config/DefaultSettings.json`) plus per-user `settings.json`. `security.*` can't be changed from the JSON file. |
| Logging | JSON Lines, allow-listed event codes and fields, no free text, exceptions logged by type and code only, 7-day retention |
| Dependencies | Restore script with SHA-512 lock file, per-file SHA-256 manifest checked at every start, native SQLite loaded by full path |
| Tests | Pester 5 suites: Unit, Integration (real SQLite), Security (static rules) |

## Requirements

- Windows 10 22H2 or Windows 11, x64 or ARM64
- [PowerShell 7.6 LTS](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-windows) (`winget install --id Microsoft.PowerShell`)
- Pester 5.5 or later, for tests: `Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -SkipPublisherCheck -Force`
- One-time internet access to `api.nuget.org`, to restore the SQLite packages. The app itself never uses the network.

## Setup

Run these from PowerShell 7 (`pwsh`) in the project folder.

PowerShell itself sends start-up telemetry to Microsoft and checks online for updates unless two environment variables are set before `pwsh` starts. `Run-Dev.cmd` sets them for the app. To cover every `pwsh` you start (tests, self-test), set them once for your account, then open a new terminal:

```powershell
[Environment]::SetEnvironmentVariable('POWERSHELL_TELEMETRY_OPTOUT', '1', 'User')
[Environment]::SetEnvironmentVariable('POWERSHELL_UPDATECHECK', 'Off', 'User')
```

```powershell
# 1. Files from a downloaded ZIP carry the "downloaded from the internet" mark. Clear it once.
Get-ChildItem -Recurse | Unblock-File

# 2. Restore third-party packages (SQLite, libsodium). The first run records their hashes in
#    dependencies.lock.json. Review the package list it prints, then keep the lock file.
#    Phase 2 added libsodium, so run it once more with -UpdateLock if you restored in Phase 1.
pwsh -NoProfile -File .\build\Restore-Dependencies.ps1 -RuntimeIdentifier win-x64 -UpdateLock
#    Later restores (no -UpdateLock) refuse any package whose hash changed.

# 3. Build the security core (bin\PasswordVault.Core.dll). Rerun after any change under csharp\.
pwsh -NoProfile -File .\build\Build-Core.ps1

# 4. Headless self-test: SQLite, security core known-answer tests, then a throwaway vault:
#    create, wrong password, unlock, change password, credentials, generator,
#    health and settings, backup and restore, lock. "No telemetry" warns if the opt-out isn't set.
pwsh -NoProfile -File .\src\Main.ps1 -SelfTest

# 5. Full test suite. Results go to out\test-results.xml. Run it from an interactive desktop
#    session: the clipboard and window-message tests need one.
pwsh -NoProfile -File .\build\Invoke-Tests.ps1

# 6. Performance at 100, 1,000 and 10,000 credentials (a few minutes). Results go to
#    out\performance.txt with PASS/FAIL against the targets.
pwsh -NoProfile -File .\tests\Performance\Measure-Performance.ps1

# 7. Start the app: double-click Run-Dev.cmd (it turns off PowerShell telemetry first).
#    Optional: Desktop and Start-menu shortcuts with the app icon.
pwsh -NoProfile -File .\build\New-Shortcut.ps1
```

On ARM64, use `-RuntimeIdentifier win-arm64` in step 2.

## Build a release (PasswordVault.exe)

Needs the .NET 10 SDK on the build PC only (`winget install Microsoft.DotNet.SDK.10`) and internet access to nuget.org for the first restore. Target PCs need nothing.

```powershell
# Optional, once: a personal code-signing certificate (trusted for your account)
pwsh -NoProfile -File .\build\New-CodeSigningCertificate.ps1

# Build: runs the tests, then publishes, signs and packages into out\release\
pwsh -NoProfile -File .\build\Build.ps1 -CertificateThumbprint <thumbprint>
#   (without -CertificateThumbprint the build is unsigned but still integrity-checked)

# On a clean PC or VM, next to the ZIPs:
powershell -ExecutionPolicy Bypass -File .\Test-Release.ps1 -Release .\PasswordVault-<version>-win-x64.zip -IncludeInstall
```

The first build records the host's NuGet package hashes in `host\PasswordVault.Host\packages.lock.json`. Keep that file: later builds refuse changed packages.

If your machine enforces AppLocker or WDAC, PowerShell may run in Constrained Language Mode and block the app. Signing the scripts (Phase 8) is the long-term fix. For development, run it on a machine or VM where you're allowed to run local scripts.

## Forgotten master password

There is no recovery and no backdoor. A forgotten master password means the vault can't be opened. The only way back is a backup whose password you still know: choose "Restore from a backup..." on the login screen.

## Where things are stored

| Item | Default location | Portable mode |
| --- | --- | --- |
| Settings (UI preferences only) | `%LOCALAPPDATA%\PasswordVault\settings.json` | `.\data\settings.json` |
| Logs | `%LOCALAPPDATA%\PasswordVault\logs\vault-yyyyMMdd.jsonl` | `.\data\logs\` |
| Vault database | `%LOCALAPPDATA%\PasswordVault\vault.pvdb` | `.\data\vault.pvdb` |
| Backups (default folder) | `%LOCALAPPDATA%\PasswordVault\backups\` | `.\data\backups\` |
| Vault before the last restore | `%LOCALAPPDATA%\PasswordVault\vault.pvdb.prev` | `.\data\vault.pvdb.prev` |

For portable mode, create an empty file named `portable.flag` next to `Run-Dev.cmd`. The data folder is created with access for your account and SYSTEM only.

## Project layout

```
PasswordVault/
├── src/
│   ├── Main.ps1                    entry point and composition root (-SelfTest for headless check)
│   ├── Core/AppEnvironment.psm1    paths, RID, single instance, folder ACL, dependency loading
│   ├── Data/DatabaseManager.psm1   SQLite connections, commands, transactions, migrations, integrity
│   ├── Data/Schema.sql             schema v1
│   ├── Services/SettingsService.psm1
│   ├── Services/LoggingService.psm1
│   ├── UI/ShellWindow.xaml, UI/Shell.psm1, UI/Themes/{Light,Dark,Styles}.xaml
│   ├── Core/VaultManager.psm1      create, unlock (throttled), lock, change master password
│   ├── Data/VaultRepository.psm1   header, vault settings, throttle, security events, manifest inputs
│   ├── Core/CredentialManager.psm1 credentials, categories, cache, search
│   ├── Data/CredentialRepository.psm1  credential and category rows (ciphertext only)
│   ├── UI/LoginWindow.xaml, UI/Login.psm1
│   ├── UI/VaultPage.*, UI/CredentialEditor.*, UI/CategoriesPage.*
│   ├── Core/ClipboardManager.psm1  copy with history/cloud exclusion and timed clearing
│   ├── Core/AutoLock.psm1          idle, session-lock, sleep and minimise locking
│   ├── Core/BackupManager.psm1     backup, verify, validated restore with atomic swap
│   ├── UI/BackupPage.*, UI/RestoreDialog.*
│   ├── Core/DashboardService.psm1  dashboard data and plain-language security status
│   ├── UI/DashboardPage.*, UI/DialogWindow.xaml (Show-PVDialog lives in Shell.psm1)
│   ├── UI/GeneratorPage.*, UI/HealthPage.*, UI/SettingsPage.*
│   └── Models/, Resources/         later phases
├── csharp/PasswordVault.Core/      security core source (SecureBuffer, KDF, AEAD, VaultSession, self-test)
├── host/PasswordVault.Host/      release EXE: C# host embedding the PowerShell SDK
├── packaging/                   Install- and Uninstall-PasswordVault.ps1 (Windows PowerShell 5.1)
├── tests/  Unit/ Integration/ Security/ Recovery/ Release/ Performance/
├── build/  Restore-Dependencies.ps1, Build-Core.ps1, Invoke-Tests.ps1, Build.ps1, ReleaseTools.psm1,
│           Test-Release.ps1, New-CodeSigningCertificate.ps1, New-Shortcut.ps1
├── assets/icon/                  app icon: SVG sources, .ico (9 sizes), PNGs
├── config/DefaultSettings.json
├── dependencies.json               top-level packages (lock file created on first restore)
└── docs/  UserGuide, ReleaseNotes, SecurityAssessment, Phase1-Report … Phase8-Report
```

## Error codes

Errors appear as `PV-<AREA>-<nnn>` (for example `PV-DB-010`). Messages never include file contents, paths inside the vault, or values. The log records the code, the exception type and HResult only.

| Prefix | Area |
| --- | --- |
| PV-ENV | Environment (OS, apartment state) |
| PV-DEP | Third-party dependency verification and loading |
| PV-DB | Database |
| PV-SET | Settings |
| PV-LOG | Logging |
| PV-CRY | Security core (cryptography, key lifecycle) |
| PV-VLT | Vault service |
| PV-CRD | Credential and category validation |
| PV-GEN | Password generator options |
| PV-BAK | Backup and restore |
| PV-HOST | Release EXE: options, integrity, signatures |

## Branding and configuration

Product identity — name, author, company, copyright, description, repository URL — lives in
one file, `config/Product.json`. The About dialog, the built EXE's file properties, the
installer's "Publisher" entry and the code-signing certificate subject all read from it, so a
fork can rebrand by editing that one file. (The version is separate: it lives in
`$script:AppVersion` in `src/Main.ps1`, the single source the build reads.)

## License

Released under the [MIT License](LICENSE). © 2026 Yubaraj Gurung.

Author: Yubaraj Gurung ([GitHub](https://github.com/977Gurung))
