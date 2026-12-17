# Phase 7 report: Security and QA

Version `0.7.0-phase7` · 2026-12-10

The roadmap for this phase: every functional, security, recovery and performance test from spec section 11, run together; scans of logs and the event log for canary secrets; a check that no networking APIs are referenced; and the performance targets (unlock under 1.5 s at 10,000 credentials plus the KDF time, search under 100 ms, memory under 300 MB).

QA found three real problems, all fixed in this build:

1. **PowerShell made network connections.** `pwsh` sends start-up telemetry to Microsoft (and checks online for updates) unless told not to before it starts. It isn't our code, but the app runs inside it, and spec section 8 says no telemetry and no external connectivity. This sandbox's network log showed the attempts. `Run-Dev.cmd` now sets `POWERSHELL_TELEMETRY_OPTOUT=1` and `POWERSHELL_UPDATECHECK=Off`. A static test keeps it that way, and the self-test, log and dashboard warn when the app was started without them. Phase 8's EXE host must set both too.
2. **Search was far too slow for large vaults.** Every keystroke rebuilt every list row in PowerShell and sorted with `Sort-Object`: 243 ms at 1,000 entries, which projects to about 2.5 s at 10,000. Search and the list now run in a compiled index (`CredentialIndex.cs`) that holds only the fields the list already shows.
3. **The dashboard re-checked every password each time it opened.** It now reuses the last health result until the vault changes (keyed on the write counter and entry count).

## Spec section 11: traceability

Automated unless marked **manual**. "Windows" means it needs real SQLite or WPF, so it runs in `build\Invoke-Tests.ps1` on your PC.

### Functional testing

| Spec item | Tests |
| --- | --- |
| Create a new vault | `Integration/VaultManager`: header, settings, event, no partial file on failure. Self-test "Create vault" (Windows) |
| Unlock an existing vault | `Integration/VaultManager`: unlock, manifest check, throttling, too many attempts. Self-test (Windows) |
| Add, modify and delete credentials | `Integration/CredentialManager`: all 12 types, custom and protected fields, edit, duplicate, delete (Windows) |
| Search credentials | `Unit/CredentialIndex` (new, 15 cases): each of the six fields, AND terms, filters, sorting, category rename, 10,000 entries. `Integration/CredentialManager` (Windows) |
| Generate passwords | `Security/Generator` (21 cases, including chi-square uniformity) |
| Create categories | `Integration/CredentialManager` (Windows) |
| Export and restore backups | `Security/BackupContainer` (19 cases), `Integration/Backup` (18 cases, Windows) |

### Security testing

| Spec item | Tests |
| --- | --- |
| AES-GCM encryption and decryption | `Security/CryptoCore`: NIST GCM vector, round trips |
| Unique nonce generation | `Security/CryptoCore`: 1,000,000 nonces, no repeats |
| Incorrect master passwords rejected | `Security/CryptoCore`, `Integration/VaultManager` (Windows) |
| Tampering detected | `Security/CryptoCore` (bit flips in every part), `CredentialCodec`, `BackupContainer`; manifest MAC in `Integration/VaultManager` (Windows) |
| Corrupted vault files rejected | `Integration/DatabaseManager`: random bytes, corrupted pages, foreign SQLite file, newer version (Windows) |
| Master password change | `Integration/VaultManager` (Windows); Settings page logic |
| Sensitive values never in logs | **New** `Security/CanaryScan`: ten kinds of canary (master, wrong, new and backup passwords, entry passwords, notes, protected fields, titles, usernames) through every service, the log at Debug level, error paths included. Every file produced is searched as UTF-8, UTF-16, Base64 and hex, and so is the Windows Application event log. Negative control included (Windows). Also `Unit/LoggingService` (allow-list) |
| Auto-lock clears session keys | **New** `Security/WindowsProtection`: real window, real `WM_WTSSESSION_CHANGE` and `WM_POWERBROADCAST` messages, the idle timeout. The session is locked and its keys can't be used (Windows). `Security/CryptoCore`: key bytes are zero after `Lock()` |
| Clipboard timeout | **New** `Security/WindowsProtection`: cleared after the timeout; another app's later copy is left alone; cleared at once on lock; history and cloud-sync exclusion formats present (Windows, interactive desktop) |
| No plaintext credentials in database files | `Integration/VaultManager` and `CredentialManager` canary checks, and the new `CanaryScan` over the vault, `.prev`, journal and backups (Windows) |
| No network APIs, telemetry off | `Security/StaticAnalysis`: no networking APIs in source, launcher sets the opt-outs (new) |

### Recovery testing

| Spec item | Tests |
| --- | --- |
| Restore from a valid backup | `Integration/Backup` (Windows) |
| Reject a corrupted backup | `Security/BackupContainer`, `Integration/Backup` (Windows) |
| Interrupted database writes | **New** `Recovery/Recovery`: a process killed inside a transaction leaves the vault as before the write (hot journal rolled back, integrity check passes, no tamper warning); a process killed straight after the commit keeps the write. `Integration/DatabaseManager` rollback tests (Windows) |
| Application crashes | **New** `Recovery/Recovery`: a restore left behind by a crash is cleaned up; durability settings (`synchronous=FULL`, rollback journal). `Integration/Backup`: process killed in the middle of a restore (Windows) |
| Recovery after Windows restart | **Manual**: see the gate checklist. The automated part is the durability check above. |
| Backup portability | **New** `Recovery/Recovery`: no machine name, user name or local path in a backup; restores into an unrelated folder. No DPAPI or machine key is involved. **Manual**: restore on a second PC |

### Performance testing

`tests/Performance/Measure-Performance.ps1` creates vaults of 100, 1,000 and 10,000 credentials. For each, a fresh `pwsh -STA` measures it the way the app runs: real SQLite, the credential list shown in a real WPF window, and the memory of the whole process. It reports PASS or FAIL against the targets.

Measured here (Linux, file-backed stand-in for SQLite, no UI; Argon2id at 64 MiB):

| Credentials | Open vault (incl. KDF) | Cache load | Search avg / worst | Password health | Dashboard (first view) | Add one | Extra managed memory |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 120 ms | 31 ms | 2 / 7 ms | 46 ms | 45 ms | 10 ms | +2 MB |
| 1,000 | 143 ms | 175 ms | 2 / 7 ms | 113 ms | 110 ms | 11 ms | +3 MB |
| 10,000 | 147 ms | 773 ms | 3 / 9 ms | 404 ms | 494 ms | 54 ms | +18 MB |

At 10,000 credentials, opening the vault takes about 0.8 s without the KDF, against the 1.5 s target. Search is about 30 times faster than the 100 ms target. Before this phase's change, search took 243 ms at 1,000 entries. Real SQLite adds row-reading time, and WPF adds memory, which is why the script must be run on Windows. The private-memory target (300 MB) can only be judged there.

## Windows results (Windows 11 Home, build 26300)

`build\Invoke-Tests.ps1`: **712 passed, 1 failed, 0 skipped** out of 713. Every new suite passed on real Windows: canary scan (14), lock triggers and key wiping (6), clipboard timeout (4), interrupted writes (2), application crashes (2), portability (1), search index (15), restore rejections (7), the three real process-kill tests.

The one failure was a real bug: backup names are timestamped to the second, so a second backup to the same folder within that second was refused as "file exists". That happened before the password was checked, so a wrong master password was reported as a naming problem. Fixed: the master password is now checked first, and a timestamped backup that would collide gets `-2`, `-3`, ... (a name you choose with Save as... is still never overwritten). Regression test added: "gives two backups made in the same second different names".

## Other changes

- **Website link:** in the credential details, a website is a link that opens in your default browser. Only `http` and `https` addresses are ever opened, and a bare name like `github.com` gets `https://`. Anything else (`file:`, program paths, `ms-settings:`, `javascript:` and so on) stays plain text. `src/Core/WebLink.psm1`, `tests/Unit/WebLink.Tests.ps1` (27 cases), and a new static rule: no other code may start a program.
- **App icon:** an original shield-and-keyhole mark (`assets/icon/`). It's the icon of every window (title bar, taskbar, Alt+Tab), the sidebar and login logo, the About dialog, the Desktop and Start-menu shortcuts (`build/New-Shortcut.ps1`) and the README. Tests: `tests/Unit/AppIcon.Tests.ps1`, plus the Windows XAML load test now checks that every window has it.
- **About:** a sidebar button (above Lock) opens a minimal themed dialog with the name, version, a one-line description and the author. Unit test: `tests/Unit/About.Tests.ps1`.

- `New-PVCredentialBatch`: adds many credentials in one transaction with a single integrity update. The performance script uses it, and a future import feature can build on it.
- The test runner stand-in was taught to skip whole Windows-only blocks (real Pester already does).

## Gate checklist (run on Windows)

- [ ] Set the two opt-out variables for your account (README › Setup), open a new terminal
- [ ] `build\Build-Core.ps1`, then `src\Main.ps1 -SelfTest`: 14 lines (new: "No telemetry … OK"), `SELF-TEST PASSED`
- [ ] `build\Invoke-Tests.ps1` from an interactive desktop session: 0 failed. Send me `out\test-summary.txt`.
- [ ] `tests\Performance\Measure-Performance.ps1`: send me `out\performance.txt` (three PASS lines expected)
- [ ] Start with `Run-Dev.cmd`. The dashboard has no telemetry warning.
- [ ] **Restart:** unlock, add an entry, lock, restart Windows, unlock. The entry is there and there's no integrity warning.
- [ ] **Sleep:** unlock, put the PC to sleep, wake it. The vault is locked.
- [ ] **Portability (if you have a second PC or VM):** copy a backup across, choose "Restore from a backup..." on the login screen, unlock
