# Password Vault: security assessment

Version 1.0.0-rc.1 · 2026-12-10 · Scope: the application, its file formats and its release packaging. This is the project's own assessment, not an independent audit.

## 1. What it protects, and from whom

**Assets:** credential secrets (passwords, notes, protected fields), credential metadata (titles, usernames, websites, categories, tags), the master password, and the vault key (DEK).

**Defends against:**
- someone who copies the vault file or a backup but doesn't know the master or backup password
- tampering with the vault, a backup or the program files
- casual access to an unlocked, unattended session
- secrets leaking into logs, settings, temp files or the clipboard history

**Does not defend against:** malware or a person running code as the same Windows user while the vault is unlocked (they can read memory, the screen and the clipboard, or change the program). A forgotten master password: by design there is no recovery.

## 2. Controls

| Area | Control | Evidence |
| --- | --- | --- |
| Key derivation | Argon2id (libsodium), benchmarked per PC: at least 64 MiB, 3 passes, capped at 4 GiB / 64 passes; header settings below the floor are refused (no downgrade) | Known-answer tests from an independent implementation; downgrade tests (`Security/CryptoCore`, `BackupContainer`) |
| Encryption | Envelope: random 256-bit DEK wrapped under a KEK from the master password; records under HKDF subkeys; AES-256-GCM with random 96-bit nonces; record ID, type and format bound as AAD; 64-byte padding hides lengths | NIST GCM vector; 1,000,000 unique nonces; bit flips in every byte rejected; record swaps rejected |
| Metadata | Titles, usernames, websites, categories and tags are encrypted too; the database has no plaintext columns | Schema test; canary scan of the database file |
| Completeness | HMAC manifest over all record IDs, tags, settings and the encryption counter: added, removed or rolled-back rows, and settings edited outside the app, raise a tamper warning | `Integration/VaultManager`, `HealthAndSettings` |
| Unlock | Progressive delay from the 3rd failure, stored in the vault; optional close after N failures; a wrong password and a tampered key header are indistinguishable | `Integration/VaultManager` |
| Memory | Keys and decrypted secrets in pinned, zeroed buffers (`SecureBuffer`); password input stays in `SecureString`; keys wiped on lock | Wipe tests; static rule: secret parameters must be `SecureBuffer`/`SecureString` |
| Session | Auto-lock on idle, Windows lock, remote disconnect, sleep and (optionally) minimise; screen-capture exclusion option; revealed values hidden after 15 s | `Security/WindowsProtection` (real window messages) |
| Clipboard | Excluded from clipboard history and cloud sync; cleared after 30 s (configurable) only if unchanged; cleared on lock and exit | `Security/WindowsProtection` |
| Logging | Allow-listed event codes and fields only; exceptions logged by type and code | `Security/CanaryScan`: 10 kinds of canary secret, 4 encodings, every file produced plus the Windows event log, with a negative control |
| Backups | Own salt and Argon2id; 1 MiB AES-GCM chunks with index and last-chunk flag in the nonce; header bound into every chunk; restore authenticates, test-decrypts every record and checks the manifest before an atomic swap | `Security/BackupContainer` (truncation, reordering, splicing, bit flips); `Integration/Backup` including a real process kill |
| Crash safety | SQLite rollback journal with `synchronous=FULL`; atomic writes for backups and settings | `Recovery/Recovery`: a process killed mid-transaction leaves the vault intact |
| No network | No networking APIs in the source (static rule). PowerShell telemetry and update checks are turned off by the host and the dev launcher. The release check watches the process's connections during the self-test. Website links open only `http(s)` in the user's browser. | `Security/StaticAnalysis`; `Test-Release.ps1` "No network connections"; `Unit/WebLink` |
| Program integrity | The PowerShell scripts are sealed in one AES-256-GCM blob inside the (Authenticode-signed) EXE and unpacked to an owner-only temp folder at each start, so no scripts ship on disk and the install folder can't be edited. A tampered blob or wrong key fails to decrypt (PV-HOST-003). The on-disk binaries and config (`bin\`, `lib\`, `config\`) are checked against a SHA-256 manifest whose hash is embedded in the EXE; any changed, missing or extra file there stops the start. DLLs load only from the app folder and System32. The EXE holds only the seal key and public hashes, no vault secrets. | `Release/Release.Tests` (seal round-trip, tamper, on-disk integrity); `Test-Release.ps1` tamper and planted checks |
| Supply chain | NuGet packages pinned by SHA-512 (dependencies) and `packages.lock.json` (host), restored in locked mode; a per-file SHA-256 manifest is checked at every start | `Restore-Dependencies.ps1`, `Build.ps1` |
| Least privilege | Per-user install, `asInvoker`, no admin rights; data folder restricted to the user and SYSTEM | `app.manifest`; installer |

## 3. Residual risks

| Risk | Rating | Notes and mitigation |
| --- | --- | --- |
| Same-user malware | High impact, out of scope | Can read process memory, keystrokes, the screen and the clipboard, and can edit per-user program files (the integrity check then stops the app, but the malware could replace the EXE too). Mitigation: keep Windows patched, use antivirus, lock the vault when not in use. |
| Revealed values as .NET strings | Low | Revealing or editing a password creates an immutable string until garbage collection, because WPF's `PasswordBox` and `TextBox` need one. Minimised by short reveal times and clearing controls on lock. |
| Clipboard exposure | Low to medium | Any program can read the clipboard during the 30 s window. Copying can be turned off in Settings. |
| Unsigned builds | Medium | Integrity is still checked, but nothing proves who built it, and SmartScreen warns. Sign builds; for other people, use a publicly trusted certificate. |
| Scripts are "masked", not secret | Medium | Sealing stops casual reading or editing: the scripts aren't files on disk, and the blob is ciphertext. But the key ships in the EXE and the scripts are decrypted to a temp folder while running, so anyone who runs the EXE (debugger, or reading the temp folder) can recover them. This is obfuscation, not confidentiality; it does not protect the vault. |
| Script signing dropped | Low to medium | Because the scripts are sealed rather than shipped as files, they are not individually Authenticode-signed, so per-file WDAC/AppLocker signature rules no longer apply to them. Integrity instead comes from the signed EXE plus the authenticated seal. A machine that enforces AllSigned or Application Control for scripts will refuse the unsigned unpacked scripts (PV-HOST-004); run on a PC without that policy, or keep the earlier signed-files layout if such policies are required. |
| Self-signed certificate trust | Low | `New-CodeSigningCertificate.ps1` adds the certificate to your own account's Trusted Root. Its key is non-exportable, but anyone with that key could sign code your account trusts. Remove the certificate if the PC is retired. |
| PowerShell script block logging | Low | If an administrator turns it on, PowerShell logs script text. The app's scripts contain no secrets and no secret is ever put into script text, so logs show code, not data. |
| Group Policy execution policy | Availability | A machine policy overrides the EXE's process policy. Unsigned builds won't run where `AllSigned` is enforced, and WDAC may force Constrained Language Mode unless the signer is allowed. |
| Forgotten master password | High impact, by design | No recovery. The user guide and the unlock screen say so; backups with a known password are the only way back. |
| Rollback to an old vault file | Low | Someone with file access can put back an older, genuine vault (it is valid and authentic). Design decision D9 (DPAPI-bound anti-rollback counter) is still open. |
| Large dependency surface | Low | .NET, WPF, PowerShell SDK, SQLite and libsodium are all from their official packages, pinned by hash. Keep releases updated for their security fixes. |

## 4. How it was tested

| | Where | Result |
| --- | --- | --- |
| Unit, security, static, release tests | Linux, strict mode | 684 passed, 0 failed (plus a direct seal/unseal round-trip and tamper check) |
| Full suite with real SQLite, WPF, clipboard and window messages | Windows 11 (the author's PC, Phase 7) | 712 of 713 passed; the one failure was a real bug, now fixed with a regression test |
| Performance at 10,000 credentials | Linux (stand-in storage) | open about 0.8 s + KDF, search 3 ms |
| Clean-PC release check | To do | `Test-Release.ps1` on a VM without PowerShell 7 or .NET |

## 5. Recommendations before wider use

1. Build signed releases, with a publicly trusted certificate if anyone else will use them.
2. Run `Test-Release.ps1 -IncludeInstall` on a clean Windows 10 and Windows 11 VM for each release.
3. Decide D9 (anti-rollback) and automatic backups for a later version.
4. Get an independent review of the C# security core (`csharp/PasswordVault.Core`), as the design's Phase 2 gate suggested.
