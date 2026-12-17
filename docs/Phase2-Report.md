# Phase 2 report: Security engine

Version `0.2.0-phase2` · 2026-12-10

The cryptographic core is built and fully tested against the real libsodium. The vault service and login window are written, but they still need to run on Windows with SQLite. Phase 1's gate also hasn't been confirmed on Windows yet. Both gates are listed below.

## What was built

| Component | Files | Notes |
| --- | --- | --- |
| Security core (C#) | `csharp/PasswordVault.Core/*.cs` → `bin/PasswordVault.Core.dll` | Compiled by `build/Build-Core.ps1` with PowerShell's built-in C# compiler. No .NET SDK needed. Hash-checked at every start. |
| SecureBuffer | `SecureBuffer.cs` | Pinned (never moved or copied by the GC), zeroed on Dispose, VirtualLock on Windows (best effort). Converts SecureString to UTF-8 without creating a managed string. `ToString()` reveals nothing. |
| Argon2id | `CryptoRuntime.cs`, `KeyDerivation.cs` | libsodium `crypto_pwhash`, loaded by full path. Floor 64 MiB / t = 3, benchmarked up to 256 MiB at vault creation (target 0.75 s). Stored parameters are re-validated on every unlock. |
| Envelope encryption | `VaultSession.cs` | Random 256-bit DEK, wrapped with AES-256-GCM under KEK = HKDF(Argon2id(password)). The wrap AAD binds VaultID and the canonical KDF parameters. Purpose subkeys come from HKDF. |
| Record codec | `VaultSession.Encrypt/Decrypt` | 64-byte padding. AAD binds kind, VaultID, record ID and format version. A failed tag check wipes the output and returns nothing. Encryption counter with a 2^31 limit. Ready for Phase 3. |
| Manifest MAC | `VaultSession.ComputeManifestMac` | HMAC-SHA256 over record IDs and tags, category IDs and tags, vault settings and the encryption counter. |
| Start-up self-test | `CryptoSelfTest` | 5 known-answer tests: 2 for Argon2id, AES-GCM (GCM spec test case 16), AES-GCM tamper rejection, HKDF (RFC 5869 test case 1). Failure stops the app. |
| Password policy | `PasswordPolicy.cs` | At least 12 characters and 60 estimated bits. Repeated and sequential characters are discounted. Constant-time comparison for "confirm". |
| Vault service | `src/Core/VaultManager.psm1`, `src/Data/VaultRepository.psm1` | Create (one transaction, file deleted if it fails), unlock, lock, change password. |
| Unlock throttling | same | Delay 1, 2, 4 … 300 s from the 3rd failure. Stored in the vault, so a restart doesn't reset it. Early attempts are refused before any key derivation. Optional exit at N failures (default 10). |
| UI | `src/UI/LoginWindow.xaml`, `Login.psm1`, `Shell.psm1` | Create and unlock modes, strength meter, show/hide, forgotten-password text, countdown. The shell's Lock button and Ctrl+L return to the login. Keys are wiped on lock, on close and on any error. |

## Changes from the design

| Design said | Built | Why |
| --- | --- | --- |
| Argon2id through NSec.Cryptography | libsodium called directly (one function, `crypto_pwhash`) | NSec is a wrapper. Using libsodium directly removes a dependency and keeps the same audited code. The known-answer tests prove the binding is correct. |
| `src/Security/*.psm1` wrappers | Services call the compiled core directly. `src/Security/` stays empty. | The thin wrappers would only pass objects through. The static rule below enforces the security goal behind them. |
| Release built with the .NET SDK (Phase 8) | The core DLL is built with `Add-Type -OutputAssembly` now | Phase 8 still needs the SDK for the host EXE. |
| Unlock key derivation off the UI thread | Runs on the UI thread with a busy message (about 0.75 s) | It's simpler in PowerShell WPF. To be revisited in Phase 6. |

Change-password has a tested service API, but no screen yet. The screen comes with the Settings page in Phase 4.

## Verification so far

| Check | Where run | Result |
| --- | --- | --- |
| Known-answer vectors produced independently (argon2-cffi reference C, pyca/cryptography/OpenSSL) and matched to RFC 5869 and the GCM spec | Python | Match |
| Security core compiles with PowerShell's built-in compiler | PowerShell 7.6.6, Linux | Pass |
| `tests/Security/CryptoCore.Tests.ps1` (65 cases): self-test; KDF floors and downgrade refusal; UTF-8 encoding; memory actually zeroed after Dispose and Lock (checked through reflection on the real buffers); bit flips in every header field; KDF-parameter swap; every single byte of nonce, ciphertext and tag; truncation; blob moved to another record, slot, version or vault; padding; 1,000,000 unique nonces; change password; manifest deletion, insertion, replacement, setting change and counter rollback; password policy | libsodium 1.0.18, Linux | 65 passed, 0 failed |
| All unit and static tests, including new rules: password, secret and confirm parameters must be SecureBuffer or SecureString (checked to catch a deliberate violation); no `Random`, console output or `unsafe` in C#; no `SequenceEqual` on key material | Linux | 234 passed, 0 failed, 2 skipped (Windows-only) |
| PowerShell behaviours the code relies on: a typed `catch` matches wrapped .NET exceptions; modules import before the DLL is loaded; nullable date parameters; throttle delay series | Linux | Pass |

Bugs found and fixed during Phase 2 verification:

1. The test reflection helper returned a copy of the key array (PowerShell unrolls arrays), so "keys are wiped" was being checked on the copy. Fixed. The real buffers are confirmed wiped.
2. `$LastFailureUtc.Value` on a nullable date: PowerShell unwraps nullables, so it would have failed under StrictMode at the first wrong password.
3. Found on Windows (self-test): every new database failed its integrity check (PV-DB-006). PowerShell returned the one-column result as plain text, so `[0]` read its first character ('o' instead of 'ok'). This bug has been there since Phase 1, and the Phase 1 database tests would have caught it. Fixed, and the fix is checked against healthy, corrupt and quick-check results.
4. Found on Windows (test run, 276/284 passed): a badly corrupted file made SQLite fail during the integrity check itself, and the raw SQLite error escaped. It's now reported as PV-DB-010.
5. Found on Windows: 7 test assertions read `.Count`/`.Name` on empty results, which throws under strict mode. Fixed with `@(...)`. The local stand-in runner now uses strict mode too, so this class of bug shows up here first.
6. Locked-session counter: an exception thrown from a property getter doesn't surface cleanly in PowerShell, so the counter is now a plain non-secret property.

## Not yet run (needs Windows)

- `tests/Integration/VaultManager.Tests.ps1`: 15 tests (create, unlock, wrong password, throttling and persistence, TooManyAttempts, tamper warnings, KDF downgrade, change password, lock).
- `tests/Integration/DatabaseManager.Tests.ps1`: 33 tests (from Phase 1).
- Restore of the real `libsodium` NuGet package, and the login and lock UI.

## Gate checklist (run on Windows)

- [ ] Phase 1 gate in `docs/Phase1-Report.md`
- [ ] `build\Restore-Dependencies.ps1 -UpdateLock` now also lists `libsodium.dll`
- [ ] `build\Build-Core.ps1` prints `Built ...\bin\PasswordVault.Core.dll`
- [ ] `src\Main.ps1 -SelfTest` prints `SELF-TEST PASSED` (8 lines, all OK)
- [ ] `build\Invoke-Tests.ps1` reports 0 failed
- [ ] First start shows "Create your vault". A weak password is refused, mismatched confirmation is refused, and a good one creates the vault.
- [ ] Restart: "Unlock your vault". A wrong password is refused, and after 3 wrong ones a countdown appears.
- [ ] Unlock, then Ctrl+L: back to the unlock screen.
- [ ] `%LOCALAPPDATA%\PasswordVault\vault.pvdb` exists, and searching it for your master password finds nothing.

## Next: Phase 3 (core vault)

Credential CRUD for all 12 types, custom fields, categories (encrypted names, 10 defaults), favourites, duplicate, delete with confirmation, in-memory search and sort.
