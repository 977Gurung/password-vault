# Phase 3 report: Core vault

Version `0.3.0-phase3` · 2026-12-10

You can now store, find and manage credentials. Everything runnable here passes: the encryption tests (stand-in Pester runner, strict mode) and the credential service logic (exercised against an in-memory stand-in for SQLite). The real-SQLite integration tests and the new screens have to be run on Windows (gate below).

## What was built

| Area | Delivered |
| --- | --- |
| Credential model (C#) | All 12 spec types. Title, username, password, website, category, description, notes, tags, favourite, created/modified/password-changed dates. Custom fields, each either plain or **protected** (stored with the password). |
| Storage format | Two blobs per credential. The **summary** (everything searchable) is decrypted at unlock. The **secret** (password, notes, protected fields) is decrypted only when you open, reveal or edit it. Passwords go from the SecureString to the encrypted record through pinned memory that is wiped straight afterwards, so no managed string is created. |
| Categories | The 10 spec defaults are seeded once, on the first unlock after Phase 3. Add, rename and delete are supported, with duplicate names refused. Deleting a category keeps its credentials, uncategorised. Names are encrypted under the metadata key. |
| Operations | Create, edit, duplicate (" (copy)"), favourite, and permanent delete with confirmation. Each is one transaction that also updates the encryption counter and the manifest MAC. |
| Search, filter, sort | In memory, as you type. Every search word must match one of title, username, website, category, tags or description. Passwords and notes are never searched. Filter by category or favourites. Sort by title or by most recently modified. |
| Integrity | A record that fails authentication is listed as "damaged", never shown as data. The app warns at unlock. |
| UI | All Credentials and Favorites pages (list and details pane), the add/edit dialog with type-aware labels, and the Categories page. Shortcuts: Ctrl+F search (Esc clears), Ctrl+N new, Ctrl+D duplicate, Enter edit, Del delete. The status bar shows counts. |
| Reveal | The password is shown for 15 s, then re-masked. Notes and protected fields are shown on request with the same timeout. Both are cleared on selection change, navigation and lock. |

The copy buttons with automatic clipboard clearing and the password generator are Phase 4 items, as planned. The start page default is now All Credentials. If your `settings.json` already says Dashboard, it stays Dashboard until you change it.

## Known best-effort points (as documented in the design)

- Revealed passwords, editor contents and notes are .NET strings while visible. WPF's `PasswordBox` can only be filled from a string.
- Protected custom-field values are shown unmasked inside the editor's grid while editing.

## Verification so far

| Check | Where run | Result |
| --- | --- | --- |
| `tests/Security/CredentialCodec.Tests.ps1` (19): round-trip of every field and all 12 types; normalisation; limits with PV-CRD codes; exact round-trip of a password with quotes, backslashes, non-ASCII, emoji and a control character; empty password; no plaintext in ciphertext; blob can't be read as a summary or under another ID; wipe on Dispose; categories under the metadata key | Linux, real core and libsodium | 19 passed |
| All unit, security and static tests, including the new modules | Linux, strict mode | 314 passed, 0 failed, 2 skipped (Windows-only) |
| CredentialManager logic against an in-memory stand-in for the data layer: seeding, search, filter, favourites, duplicate, edit and sort, delete, duplicate category refused, category delete keeps credentials, manifest MAC verifies after all writes, counter persisted, cache rebuild without re-seeding, tampered record shown as damaged, locked vault refused | Linux | All as expected |

Bugs found on Windows:

- **Unlock then "PV-APP-000"**: the login module re-imported the shell module with `-Force`. Inside a module, that unloads the session's copy, so the main window could no longer be opened after login. Reproduced here and fixed. A new static rule now fails the build if any module imports another module.
- **Credential page failed on an empty vault** ("Something went wrong"): PowerShell returns nothing for an empty list, and `.Count` on nothing throws under strict mode. A single result would also have been a bare object that WPF can't list. Fixed with `@(...)`. The vault and categories page logic now also runs here against fake WPF controls generated from the real XAML names: empty, one and many entries, selection and details, search, sort, favourites, and category add, rename and duplicates.
- Search test with no results read `.Title` on an empty list (strict mode). Test fixed.
- Crypto tests didn't run when the core wasn't built in the folder. `Invoke-Tests.ps1` now builds it automatically.

Bugs prevented this time:

- The "Enter to edit" key handler compared the key's name ("Enter" vs "Return" share one enum value). It now compares values.
- The secret-scanner rule flagged the type-label table. The keys are now quoted, and the rule stays strict.

## Not yet run (needs Windows)

- `tests/Integration/CredentialManager.Tests.ps1` (25 cases with real SQLite), including a check that the vault file contains no titles, usernames, passwords, notes or category names.
- The WPF load test for every screen, and a hands-on pass through the screens.

## Gate checklist (run on Windows)

- [ ] `build\Build-Core.ps1`, then `src\Main.ps1 -SelfTest`: 10 OK lines (includes "Credentials … OK"), `SELF-TEST PASSED`
- [ ] `build\Invoke-Tests.ps1`: 0 failed
- [ ] Unlock: All Credentials shows "Your vault is empty"
- [ ] Ctrl+N: add a Website login with a custom field and a protected field, then save. It appears in the list with its details.
- [ ] Reveal the password. It hides itself after 15 s. "Show notes and protected fields" works.
- [ ] Edit, Favourite (appears in Favorites), Duplicate, then Delete (asks first)
- [ ] Search as you type. Esc clears. The category filter and sort work.
- [ ] Categories: add, rename, then delete one in use (its credentials stay)
- [ ] Ctrl+L, then unlock again: everything is still there, with no integrity warning

## Next: Phase 4 (advanced features)

Password generator (no modulo bias), password health, secure clipboard (copy buttons, 30 s clear, history exclusion), auto-lock and lock triggers, Settings page (including change master password).
