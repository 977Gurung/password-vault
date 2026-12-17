# Phase 4 report: Generator and protection

Version `0.4.0-phase4` · 2026-12-10

Phase 4 adds the password generator, secure copy to the clipboard, automatic locking, a local password health check, and a Settings page that includes changing the master password. Everything that can run here passes: tests, static rules, and the logic of each new page against fake WPF controls. The real-SQLite integration tests and the Windows-only behaviour (clipboard, session lock, screen-capture protection) still need running on Windows (gate below).

## What was built

| Area | Delivered |
| --- | --- |
| Generator (C#) | `PasswordGenerator`: length 8 to 128, any mix of upper case, lower case, numbers, symbols and custom characters, optional look-alike exclusion, 1 to 20 at once. Each character comes from `RandomNumberGenerator.GetInt32`, which has no modulo bias. A password is resampled whole until every chosen set appears, which keeps the distribution uniform over valid passwords. Passphrases: 4 to 12 words from the embedded 2,048-word BIP-39 list (11 bits each), with a separator, optional capitals and an optional digit. Error codes PV-GEN-001 to 007. |
| Strength | Exact entropy for generated values (length × log2 of the pool). Typed passwords use the same estimator as the master password. |
| Password health (C#) | `VaultSession.AnalyzePasswords` decrypts each secret in turn inside the core. It reports length, estimated bits, weak (under 10 characters or under 50 bits), exact duplicates and likely reuse (same letters once digits and symbols are removed, case ignored). Duplicates are found with per-run HMAC fingerprints under a random key that is wiped afterwards, so no password or stable hash ever leaves the core. A record that fails authentication is reported as damaged. |
| Health service and page | Adds "not changed for over a year" (from the password-changed date; the page says plainly that age alone isn't a breach) and missing password, username or website, by credential type. Counts at the top, a list of what to fix, double-click to edit. |
| Clipboard | `ClipboardManager.psm1`: one value at a time, with the Windows formats that keep it out of clipboard history (Win+V) and cloud sync and tell clipboard monitors to ignore it. It records the clipboard sequence number and clears after the configured time, on lock and on exit, but only if the clipboard still holds our value. The status bar shows a countdown. A static rule now fails the build if any other file touches the clipboard. |
| Copy buttons | Copy username and Copy password in the credential details (Ctrl+B, Ctrl+C), and Copy in the generator. They're disabled when copying is turned off. |
| Auto-lock | `AutoLock.psm1`: idle time since the last keyboard or mouse input to the app (default 5 min). `SessionLockWatcher` (C#) catches Windows lock, console or remote disconnect, and sleep. Lock on minimise is optional. Locking closes any open dialog, clears the clipboard, wipes keys, and is logged with its reason. |
| Screen-capture protection | Optional. `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` hides the main window from screenshots and screen sharing (Windows 10 2004 or later). |
| Settings page | Security settings live inside the vault and are covered by the manifest MAC, so editing the database outside the app is reported as tampering. Invalid stored values fall back to safe defaults. Theme and start page (user file). Change master password: current, new and confirm, live strength meter, minimum-strength check, a warning that there's no recovery, and a fresh KDF benchmark for the new password. |
| Editor | Generate button (Ctrl+G) fills a 20-character password and shows it. It asks before replacing an existing password. Live strength line. |

## Known best-effort points (as documented in the design)

- A copied value is readable by any program in your Windows session while it's on the clipboard. Clipboard history and cloud sync exclusion depend on Windows honouring the documented formats.
- Generated values are .NET strings while shown on the Generator page. They're dropped when you leave the page or lock.
- If a Windows message box (for example a delete confirmation) is open when auto-lock fires, the vault locks once the box is closed.

## Verification so far

| Check | Where run | Result |
| --- | --- | --- |
| `tests/Security/Generator.Tests.ps1` (21): length limits, every chosen set present, only chosen sets used, look-alike exclusion, custom set, distinct results, refusal of impossible options, exact entropy, **chi-square uniformity over 200,000 characters** (below the 99.9 % critical value), passphrase word count, separator, capitals and digit, health: weak, duplicates, likely reuse, missing password, damaged record, no password text in results | Linux, real core | 21 passed |
| All unit, security and static tests (including the new clipboard rule and the auto-lock idle check) | Linux, strict mode | 423 passed, 0 failed, 2 skipped (Windows-only) |
| Health service and vault security settings against the in-memory data layer: counts and issue text, typed values round-trip, range and scope refused, invalid stored value falls back, manifest MAC verifies after settings writes | Linux | All as expected |
| Generator, vault copy buttons, Health and Settings pages against fake WPF controls built from the real XAML names: options, errors, regenerate, copy with countdown, copy disabled when turned off, double-click to edit, validation messages, settings saved and the shell notified, theme and start page, master password: too short, mismatch, wrong current password, success (old password rejected, new one unlocks), password boxes cleared on leaving | Linux | All as expected |

Bugs caught before reaching you:

- The health check wrapped the repository's row list in `@()`, which turns an empty result into a list holding one empty list. It would have crashed on an empty vault. It now enumerates the list directly.
- The generator page started with a length of 0 in the test harness. The harness now copies initial values from the XAML, as WPF does, so this kind of mismatch would surface.

## Not yet run (needs Windows)

- `tests/Integration/HealthAndSettings.Tests.ps1` (13 cases with real SQLite), including tamper detection for a setting changed outside the app.
- The WPF load test, now covering the Generator, Health and Settings pages.
- The hands-on checks below.

## Gate checklist (run on Windows)

- [ ] `build\Build-Core.ps1`, then `src\Main.ps1 -SelfTest`: 12 OK lines (new: "Generator", "Health + settings"), `SELF-TEST PASSED`
- [ ] `build\Invoke-Tests.ps1`: 0 failed
- [ ] Generator: change length, sets and mode. It regenerates each time. Copy shows "… clears in 30 s" in the status bar, and the clipboard is empty afterwards.
- [ ] Copy a password, then copy some other text yourself before 30 s. Your text is **not** cleared.
- [ ] Win+V: copied passwords don't appear in clipboard history.
- [ ] Credential details: Copy username and Copy password (and Ctrl+B, Ctrl+C) work.
- [ ] Editor: Generate fills and shows a password. The strength line updates.
- [ ] Health: add a weak one and two that share a password. They're listed. Double-click opens the editor.
- [ ] Settings: set auto-lock to 1 minute, save, leave the app idle. It locks.
- [ ] Win+L while unlocked, then sign back in. The vault is locked.
- [ ] Turn on "Hide this window from screenshots", then take a screenshot (Win+Shift+S). The window appears black or missing.
- [ ] Change the master password, lock, and unlock with the new one. The old one is refused.
