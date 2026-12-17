# Phase 5 report: Backup and recovery

Version `0.5.0-phase5` · 2026-12-10

Phase 5 adds encrypted backups, verification and validated restore, on the Backup page and from the login screen. Everything that can run here passes, including every rejection path the design asked for. The real-SQLite integration tests and the screens still need running on Windows (gate below).

## Decision D7 (backup password)

As the design proposed: backups use the master password by default (typed again and checked against the vault before the backup is written), with the option of a separate backup password. Restore always lets you choose the master password of the restored vault. That means an old backup still helps after you have changed or forgotten your current master password, as long as you know the backup's own password. D9 (DPAPI anti-rollback) is still open and isn't needed for backups.

## What was built

| Area | Delivered |
| --- | --- |
| Container (C#, `Backup.cs`) | `.pvbak` v1 as designed. The header holds magic `PVBK`, format, creation time, VaultID, the KDF settings, a 16-byte salt, the backup key wrapped under Argon2id(backup password), the vault key (DEK) wrapped under the backup key, the encryption counter and the nonce prefix. The payload is sealed in 1 MiB AES-256-GCM chunks. Each nonce carries the chunk index and a last-chunk flag, and every chunk authenticates the whole header. A swapped header, or a truncated, reordered or extended file, fails. Separate HKDF subkeys are used for each purpose. Header KDF settings go through the same floors and caps as the vault (no downgrade). Files over 1 GiB are refused before parsing. |
| Payload | A logical export: vault settings, category rows and credential rows exactly as stored, that is still encrypted under the vault key, plus the manifest MAC and counter. It contains no plaintext secrets, so the backup is encrypted twice. |
| Backup service (`BackupManager.psm1`) | Full `integrity_check` first. The encryption counter is checked so a backup can't capture a half-finished write. Written through a temp file with write-through and then renamed, and never overwrites an existing file. Records the last-backup time (covered by the integrity record) and a `BackupCreated` security event. The backups folder is created with owner-only access. |
| Restore | Steps: authenticate the container; check the payload matches the header; test-decrypt every category, summary and secret; write a new vault file next to the current one; check that the rows reproduce the backed-up manifest MAC exactly (nothing missing or added); full SQLite integrity check; then `File.Replace` swaps it in and keeps `vault.pvdb.prev`. Any failure removes the temporary file and leaves the vault untouched. A leftover from a crash is removed at the next start. |
| Verify | The same checks as a restore, without writing anything. |
| UI | Backup & Restore page: last-backup status (warns after 30 days or if there's none), folder, master or separate password with strength and confirmation, Back up now, Save as..., list of backups (this vault / another vault / not readable), Verify, Restore, Restore from another file. Restore dialog: backup password, optionally a new master password, and a confirmation before replacing a vault. After a restore the vault locks and the login screen explains what to do. The login screen also has "Restore from a backup...". |

## Design points to note

- Backup and restore run on the UI thread with a wait cursor, not as background tasks. A realistic vault takes about one second (mostly Argon2id). If that turns out to be too slow on your PC, moving it to a background task is a contained change.
- Settings are stored in the restored vault exactly as backed up.
- A folder you pick on the Backup page is used until you leave the page. It isn't remembered yet.
- There's no automatic or scheduled backup and no pruning of old backups. Old backups stay until you delete them.

## Verification so far

| Check | Where run | Result |
| --- | --- | --- |
| `tests/Security/BackupContainer.Tests.ps1` (19): round trip for one chunk and for 2.5 MiB (3 chunks); facts readable without the password; no payload plaintext in the file; the restored key decrypts the original records and keeps the counter; the restored vault opens with the new password only; fresh salt and key per backup; master-password check. Rejects: wrong password, non-backup files, newer format, KDF weakened below the floor, bit flips in the header and in every chunk region, truncation at 4 points, reordered chunks, extra or duplicated chunks, header spliced from another backup | Linux, real core | 19 passed |
| All unit, security and static tests | Linux, strict mode | 502 passed, 0 failed, 2 skipped (Windows-only) |
| Backup service and restore against a file-backed stand-in for SQLite (real file renames and replaces): master-password re-check, no overwrite, no temp files left, no readable titles in the file, list and verify; wrong password, damaged file, failure before the swap and a crash during the write all leave the vault byte-identical and still openable; the real restore keeps `.prev`, the old master is refused and the new one works with no tamper warning; entries, passwords, categories and settings come back; later writes still verify; restore with no existing vault; empty vault | Linux | All as expected |
| Backup page and restore dialog against fake WPF controls: messages for empty, wrong, short and mismatched passwords; master and separate backups; list and buttons; verify with wrong and right password; restore with a new master password; declining the confirmation leaves the vault alone; the shell is told to lock | Linux | All as expected |

Bugs caught before reaching you:

- **Restore refused every backup with a date setting in it.** PowerShell 7's `ConvertFrom-Json` turns ISO-date strings into DateTime objects, so the last-backup setting came back in a different text form, and the manifest check correctly said the contents didn't match. This would have happened on Windows too. It's fixed with `-DateKind String`, and the round-trip tests cover it.
- The backup list returned a nested array, so an empty folder looked like one backup. Fixed at the source.
- A logging callback that throws could make a successful restore look failed, and the vault wouldn't lock afterwards. All logging callbacks in the UI are now non-fatal, and the dialog records a completed restore before doing anything else.
- The constant-time comparison rule flagged the file-magic check. It now uses `FixedTimeEquals` instead of loosening the rule.

## Not yet run (needs Windows)

- `tests/Integration/Backup.Tests.ps1` (18 cases with real SQLite). It includes a **real process kill** in the middle of a restore: a child `pwsh` kills itself after writing the new vault and before the swap. The test then checks that the original vault is byte-identical and still unlocks.
- The XAML load test, now also covering the Backup page and the restore dialog.

## Gate checklist (run on Windows)

- [ ] `build\Build-Core.ps1`, then `src\Main.ps1 -SelfTest`: 13 OK lines (new: "Backup + restore"), `SELF-TEST PASSED`
- [ ] `build\Invoke-Tests.ps1`: 0 failed
- [ ] Backup page: back up with your master password (a wrong one is refused). The file appears in the list and the last-backup line updates.
- [ ] Back up with a separate password using Save as... to another folder or a USB drive
- [ ] Verify each backup. A wrong password is refused.
- [ ] Add an entry, then restore the first backup. You're asked to confirm, the vault locks, and the login screen says it was restored. Unlock: the new entry is gone and `vault.pvdb.prev` exists.
- [ ] Login screen: "Restore from a backup..." with the separate-password backup and a new master password. Unlock with that new password.
- [ ] Open a `.pvbak` in Notepad and change one character, then restore it. It's refused and the vault is unchanged.
