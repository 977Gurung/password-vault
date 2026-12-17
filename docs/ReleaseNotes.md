# Password Vault release notes

## 1.0.0-rc.1 (release candidate) · 2026-12-10

The first complete version: every feature in the specification, packaged as a Windows app that needs nothing else installed. It becomes 1.0.0 once the Windows test suite and the clean-PC release check pass (see `docs/Phase8-Report.md`).

### What you get

- **An encrypted vault on your PC.** AES-256-GCM. The key is derived from your master password with Argon2id, tuned to your PC. No cloud, no account, no telemetry, no network connections.
- **All 12 credential types** (websites, email, Windows and Active Directory accounts, VPN, databases, network devices, cloud services, applications, secure notes, API keys, custom), with custom and protected fields, tags, favourites and categories.
- **Fast search** across titles, usernames, websites, categories, tags and descriptions (a few milliseconds at 10,000 entries).
- **Password generator:** passwords of 8 to 128 characters and passphrases of 4 to 12 words, unbiased, with strength shown.
- **Protection while you work:** auto-lock (idle, Windows lock, sleep, minimise), the clipboard cleared after 30 seconds and kept out of Win+V history and cloud sync, optional hiding from screenshots, a progressive delay after wrong master passwords.
- **Password health:** weak, reused, similar, old and incomplete entries, checked locally.
- **Encrypted backups:** verify and restore, including from the unlock screen. Damaged backups are refused before anything changes, and the previous vault is kept.
- **Dashboard** with your vault's security status, themed dialogs, light and dark themes, keyboard shortcuts (F1).
- **Windows app:** `PasswordVault.exe`, self-contained (no PowerShell 7 or .NET needed), with a per-user installer (no admin rights) or a portable ZIP.

### Security of the program itself

- The EXE checks every program file against an integrity record built into it, and refuses to start if anything was changed or added.
- The PowerShell scripts are sealed (AES-256-GCM) inside the signed EXE and unpacked to an owner-only temp folder at run time, so none ship as files on disk. (This is obfuscation, not secrecy, and replaces per-file script signing.)
- PowerShell's telemetry and online update check are turned off before any PowerShell code runs.
- DLLs load only from the app folder and System32.

### Known limitations

- A password you reveal or edit is briefly an ordinary string in memory (WPF's password box needs one).
- Anything on the clipboard can be read by other programs until it's cleared.
- Malware running under your Windows account can read what you can. No local password manager can prevent that.
- No automatic or scheduled backups yet, and old backups aren't pruned.
- The backup folder you pick isn't remembered between sessions.
- The download is large (about 200 MB unpacked) because it includes .NET, WPF and PowerShell.

See `docs/SecurityAssessment.md` for the full assessment.
