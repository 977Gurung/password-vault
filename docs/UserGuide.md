# Password Vault: user guide

Version 1.0 · © 2026 Yubaraj Gurung

Password Vault keeps your passwords in one encrypted file on your own PC. Nothing is sent anywhere: no cloud, no account, no telemetry.

## The one rule

**Your master password cannot be recovered.** There is no reset and no backdoor. If you forget it, the only way back is a backup whose password you still know. Write the master password down and keep it somewhere safe, away from the PC. Make a backup now and then, and keep a copy off this PC (for example on a USB drive).

## Install

You need Windows 10 (22H2) or Windows 11. Nothing else: Password Vault brings everything it needs.

**Installed (recommended).**
1. Extract `PasswordVault-<version>-win-x64.zip`.
2. In the extracted folder, right-click `Install-PasswordVault.ps1` and choose **Run with PowerShell**. Or run: `powershell -ExecutionPolicy Bypass -File .\Install-PasswordVault.ps1`. Add `-DesktopShortcut` for a Desktop icon too.
3. Start **Password Vault** from the Start menu.

It installs for your account only, in `%LOCALAPPDATA%\Programs\PasswordVault`, and needs no administrator rights. To upgrade, install the new version the same way: your vault is kept.

**Portable.** Extract `PasswordVault-<version>-win-x64-portable.zip` anywhere (for example a USB drive) and run `PasswordVault.exe`. The vault, settings and logs are kept in the `data` folder next to it.

If Windows SmartScreen says it "protected your PC", the copy isn't signed with a publicly trusted certificate. Choose **More info › Run anyway** only if you know where your copy came from.

## First start

Choose a master password of at least 12 characters. Several unrelated words work well ("lantern otter receipt marble"). The strength bar shows how predictable it is. Creating the vault takes a second or two: Password Vault measures your PC to make guessing as slow as possible.

## Everyday use

| To | Do this |
| --- | --- |
| Add a credential | **Ctrl+N**, or Dashboard › New credential. Pick the type (website, email, VPN, database, API key…), fill in what you need, **Save**. |
| Find one | Type in the search box (**Ctrl+F**). It searches titles, usernames, websites, categories, tags and descriptions, never passwords. |
| Copy a password | Select the entry, **Ctrl+C** (or **Copy password**). The clipboard is cleared after 30 seconds. **Ctrl+B** copies the username. |
| Open the website | Click the website link in the details. Only `http` and `https` addresses open. |
| See a password | Click the eye icon. It hides itself again after 15 seconds. |
| Generate a password | **Ctrl+G** in the editor, or the Password Generator page for more options and passphrases. |
| Edit, duplicate, delete | **Enter**, **Ctrl+D**, **Del**. Deleting asks first and can't be undone except from a backup. |
| Lock | **Ctrl+L** or the Lock button. Password Vault also locks after 5 minutes without use, when Windows locks or sleeps, and (if you choose) when minimised. |
| All shortcuts | **F1** |

Organise entries with **categories** (10 to start with; add your own on the Categories page) and **favourites** (the star).

## Keep it healthy

- **Dashboard:** the security status says when your last backup was, if anyone tried wrong master passwords since you last opened the vault, and how many passwords are weak or reused.
- **Password Health:** lists weak, reused and similar passwords, ones not changed for over a year, and entries missing a password, username or website. Double-click one to fix it. Everything is checked on your PC only.

## Backups

**Back up:** Backup & Restore › **Back up now**. By default a backup is protected by your master password. You can choose a separate backup password instead. **Save as…** lets you save straight to a USB drive. Backups are encrypted files ending in `.pvbak`. A backup always opens with the password it was made with, even after you change your master password.

**Check a backup:** select it and choose **Verify…**. Every entry is checked without changing anything.

**Restore:** Backup & Restore › **Restore…**, or **Restore from a backup…** on the unlock screen if you can't unlock. You choose the master password for the restored vault. Your current vault is kept as `vault.pvdb.prev` until the next restore. A damaged or tampered backup is refused before anything is changed.

## Settings

Settings let you change the auto-lock time, how long copied values stay on the clipboard (or turn copying off), lock on minimise, hiding the window from screenshots and screen sharing, the number of failed unlocks before the app closes, theme, start page, and the master password.

## Where your data is

| What | Installed | Portable |
| --- | --- | --- |
| Vault | `%LOCALAPPDATA%\PasswordVault\vault.pvdb` | `data\vault.pvdb` |
| Settings (appearance only) | `%LOCALAPPDATA%\PasswordVault\settings.json` | `data\settings.json` |
| Logs (no secrets, 7 days) | `%LOCALAPPDATA%\PasswordVault\logs\` | `data\logs\` |
| Backups | `%LOCALAPPDATA%\PasswordVault\backups\`, or wherever you save them | `data\backups\` |

## Uninstall

Settings › Apps › Password Vault › Uninstall. This removes the program but **not your vault**: delete `%LOCALAPPDATA%\PasswordVault` yourself only if you are sure you no longer need it.

## Good to know

- Anything on the clipboard can be read by other programs while it's there. Copied values are kept out of clipboard history (Win+V) and cloud sync, and cleared automatically.
- Password Vault protects your vault against anyone who gets the file or a backup without your master password. It cannot protect you from malware already running under your Windows account. Keep Windows and your antivirus up to date.
- If Password Vault says its files "have been changed" (PV-HOST-003), reinstall it from a copy you trust. Your vault is not affected.

## Messages

Problems are shown with a code like `PV-BAK-003`. The text says what to do. The log keeps the code but never any of your data.
