# Phase 6 report: UI refinement

Version `0.6.0-phase6` · 2026-12-10

The roadmap lists dashboard widgets, Light and Dark themes, keyboard shortcuts, validation messages, consistent dialogs, and a resize and DPI pass. All are in this build. The logic was exercised here against fake WPF controls and a file-backed vault. How it actually looks has to be checked on Windows (gate below).

## What was built

| Area | Delivered |
| --- | --- |
| Dashboard | `DashboardService.psm1` collects totals, the health summary, recent (by modified date) and favourite entries, the last backup time and settings. It turns them into plain-language status lines marked Ok, Warning or Danger. `DashboardPage` shows four clickable tiles (Credentials, Favourites, Categories, Need attention), the security status, quick actions (new credential, generate, back up, check health), and recent and favourite lists. Click or Enter opens the entry in All Credentials, clearing any search that would hide it. Arrow keys move through the lists without navigating. |
| Unlock history | Read from the vault's own security-event table: when the vault was last unlocked before this session, and how many failed attempts happened since. The count restarts at vault creation and after a restore. Failed attempts show as a warning. |
| Start page | The default is now Dashboard. If your `settings.json` already names a start page, that is kept (Settings › Page to open after unlocking). |
| Themed dialog | `Show-PVDialog` (in `Shell.psm1`, `DialogWindow.xaml`) follows the current theme. It has Info, Warning, Error, Question and Success kinds, and OK or Yes/No. Destructive confirmations use the action as the button label, a red button, and Cancel as the default. It replaces all ten Windows message boxes in the UI. Two stay in `Main.ps1` for failures before any UI has loaded. A static rule now fails the build if one appears anywhere else. |
| Keyboard | F1 and a sidebar Shortcuts button list every shortcut. Subtle, secondary and tile buttons now show a keyboard-focus outline. |
| Layout and DPI | The page host no longer sits inside a ScrollViewer. Before, a list inside it was measured with infinite height, so WPF created a row for every entry (no virtualisation). With 10,000 entries that would have made the main list slow and memory-hungry, which matters for Phase 7's performance targets. The Settings, Dashboard, Generator and Backup panels now scroll on their own. Minimum window size is 1024 × 640 (was 900 × 600). Every two-column page was resized to fit within it (was wider than the window at minimum size before). Layout rounding is on for the new dialog. |
| Themes | The light/dark key-parity test and the "every resource used is defined" test also cover the new styles (`Card`, `Button.Tile`, `Text.TileValue`, `Text.TileLabel`, `Text.CardTitle`, `List.Compact`). |
| Validation messages | Every form was checked: each validation problem is reported inline next to the form, in plain words. No form uses a pop-up for validation. Pop-ups are kept for confirmations and unexpected errors. |

## Verification so far

| Check | Where run | Result |
| --- | --- | --- |
| All unit, security and static tests, including the new `tests/Unit/Dashboard.Tests.ps1` (unlock-history counting and stopping rules, status lines for all good, missing or old backup, failed attempts, weak and reused, tampering and damage, clipboard off) and the new message-box rule | Linux, strict mode | 558 passed, 0 failed, 2 skipped (Windows-only) |
| Dashboard against a file-backed vault with two failed unlocks: empty vault, then three entries with one favourite, a weak password and a backup. Checked tiles, greeting, recent and favourite lists, status lines, tile and quick-action navigation, opening an entry, and that no password text appears anywhere | Linux | All as expected |
| Backup, restore, Settings, Generator, Health and vault pages re-run with the themed dialog: confirmations shown as destructive, a declined restore leaves the vault untouched, a confirmed restore locks | Linux | All as expected |

## Not yet run (needs Windows)

- The XAML load test now also loads the dashboard and the dialog.
- How everything looks: both themes, 100 % and 150 % display scaling, and the window at minimum size.

## Gate checklist (run on Windows)

- [ ] `build\Build-Core.ps1`, `src\Main.ps1 -SelfTest` (13 OK lines, `SELF-TEST PASSED`), `build\Invoke-Tests.ps1` (0 failed)
- [ ] Type a wrong master password twice, then unlock. The dashboard says "2 failed unlock attempts since the vault was last opened".
- [ ] Dashboard: the tiles, quick actions and recent list open the right pages and entry
- [ ] Delete a credential. The dialog is themed, the button says "Delete", and Enter cancels.
- [ ] F1 shows the shortcut list
- [ ] Switch to the light theme and visit every page and dialog
- [ ] Shrink the window to its minimum. Nothing is cut off, and tall panels scroll.
- [ ] Settings › Display › Scale 150 % (or a second monitor with different scaling). Text and icons are sharp, nothing overlaps.
