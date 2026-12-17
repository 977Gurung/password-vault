# Phase 8 report: EXE packaging

Version `1.0.0-rc.1` · 2026-12-10

Phase 8 delivers the release EXE and everything around it. Spec section 10 and the design's packaging plan are both covered. The EXE itself can only be built on Windows with the .NET 10 SDK and nuget.org, neither of which is reachable here. So the host's logic was compiled and run here with PowerShell's own compiler, and the final build and clean-PC check are steps for you (below).

## Spec section 10, item by item

| Requirement | How |
| --- | --- |
| Runs directly through PowerShell 7 during development | Unchanged: `Run-Dev.cmd` / `pwsh -STA -File src\Main.ps1` |
| Packaging is a separate build operation | `build\Build.ps1`. Development never needs it. |
| Dedicated build script | `build\Build.ps1`, with the testable parts in `build\ReleaseTools.psm1` |
| Bundle application resources | `src`, `bin`, `lib\<rid>`, `config`, icon, documents, installer |
| Include .NET dependencies; avoid external runtime dependencies | Self-contained publish: .NET 10, WPF and the PowerShell 7.6 SDK are inside. No PowerShell 7 or .NET on the target. SQLite and libsodium ship in `lib\<rid>`. |
| Application version information | From `$script:AppVersion` in `src\Main.ps1` (one source) to the EXE's file and product version. The About dialog shows the same. |
| Application icon | `assets\icon\PasswordVault.ico` is built into the EXE, the shortcuts and Settings > Apps |
| Authenticode signing | `-CertificateThumbprint`: signs every `.ps1`, `.psm1`, `.psd1`, the security core and the EXE, with SHA-256 and an RFC 3161 timestamp. Signed builds enforce `AllSigned`. `New-CodeSigningCertificate.ps1` makes a personal certificate. |
| Clean deployment directory | `out\release\PasswordVault-<version>-<rid>\`, rebuilt from scratch each time, with `SHA256SUMS.txt` |
| Portable option | `…-portable.zip`: includes `portable.flag`, data kept in `.\data` |
| Per-user installation | `Install-PasswordVault.ps1`: `%LOCALAPPDATA%\Programs\PasswordVault`, Start menu shortcut, Settings > Apps entry, no admin rights, Windows PowerShell 5.1 |
| Don't assume PS2EXE is secure | PS2EXE isn't used (design D2): it can't run PowerShell 7 or `AesGcm` |
| Test the packaged EXE independently | `build\Test-Release.ps1` on a clean PC or VM, under Windows PowerShell 5.1 |
| Never embed secrets in the EXE | It holds only a public SHA-256 and a flag. A test scans the host source for secrets. |

## How the EXE starts

1. Sets `POWERSHELL_TELEMETRY_OPTOUT` and `POWERSHELL_UPDATECHECK=Off`. No PowerShell type has loaded yet: all of them are kept out of `Program.cs`, and a test checks that.
2. Restricts DLL loading to its own folder and System32.
3. Checks `app-manifest.json` against the SHA-256 built into the EXE. Then every file in `src`, `bin`, `lib` and `config` must match, and no unlisted script or library may be there. Otherwise it stops with PV-HOST-003, so a planted module can't run. Documents and user data may change freely.
4. Runs `src\Main.ps1` in an embedded PowerShell 7.6 runspace on its own STA thread (WPF needs that). The policy is `AllSigned` for signed builds and `Bypass` for unsigned ones, which still pass step 3.
5. Exit codes: 0 OK, 1 bad option or app failure, 2 no integrity record, 3 integrity failure, 4 unsigned script under `AllSigned`, 10 unexpected start-up failure.

A bug caught before it reached you: signing the security core changes its bytes, but the app checks the core against `bin\manifest.json` at start-up. A signed build would have refused its own core. `Build.ps1` now refreshes that manifest after signing.

## Verification so far

| Check | Where | Result |
| --- | --- | --- |
| Host C# compiles against PowerShell's `System.Management.Automation` | Linux | OK |
| Host run on a staged copy: genuine files start `Main.ps1 -SelfTest` in the embedded runspace, collect its output and pass its exit code through. Missing or wrong hash, edited module, planted module and bad option are refused with the right code. Extra documents are allowed. | Linux | All as expected (the self-test itself stops at SQLite, which only Windows has here) |
| `tests/Release/Release.Tests.ps1` (24): version source, staging includes and excludes, manifest roles, host integrity (genuine, no hash, wrong hash, changed module, config or library, missing file, planted script or library, path escape, extra documents and data allowed), options, host source rules (telemetry first, DLL hardening first, no PowerShell types in `Program.cs`, no secrets, self-contained, asInvoker, PerMonitorV2), PowerShell 5.1 compatibility of the installer, uninstaller and release check (with a negative control), checksum list | Linux | 24 passed |
| All unit, security, static and release tests | Linux, strict mode | 671 passed, 0 failed, 2 skipped (Windows-only) |

## Windows test run (your PC, Pester 6.3)

**806 of 807 passed.** Every new release test passed: integrity manifest and host check (9), options (2), host source rules (5), PowerShell 5.1 compatibility (4), staging, checksum list, version, icon, website links, About. Two items were test problems, both fixed:

- **Cleanup error in `Release.Tests.ps1`:** Windows locks a loaded DLL, so Pester couldn't delete the test-compiled host from its temp drive. The host is now compiled in memory.
- **Clipboard test:** text copied by hand during the run (`build\New-CodeSigningCertificate.ps1`) replaced the test's own "someone else's copy". The app correctly left it alone. The test now checks only what matters: the clipboard still holds someone else's text and not the vault's value.

## First build attempt

`dotnet restore` failed with NU1100 for every package, even .NET's own runtime packs. NuGet had no package source configured on that PC, which is common on corporate machines and some fresh SDK installs. Fix: a `nuget.config` in the project folder names nuget.org as the only source (`<clear/>` plus source mapping), and `Build.ps1` passes it explicitly. The build no longer depends on the PC's NuGet settings, and no other feed can supply a package. Regression test added. The error message now says what to check when nuget.org can't be reached.

Second attempt: restore, publish and signing succeeded. The build then stopped in the assembly step on a strict-mode `.Count` of an empty checksum result (all files matched). Fixed. That whole step, the real code from `Build.ps1`, now runs end to end here against a stand-in publish folder.

Third attempt: the build completed, but `PasswordVault.exe` showed "PV-HOST-010 … (CmdletInvocationException)" on start. Two changes:
- The host now builds its PowerShell session with `InitialSessionState.CreateDefault()`, which loads the built-in commands straight from the bundled assemblies. `CreateDefault2()` finds them later through PowerShell's module folders, which a packaged app may lack. This is the likely cause.
- Start-up failures now show the real exception chain, script file, line and command (no vault is open at that point, so nothing secret).

`Build.ps1` now runs the packaged EXE's `--self-test` before zipping and stops if it fails, so a broken EXE can't leave the build.

**Confirmed on Windows (2026-12-10):** with `CreateDefault()` the packaged EXE starts and passes its self-test. PV-HOST-010 is fixed.

## Scripts sealed inside the EXE (added after the first build)

At the user's request, the PowerShell scripts no longer ship as files. Everything under `src\` (the `.ps1`, `.psm1`, XAML, SQL and the icon) is packed into one AES-256-GCM blob (`CodeSeal.cs`), embedded in `PasswordVault.exe`, and the key is embedded in the EXE too. At each start the host decrypts the blob and unpacks it to an owner-only temporary folder, runs `Main.ps1` from there with the install folder as the app root (so `bin\`, `lib\`, `config\` and the data folder resolve normally, via `PV_APP_ROOT`), and deletes the folder on exit.

Result: the install folder holds the EXE, the .NET runtime, `bin\`, `lib\`, `config\` and the docs - no PowerShell files to open or run by hand. A tampered blob or wrong key fails to decrypt (PV-HOST-003); the on-disk binaries and config are still checked against the embedded manifest.

Honest limits, as agreed with the user: the key is in the EXE and the scripts are decrypted to temp while running, so this is obfuscation, not secrecy. It also replaces per-file script signing - the integrity guarantee is now the signed EXE plus the authenticated seal. On a machine that enforces AllSigned or WDAC for scripts, the unsigned unpacked scripts are refused (PV-HOST-004).

The only change to the vault code was one line in `Main.ps1` (honour `PV_APP_ROOT`); dev runs from `pwsh` are unchanged. Verified here: a byte-exact seal/unseal round-trip (PowerShell seals, the C# host reads it), tamper and wrong-key rejection, the sealed host unpacking and running to the same point as before, the install-shaped folder having no scripts, and on-disk tamper/planted-file refusal. 684 unit/security/release tests pass. The full packaged run (sealing, publish, EXE start) is for your Windows build.

## Your steps on Windows

1. **Tests:** `build\Invoke-Tests.ps1` should pass everything (now including `tests\Release`).
2. **.NET 10 SDK, once:** `winget install Microsoft.DotNet.SDK.10`
3. **Signing certificate (optional, recommended), once:** `pwsh -NoProfile -File .\build\New-CodeSigningCertificate.ps1`. Windows asks you to confirm adding it to Trusted Root.
4. **Build:** `pwsh -NoProfile -File .\build\Build.ps1 -CertificateThumbprint <thumbprint>`. The first build needs nuget.org and writes `host\PasswordVault.Host\packages.lock.json`; keep it. Expect about 200 MB unpacked.
5. **Try it:** run `out\release\PasswordVault-1.0.0-rc.1-win-x64\PasswordVault.exe`. Check the taskbar icon and the About version, and that there's no "Development build" badge.
6. **Clean VM (ideally Windows 10 and Windows 11, without PowerShell 7 or .NET):** copy the two ZIPs, `SHA256SUMS.txt` and `Test-Release.ps1`, then run:
   ```
   powershell -ExecutionPolicy Bypass -File .\Test-Release.ps1 -Release .\PasswordVault-1.0.0-rc.1-win-x64.zip -IncludeInstall
   powershell -ExecutionPolicy Bypass -File .\Test-Release.ps1 -Release .\PasswordVault-1.0.0-rc.1-win-x64-portable.zip
   ```
   For a signed build, first import `out\PasswordVault-CodeSigning.cer` on the VM into Current User › Trusted Root and Trusted Publishers. Without it, the EXE correctly refuses with PV-HOST-004, which is itself a useful check.
7. Send me `TestRelease-report.txt` and anything that failed. When all pass, the version becomes `1.0.0`.

## Things to watch in the first real build

- The exact `Microsoft.PowerShell.SDK` 7.6 version resolved (floating `7.6.*`, then pinned by the lock file).
- That libsodium and SQLite load on a clean VM with no Visual C++ runtime installed. The self-test in `Test-Release.ps1` shows this directly.
- Antivirus heuristics sometimes flag new, unsigned EXEs that host PowerShell. Signing helps; a publicly trusted certificate helps more.
