# Third-party components

Phase 1 runtime dependencies are restored from nuget.org by `build/Restore-Dependencies.ps1`. They are not stored in this repository. Exact versions and SHA-512 hashes are in `dependencies.lock.json` after the first restore.

| Component | Used for | License |
| --- | --- | --- |
| PowerShell 7.6 | Runtime | MIT |
| .NET 10 / WPF | Runtime, UI | MIT |
| Microsoft.Data.Sqlite (+ .Core) | SQLite ADO.NET provider | MIT |
| SQLitePCLRaw (core, provider.e_sqlite3, bundle_e_sqlite3, lib.e_sqlite3) | Native SQLite binding and engine | Apache-2.0 |
| SQLite | Database engine (inside e_sqlite3) | Public domain |
| libsodium (NuGet package `libsodium`) | Argon2id key derivation, called directly (no wrapper library) | ISC |
| BIP-39 English word list (2,048 words, from `trezor/python-mnemonic`) | Passphrase generator; embedded in `csharp/PasswordVault.Core/Wordlist.cs` | MIT |
| Pester 5 | Tests only, not shipped | Apache-2.0 |

## BIP-39 English word list

Copyright (c) 2013-2016 Pavol Rusnak

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
