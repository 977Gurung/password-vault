// Password Vault release host - integrity check of the application files.
//
// Build.ps1 writes app-manifest.json (SHA-256 of every shipped file) and embeds the SHA-256 of
// that manifest in this EXE as assembly metadata. The EXE is Authenticode-signed, so the
// expected hash can't be swapped without breaking the signature. At every start:
//   1. the manifest must hash to the embedded value;
//   2. every "code" file it lists must exist and match;
//   3. no unlisted script or library may sit in the code folders (a planted module).
// This holds for unsigned builds too: signing adds publisher trust, the manifest adds integrity.

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace PasswordVault.Host
{
    public sealed class HostException : Exception
    {
        public HostException(int exitCode, string message) : base(message) { ExitCode = exitCode; }
        public int ExitCode { get; }
    }

    public static class AppIntegrity
    {
        public const string ManifestName = "app-manifest.json";

        /// <summary>
        /// On-disk folders whose files are code or native libraries: they must all be listed and
        /// unchanged. The scripts under src\ do not ship on disk - they are sealed inside the EXE
        /// (CodeSeal) - so src is not here.
        /// </summary>
        public static readonly string[] CodeFolders = { "bin", "lib", "config" };

        private static readonly HashSet<string> CodeExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".ps1", ".psm1", ".psd1", ".ps1xml", ".dll", ".so", ".dylib", ".exe", ".xaml", ".json", ".sql", ".cs", ".ico"
        };

        /// <summary>
        /// Verifies the application files under <paramref name="root"/>. Returns the number of
        /// files checked. Throws <see cref="HostException"/> on any problem.
        /// </summary>
        public static int Verify(string root, string expectedManifestSha256)
        {
            if (string.IsNullOrWhiteSpace(expectedManifestSha256))
                throw new HostException(2, "PV-HOST-002: This copy of Password Vault was not built correctly (no integrity record). Download or build it again.");

            string manifestPath = Path.Combine(root, ManifestName);
            if (!File.Exists(manifestPath))
                throw new HostException(3, "PV-HOST-003: Password Vault's files are incomplete (app-manifest.json is missing). Reinstall it.");

            byte[] manifestBytes = File.ReadAllBytes(manifestPath);
            if (!HashEquals(SHA256.HashData(manifestBytes), expectedManifestSha256))
                throw new HostException(3, "PV-HOST-003: Password Vault's files have been changed since it was built. Reinstall it from a trusted copy.");

            var listed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int checkedCount = 0;
            using (var doc = JsonDocument.Parse(manifestBytes))
            {
                if (!doc.RootElement.TryGetProperty("files", out var files) || files.ValueKind != JsonValueKind.Array)
                    throw new HostException(3, "PV-HOST-003: Password Vault's integrity record is unreadable. Reinstall it.");

                foreach (var f in files.EnumerateArray())
                {
                    string rel = f.GetProperty("path").GetString() ?? string.Empty;
                    string sha = f.GetProperty("sha256").GetString() ?? string.Empty;
                    string full = ResolveInside(root, rel);
                    listed.Add(Normalize(rel));
                    if (!IsCode(rel)) continue;
                    if (!File.Exists(full))
                        throw new HostException(3, $"PV-HOST-003: A Password Vault file is missing ({rel}). Reinstall it.");
                    if (!HashEquals(SHA256.HashData(File.ReadAllBytes(full)), sha))
                        throw new HostException(3, $"PV-HOST-003: A Password Vault file has been changed ({rel}). Reinstall it from a trusted copy.");
                    checkedCount++;
                }
            }

            foreach (string folder in CodeFolders)
            {
                string dir = Path.Combine(root, folder);
                if (!Directory.Exists(dir)) continue;
                foreach (string file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
                {
                    string rel = Normalize(Path.GetRelativePath(root, file));
                    if (CodeExtensions.Contains(Path.GetExtension(file)) && !listed.Contains(rel))
                        throw new HostException(3, $"PV-HOST-003: An unexpected file was found in Password Vault's folder ({rel}). Reinstall it from a trusted copy.");
                }
            }
            return checkedCount;
        }

        public static bool IsCode(string relativePath)
        {
            string first = Normalize(relativePath).Split('/')[0];
            foreach (string folder in CodeFolders)
                if (string.Equals(first, folder, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static string Normalize(string relativePath) => relativePath.Replace('\\', '/').TrimStart('/');

        private static string ResolveInside(string root, string relativePath)
        {
            string baseFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            string full = Path.GetFullPath(Path.Combine(root, Normalize(relativePath)));
            if (!full.StartsWith(baseFull, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                throw new HostException(3, "PV-HOST-003: Password Vault's integrity record is invalid. Reinstall it.");
            return full;
        }

        private static bool HashEquals(byte[] actual, string expectedHex)
        {
            byte[] expected;
            try { expected = Convert.FromHexString(expectedHex.Trim()); }
            catch (FormatException) { return false; }
            return expected.Length == actual.Length && CryptographicOperations.FixedTimeEquals(actual, expected);
        }
    }
}
