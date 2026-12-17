// Secure Personal Password Vault - security core.
// Local password health analysis: strength, exact reuse, likely reuse. Nothing leaves the PC.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace PasswordVault.Core
{
    public sealed class HealthInput
    {
        public HealthInput(byte[] id, int formatVersion, EncryptedBlob secretBlob)
        {
            Id = id; FormatVersion = formatVersion; SecretBlob = secretBlob;
        }
        public byte[] Id { get; }
        public int FormatVersion { get; }
        public EncryptedBlob SecretBlob { get; }
    }

    /// <summary>Per-credential findings. Contains no password material, only numbers and group IDs.</summary>
    public sealed class HealthResult
    {
        public byte[] Id { get; internal set; }
        public bool Damaged { get; internal set; }
        public bool HasPassword { get; internal set; }
        public int Length { get; internal set; }
        public double EstimatedBits { get; internal set; }
        public bool Weak { get; internal set; }

        /// <summary>Same group number = exactly the same password. 0 = not shared.</summary>
        public int DuplicateGroup { get; internal set; }

        /// <summary>Same group number = same password once case, digits and symbols at the ends are ignored. 0 = none.</summary>
        public int SimilarGroup { get; internal set; }
    }

    public sealed partial class VaultSession
    {
        public const int WeakBelowBits = 50;
        public const int WeakBelowLength = 10;

        /// <summary>
        /// Decrypts each secret in turn and compares passwords through HMAC-SHA256 fingerprints
        /// under a random key used only for this call, so equal passwords are found without
        /// keeping any of them. Each password is wiped as soon as it's been measured.
        /// </summary>
        public HealthResult[] AnalyzePasswords(IEnumerable<HealthInput> items)
        {
            ThrowIfLocked();
            var results = new List<HealthResult>();
            var exact = new Dictionary<string, List<HealthResult>>(StringComparer.Ordinal);
            var similar = new Dictionary<string, List<HealthResult>>(StringComparer.Ordinal);
            var exactOf = new Dictionary<HealthResult, string>();

            byte[] key = VaultCrypto.RandomBytes(32);
            using var hmac = new HMACSHA256(key);
            try
            {
                foreach (var item in items ?? Enumerable.Empty<HealthInput>())
                {
                    var r = new HealthResult { Id = item.Id };
                    results.Add(r);
                    CredentialSecret secret = null;
                    try { secret = DecryptSecret(item.Id, item.FormatVersion, item.SecretBlob); }
                    catch (TamperedDataException) { r.Damaged = true; continue; }

                    try
                    {
                        if (!secret.HasPassword) continue;
                        r.HasPassword = true;
                        Measure(secret.Password, hmac, r, out string exactFp, out string similarFp);
                        Add(exact, exactFp, r);
                        exactOf[r] = exactFp;
                        if (similarFp != null) Add(similar, similarFp, r);
                    }
                    finally { secret.Dispose(); }
                }
            }
            finally { CryptographicOperations.ZeroMemory(key); }

            int g = 0;
            foreach (var list in exact.Values.Where(l => l.Count > 1)) { g++; foreach (var r in list) r.DuplicateGroup = g; }
            g = 0;
            foreach (var list in similar.Values.Where(l => l.Count > 1))
            {
                // Only "similar" if they aren't all simply the same password (that's a duplicate).
                if (list.Select(r => exactOf[r]).Distinct().Count() < 2) continue;
                g++;
                foreach (var r in list) r.SimilarGroup = g;
            }
            return results.ToArray();
        }

        private static void Add(Dictionary<string, List<HealthResult>> map, string key, HealthResult r)
        {
            if (!map.TryGetValue(key, out var list)) map[key] = list = new List<HealthResult>();
            list.Add(r);
        }

        private static void Measure(SecureString password, HMACSHA256 hmac, HealthResult r, out string exactFp, out string similarFp)
        {
            IntPtr p = IntPtr.Zero;
            char[] chars = null;
            byte[] bytes = null;
            char[] core = null;
            try
            {
                int n = password.Length;
                chars = GC.AllocateArray<char>(n, pinned: true);
                p = Marshal.SecureStringToGlobalAllocUnicode(password);
                Marshal.Copy(p, chars, 0, n);

                var strength = PasswordPolicy.EvaluateChars(chars);
                r.Length = strength.Length;
                r.EstimatedBits = strength.EstimatedBits;
                r.Weak = strength.Length < WeakBelowLength || strength.EstimatedBits < WeakBelowBits;

                bytes = GC.AllocateArray<byte>(Encoding.UTF8.GetByteCount(chars), pinned: true);
                Encoding.UTF8.GetBytes(chars, 0, n, bytes, 0);
                exactFp = Convert.ToHexString(hmac.ComputeHash(bytes));
                CryptographicOperations.ZeroMemory(bytes);

                // "Likely reused": lower-case, with digits and symbols trimmed from both ends
                // (Summer2023! and summer2024? both become "summer"). Only if 5+ chars remain.
                int start = 0, end = n - 1;
                while (start <= end && !char.IsLetter(chars[start])) start++;
                while (end >= start && !char.IsLetter(chars[end])) end--;
                int len = end - start + 1;
                similarFp = null;
                if (len >= 5)
                {
                    core = GC.AllocateArray<char>(len, pinned: true);
                    for (int i = 0; i < len; i++) core[i] = char.ToLowerInvariant(chars[start + i]);
                    bytes = GC.AllocateArray<byte>(Encoding.UTF8.GetByteCount(core), pinned: true);
                    Encoding.UTF8.GetBytes(core, 0, len, bytes, 0);
                    similarFp = Convert.ToHexString(hmac.ComputeHash(bytes));
                }
            }
            finally
            {
                if (chars != null) Array.Clear(chars);
                if (core != null) Array.Clear(core);
                if (bytes != null) CryptographicOperations.ZeroMemory(bytes);
                if (p != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(p);
            }
        }
    }
}
