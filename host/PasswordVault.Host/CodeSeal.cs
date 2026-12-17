// Password Vault release host - sealed script package.
//
// The user's PowerShell scripts (everything under src\: .ps1, .psm1, .xaml, .sql, the icon) are
// packed into one AES-256-GCM blob and embedded in the EXE as the "PasswordVault.sealed"
// resource. The key is embedded in the EXE too. This stops casual reading or editing of the
// scripts: the install folder holds no PowerShell files, and the blob is ciphertext. It is NOT
// secrecy against a determined attacker - the key ships in the EXE, and the scripts are decrypted
// to a temporary folder while the app runs. It changes nothing about how the vault itself is
// protected.
//
// Integrity: AES-GCM authenticates the blob, so any change to the embedded resource makes
// unsealing fail. The EXE is Authenticode-signed, so the blob and key can't be swapped without
// breaking the signature.
//
// Plaintext layout (little-endian): u32 fileCount, then per file:
//   u16 pathLen, path (UTF-8, '/'-separated), u32 dataLen, data.

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PasswordVault.Host
{
    public static class CodeSeal
    {
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("PVSEAL1\n");  // 8 bytes, also the AES-GCM AAD
        private const int KeySize = 32;
        private const int NonceSize = 12;
        private const int TagSize = 16;

        /// <summary>Packs and encrypts a set of relative-path -> bytes entries. Returns magic|nonce|tag|ciphertext.</summary>
        public static byte[] Seal(IReadOnlyDictionary<string, byte[]> files, byte[] key)
        {
            if (files == null) throw new ArgumentNullException(nameof(files));
            if (key == null || key.Length != KeySize) throw new ArgumentException("Key must be 32 bytes.", nameof(key));

            using var plain = new MemoryStream();
            using (var w = new BinaryWriter(plain, Encoding.UTF8, true))
            {
                w.Write(files.Count);
                foreach (var kv in files)
                {
                    byte[] path = Encoding.UTF8.GetBytes(kv.Key.Replace('\\', '/'));
                    if (path.Length > ushort.MaxValue) throw new ArgumentException("Path too long: " + kv.Key);
                    w.Write((ushort)path.Length);
                    w.Write(path);
                    w.Write(kv.Value.Length);
                    w.Write(kv.Value);
                }
            }
            byte[] plaintext = plain.ToArray();
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
            byte[] cipher = new byte[plaintext.Length];
            byte[] tag = new byte[TagSize];
            using (var gcm = new AesGcm(key, TagSize))
                gcm.Encrypt(nonce, plaintext, cipher, tag, Magic);

            using var outStream = new MemoryStream();
            outStream.Write(Magic, 0, Magic.Length);
            outStream.Write(nonce, 0, NonceSize);
            outStream.Write(tag, 0, TagSize);
            outStream.Write(cipher, 0, cipher.Length);
            return outStream.ToArray();
        }

        /// <summary>Authenticates and unpacks a sealed blob. Throws HostException on tampering or a wrong key.</summary>
        public static Dictionary<string, byte[]> Unseal(byte[] blob, byte[] key)
        {
            if (blob == null || key == null || key.Length != KeySize)
                throw new HostException(5, "PV-HOST-005: Password Vault's program package is invalid. Reinstall it.");
            int header = Magic.Length + NonceSize + TagSize;
            if (blob.Length < header || !blob.AsSpan(0, Magic.Length).SequenceEqual(Magic))
                throw new HostException(5, "PV-HOST-005: Password Vault's program package is invalid. Reinstall it.");

            byte[] nonce = blob[Magic.Length..(Magic.Length + NonceSize)];
            byte[] tag = blob[(Magic.Length + NonceSize)..header];
            byte[] cipher = blob[header..];
            byte[] plaintext = new byte[cipher.Length];
            try
            {
                using var gcm = new AesGcm(key, TagSize);
                gcm.Decrypt(nonce, cipher, tag, plaintext, Magic);
            }
            catch (CryptographicException)
            {
                throw new HostException(3, "PV-HOST-003: Password Vault's program files have been changed since it was built. Reinstall it from a trusted copy.");
            }

            var result = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
            using var r = new BinaryReader(new MemoryStream(plaintext), Encoding.UTF8);
            int count = r.ReadInt32();
            for (int i = 0; i < count; i++)
            {
                int pathLen = r.ReadUInt16();
                string path = Encoding.UTF8.GetString(r.ReadBytes(pathLen));
                int dataLen = r.ReadInt32();
                result[path] = r.ReadBytes(dataLen);
            }
            return result;
        }

        /// <summary>
        /// Unseals into a fresh, owner-only temporary folder and returns its path. The caller runs
        /// src\Main.ps1 from there and deletes it afterwards with <see cref="CleanUp"/>.
        /// </summary>
        public static string UnsealToTemp(byte[] blob, byte[] key)
        {
            CleanStale();
            string dir = Path.Combine(TempRoot(), "s" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            RestrictToOwner(dir);

            foreach (var kv in Unseal(blob, key))
            {
                string full = SafeCombine(dir, kv.Key);
                Directory.CreateDirectory(Path.GetDirectoryName(full));
                File.WriteAllBytes(full, kv.Value);
            }
            return dir;
        }

        public static void CleanUp(string dir)
        {
            try { if (dir != null && Directory.Exists(dir) && IsUnderTempRoot(dir)) Directory.Delete(dir, true); }
            catch { /* best effort: a locked file is removed by CleanStale on the next run */ }
        }

        private static string TempRoot() => Path.Combine(Path.GetTempPath(), "PasswordVault", "run");

        private static bool IsUnderTempRoot(string dir)
        {
            string root = Path.GetFullPath(TempRoot());
            return Path.GetFullPath(dir).StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }

        private static void CleanStale()
        {
            try
            {
                string root = TempRoot();
                if (!Directory.Exists(root)) return;
                foreach (string d in Directory.EnumerateDirectories(root))
                {
                    try { Directory.Delete(d, true); } catch { /* still in use by another instance */ }
                }
            }
            catch { }
        }

        private static string SafeCombine(string root, string relative)
        {
            string baseFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            string full = Path.GetFullPath(Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar)));
            if (!full.StartsWith(baseFull, StringComparison.OrdinalIgnoreCase))
                throw new HostException(5, "PV-HOST-005: Password Vault's program package is invalid. Reinstall it.");
            return full;
        }

        private static void RestrictToOwner(string dir)
        {
            if (!OperatingSystem.IsWindows()) return;
            try
            {
                var info = new DirectoryInfo(dir);
                var sec = new System.Security.AccessControl.DirectorySecurity();
                var me = System.Security.Principal.WindowsIdentity.GetCurrent().User;
                sec.SetOwner(me);
                sec.SetAccessRuleProtection(true, false);   // no inherited permissions
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    me,
                    System.Security.AccessControl.FileSystemRights.FullControl,
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                    System.Security.AccessControl.PropagationFlags.None,
                    System.Security.AccessControl.AccessControlType.Allow));
                info.SetAccessControl(sec);
            }
            catch { /* best effort: the folder is still per-user under TempPath */ }
        }
    }
}
