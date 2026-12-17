// Secure Personal Password Vault - security core.
// libsodium binding (Argon2id only) and start-up known-answer self-test.

using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace PasswordVault.Core
{
    /// <summary>
    /// Minimal binding to libsodium's crypto_pwhash (Argon2id v1.3). This only calls the
    /// audited library; no cryptography is implemented here. The library is loaded by full
    /// path, so DLL search order can't substitute another copy.
    /// </summary>
    internal static class NativeSodium
    {
        private const string Lib = "libsodium";
        internal const int AlgArgon2id13 = 2;
        internal const int SaltBytes = 16;

        private static IntPtr _handle;

        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sodium_init();

        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sodium_version_string();

        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
        private static extern int crypto_pwhash(
            byte[] output, ulong outputLength,
            byte[] password, ulong passwordLength,
            byte[] salt,
            ulong opsLimit, UIntPtr memLimit, int algorithm);

        internal static bool IsLoaded => _handle != IntPtr.Zero;

        internal static void Load(string fullPath)
        {
            if (_handle != IntPtr.Zero) return;
            if (string.IsNullOrEmpty(fullPath) || !System.IO.Path.IsPathFullyQualified(fullPath))
                throw new CryptoUnavailableException("PV-CRY-020: libsodium must be loaded by full path.");

            IntPtr handle;
            try { handle = NativeLibrary.Load(fullPath); }
            catch (Exception) { throw new CryptoUnavailableException("PV-CRY-021: libsodium could not be loaded."); }

            NativeLibrary.SetDllImportResolver(typeof(NativeSodium).Assembly,
                (name, assembly, searchPath) => name == Lib ? _handle : IntPtr.Zero);
            _handle = handle;

            if (sodium_init() < 0)
                throw new CryptoUnavailableException("PV-CRY-022: libsodium failed to initialise.");
        }

        internal static string Version => Marshal.PtrToStringAnsi(sodium_version_string());

        /// <summary>Argon2id with p = 1 (libsodium's only supported lane count).</summary>
        internal static void Argon2id(byte[] output, byte[] password, byte[] salt, int iterations, long memoryKiB)
        {
            if (!IsLoaded) throw new CryptoUnavailableException("PV-CRY-023: The crypto library is not initialised.");
            if (salt == null || salt.Length != SaltBytes) throw new ArgumentException("salt");
            if (password == null || password.Length == 0) throw new ArgumentException("password");

            int rc = crypto_pwhash(output, (ulong)output.Length, password, (ulong)password.Length, salt,
                (ulong)iterations, (UIntPtr)(ulong)(memoryKiB * 1024L), AlgArgon2id13);
            if (rc != 0)
            {
                CryptographicOperations.ZeroMemory(output);
                throw new CryptoUnavailableException("PV-CRY-024: Key derivation failed (not enough memory?).");
            }
        }
    }

    /// <summary>Public entry point: load native crypto and prove every primitive works.</summary>
    public static class CryptoRuntime
    {
        private static readonly object Gate = new object();
        private static bool _ready;

        public static bool IsInitialized => _ready;

        public static string LibsodiumVersion => NativeSodium.IsLoaded ? NativeSodium.Version : null;

        public static string CoreVersion =>
            typeof(CryptoRuntime).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

        /// <summary>
        /// Loads libsodium from <paramref name="libsodiumFullPath"/> and runs the known-answer
        /// self-test. Throws if anything fails. The vault must not be used in that case.
        /// </summary>
        public static void Initialize(string libsodiumFullPath)
        {
            lock (Gate)
            {
                if (_ready) return;
                if (!AesGcm.IsSupported)
                    throw new CryptoUnavailableException("PV-CRY-025: AES-GCM is not supported on this system.");
                NativeSodium.Load(libsodiumFullPath);

                foreach (var result in CryptoSelfTest.Run())
                {
                    if (!result.Passed)
                        throw new CryptoUnavailableException("PV-CRY-026: Cryptographic self-test failed: " + result.Name);
                }
                _ready = true;
            }
        }

        internal static void EnsureReady()
        {
            if (!_ready) throw new CryptoUnavailableException("PV-CRY-023: The crypto library is not initialised.");
        }
    }

    public sealed class SelfTestResult
    {
        internal SelfTestResult(string name, bool passed) { Name = name; Passed = passed; }
        public string Name { get; }
        public bool Passed { get; }
        public override string ToString() => Name + ": " + (Passed ? "pass" : "FAIL");
    }

    /// <summary>
    /// Known-answer tests run at every start, like a FIPS power-on self-test.
    /// The expected values were produced by implementations independent of the ones
    /// used here: the Argon2 reference implementation (argon2-cffi) and OpenSSL
    /// (pyca/cryptography), and they match the published vectors in RFC 5869 and the
    /// GCM specification (McGrew and Viega, test case 16).
    /// </summary>
    public static class CryptoSelfTest
    {
        private static byte[] Hex(string s) => Convert.FromHexString(s);

        public static SelfTestResult[] Run()
        {
            return new[]
            {
                Check("Argon2id KAT 1 (t=2, m=256 KiB)", () => Argon2Kat(
                    Encoding.UTF8.GetBytes("correct horse battery staple"), 2, 256,
                    "7989cae79eab72e4e4f4124a6acde0796b3cb91920807721145cf29a5a1daaa6")),
                Check("Argon2id KAT 2 (t=3, m=1 MiB, non-ASCII)", () => Argon2Kat(
                    Hex("50562d4b41542dc3a9e282ac"), 3, 1024,
                    "d16f4f2b4344cedff30a12236b89d4db1ff1b19d2c22c56507231811a468d4e5")),
                Check("AES-256-GCM KAT (GCM spec test case 16)", AesGcmKat),
                Check("AES-256-GCM rejects a modified tag", AesGcmRejectsTamper),
                Check("HKDF-SHA256 KAT (RFC 5869 test case 1)", HkdfKat),
            };
        }

        private static SelfTestResult Check(string name, Func<bool> test)
        {
            bool ok;
            try { ok = test(); } catch { ok = false; }
            return new SelfTestResult(name, ok);
        }

        private static bool Argon2Kat(byte[] password, int t, int mKiB, string expectedHex)
        {
            var salt = new byte[16];
            for (int i = 0; i < 16; i++) salt[i] = (byte)i;
            var output = new byte[32];
            NativeSodium.Argon2id(output, password, salt, t, mKiB);
            return CryptographicOperations.FixedTimeEquals(output, Hex(expectedHex));
        }

        private const string GcmKey = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
        private const string GcmIv = "cafebabefacedbaddecaf888";
        private const string GcmAad = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
        private const string GcmPlain = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
        private const string GcmCipher = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662";
        private const string GcmTag = "76fc6ece0f4e1768cddf8853bb2d551b";

        private static bool AesGcmKat()
        {
            var plain = Hex(GcmPlain);
            var cipher = new byte[plain.Length];
            var tag = new byte[16];
            using (var gcm = new AesGcm(Hex(GcmKey), 16))
                gcm.Encrypt(Hex(GcmIv), plain, cipher, tag, Hex(GcmAad));
            if (!CryptographicOperations.FixedTimeEquals(cipher, Hex(GcmCipher))) return false;
            if (!CryptographicOperations.FixedTimeEquals(tag, Hex(GcmTag))) return false;

            var back = new byte[plain.Length];
            using (var gcm = new AesGcm(Hex(GcmKey), 16))
                gcm.Decrypt(Hex(GcmIv), cipher, tag, back, Hex(GcmAad));
            return CryptographicOperations.FixedTimeEquals(back, plain);
        }

        private static bool AesGcmRejectsTamper()
        {
            var tag = Hex(GcmTag);
            tag[0] ^= 1;
            var back = new byte[Hex(GcmPlain).Length];
            try
            {
                using var gcm = new AesGcm(Hex(GcmKey), 16);
                gcm.Decrypt(Hex(GcmIv), Hex(GcmCipher), tag, back, Hex(GcmAad));
                return false;
            }
            catch (CryptographicException) { return true; }
        }

        private static bool HkdfKat()
        {
            var ikm = new byte[22];
            ikm.AsSpan().Fill(0x0b);
            var okm = new byte[42];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, okm, Hex("000102030405060708090a0b0c"), Hex("f0f1f2f3f4f5f6f7f8f9"));
            return CryptographicOperations.FixedTimeEquals(okm,
                Hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
        }
    }
}
