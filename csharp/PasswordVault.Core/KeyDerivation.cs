// Secure Personal Password Vault - security core.
// Password-based key derivation: parameters, validation, benchmark.

using System;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace PasswordVault.Core
{
    public enum KdfAlgorithm
    {
        Argon2id = 1,
        Pbkdf2Sha256 = 2,
    }

    /// <summary>
    /// Non-secret KDF settings stored in VaultMetadata. Every instance is validated against
    /// fixed floors, so a tampered or old header can't make unlocking cheaper (see also the
    /// AAD binding in VaultSession).
    /// </summary>
    public sealed class KdfParameters
    {
        public const int MinArgonMemoryKiB = 64 * 1024;          // 64 MiB
        public const int MaxArgonMemoryKiB = 4 * 1024 * 1024;    // 4 GiB
        public const int MinArgonIterations = 3;
        public const int MaxArgonIterations = 64;
        public const int MinPbkdf2Iterations = 600_000;
        public const int MaxPbkdf2Iterations = 50_000_000;
        public const int OutputLength = 32;

        private KdfParameters(KdfAlgorithm algorithm, int memoryKiB, int iterations)
        {
            Algorithm = algorithm;
            MemoryKiB = memoryKiB;
            Iterations = iterations;
        }

        public KdfAlgorithm Algorithm { get; }

        /// <summary>Argon2id memory in KiB (0 for PBKDF2).</summary>
        public int MemoryKiB { get; }

        /// <summary>Argon2id passes (t), or PBKDF2 iterations.</summary>
        public int Iterations { get; }

        public int Parallelism => 1;

        public static KdfParameters Argon2id(int memoryKiB, int iterations)
        {
            if (memoryKiB < MinArgonMemoryKiB || memoryKiB > MaxArgonMemoryKiB)
                throw new KdfParameterException("PV-CRY-030: Argon2id memory is outside the allowed range.");
            if (iterations < MinArgonIterations || iterations > MaxArgonIterations)
                throw new KdfParameterException("PV-CRY-031: Argon2id iterations are outside the allowed range.");
            return new KdfParameters(KdfAlgorithm.Argon2id, memoryKiB, iterations);
        }

        public static KdfParameters Pbkdf2Sha256(int iterations)
        {
            if (iterations < MinPbkdf2Iterations || iterations > MaxPbkdf2Iterations)
                throw new KdfParameterException("PV-CRY-032: PBKDF2 iterations are outside the allowed range.");
            return new KdfParameters(KdfAlgorithm.Pbkdf2Sha256, 0, iterations);
        }

        /// <summary>Canonical JSON. These exact bytes are also bound into the DEK-wrap AAD.</summary>
        public string ToJson()
        {
            return Algorithm == KdfAlgorithm.Argon2id
                ? string.Format(CultureInfo.InvariantCulture, "{{\"alg\":\"argon2id\",\"v\":19,\"m\":{0},\"t\":{1},\"p\":1}}", MemoryKiB, Iterations)
                : string.Format(CultureInfo.InvariantCulture, "{{\"alg\":\"pbkdf2-sha256\",\"iter\":{0}}}", Iterations);
        }

        public override string ToString() => ToJson();

        /// <summary>Parses and validates stored parameters. The algorithm must match the metadata column.</summary>
        public static KdfParameters FromJson(string json, KdfAlgorithm expected)
        {
            try
            {
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                string alg = root.GetProperty("alg").GetString();
                if (expected == KdfAlgorithm.Argon2id && alg == "argon2id")
                {
                    if (root.GetProperty("v").GetInt32() != 19 || root.GetProperty("p").GetInt32() != 1)
                        throw new KdfParameterException("PV-CRY-033: Unsupported Argon2id variant.");
                    return Argon2id(root.GetProperty("m").GetInt32(), root.GetProperty("t").GetInt32());
                }
                if (expected == KdfAlgorithm.Pbkdf2Sha256 && alg == "pbkdf2-sha256")
                    return Pbkdf2Sha256(root.GetProperty("iter").GetInt32());
            }
            catch (KdfParameterException) { throw; }
            catch (Exception) { /* fall through */ }
            throw new KdfParameterException("PV-CRY-034: The stored key-derivation parameters are invalid.");
        }

        /// <summary>Derives <see cref="OutputLength"/> bytes from the password into a new SecureBuffer.</summary>
        internal SecureBuffer Derive(SecureBuffer password, byte[] salt)
        {
            if (password == null || password.Length == 0) throw new ArgumentException("PV-CRY-035: Empty password.");
            if (salt == null || salt.Length != VaultCrypto.SaltSize) throw new ArgumentException("salt");

            var output = new SecureBuffer(OutputLength);
            try
            {
                if (Algorithm == KdfAlgorithm.Argon2id)
                    NativeSodium.Argon2id(output.PinnedArray, password.PinnedArray, salt, Iterations, MemoryKiB);
                else
                    Rfc2898DeriveBytes.Pbkdf2(password.Span, salt, output.Span, Iterations, HashAlgorithmName.SHA256);
                return output;
            }
            catch
            {
                output.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Picks Argon2id settings for this machine. Starts at the floor (64 MiB, t = 3),
        /// doubles memory up to <paramref name="maxMemoryKiB"/> while derivation takes less than
        /// <paramref name="targetMilliseconds"/>, then adds passes (up to 10). Uses a random
        /// throwaway password and salt.
        /// </summary>
        public static KdfParameters Benchmark(int targetMilliseconds = 500, int maxMemoryKiB = 256 * 1024)
        {
            CryptoRuntime.EnsureReady();
            if (targetMilliseconds < 50 || targetMilliseconds > 10_000) throw new ArgumentOutOfRangeException(nameof(targetMilliseconds));
            maxMemoryKiB = Math.Clamp(maxMemoryKiB, MinArgonMemoryKiB, MaxArgonMemoryKiB);

            int m = MinArgonMemoryKiB, t = MinArgonIterations;
            long elapsed = Measure(m, t);
            while (elapsed < targetMilliseconds && m * 2 <= maxMemoryKiB)
            {
                m *= 2;
                elapsed = Measure(m, t);
            }
            while (elapsed < targetMilliseconds && t < 10)
            {
                t++;
                elapsed = Measure(m, t);
            }
            return Argon2id(m, t);
        }

        /// <summary>Milliseconds one derivation takes with these parameters (used for the unlock-time display).</summary>
        public long MeasureMilliseconds()
        {
            CryptoRuntime.EnsureReady();
            using var pw = SecureBuffer.CopyFrom(VaultCrypto.RandomBytes(16));
            var sw = Stopwatch.StartNew();
            using (Derive(pw, VaultCrypto.RandomBytes(VaultCrypto.SaltSize))) { }
            return sw.ElapsedMilliseconds;
        }

        private static long Measure(int m, int t) => Argon2id(m, t).MeasureMilliseconds();
    }
}
