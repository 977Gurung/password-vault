// Secure Personal Password Vault - security core.
// Password and passphrase generator: OS CSPRNG, uniform choices, no modulo bias.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace PasswordVault.Core
{
    public sealed class GeneratorOptions
    {
        public int Length { get; set; } = 20;
        public bool Uppercase { get; set; } = true;
        public bool Lowercase { get; set; } = true;
        public bool Digits { get; set; } = true;
        public bool Symbols { get; set; } = true;
        public bool ExcludeAmbiguous { get; set; }

        /// <summary>Extra characters to include as their own required group (e.g. "äöü" or "€£").</summary>
        public string CustomCharacters { get; set; } = string.Empty;

        /// <summary>How many passwords to generate (1-20).</summary>
        public int Count { get; set; } = 1;
    }

    public sealed class PassphraseOptions
    {
        public int Words { get; set; } = 6;
        public string Separator { get; set; } = "-";
        public bool Capitalize { get; set; }
        public bool IncludeNumber { get; set; }
    }

    /// <summary>A generated value with its exact entropy and composition (for the UI's indicator).</summary>
    public sealed class GeneratedPassword
    {
        internal GeneratedPassword(string value, double bits)
        {
            Value = value;
            EntropyBits = Math.Round(bits, 1);
            foreach (char c in value)
            {
                if (c >= 'A' && c <= 'Z') Uppercase++;
                else if (c >= 'a' && c <= 'z') Lowercase++;
                else if (c >= '0' && c <= '9') Digits++;
                else Symbols++;
            }
        }

        /// <summary>The generated text. It becomes visible in the UI, so it is a normal string.</summary>
        public string Value { get; }
        public double EntropyBits { get; }
        public int Uppercase { get; }
        public int Lowercase { get; }
        public int Digits { get; }
        public int Symbols { get; }
        public int Length => Value.Length;

        /// <summary>Very weak, Weak, Fair, Strong, Very strong (by entropy).</summary>
        public string StrengthLabel => PasswordGenerator.LabelFor(EntropyBits);

        public override string ToString() => "GeneratedPassword";
    }

    public static class PasswordGenerator
    {
        public const int MinLength = 8;
        public const int MaxLength = 128;
        public const int MinWords = 4;
        public const int MaxWords = 12;

        public const string UppercaseSet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        public const string LowercaseSet = "abcdefghijklmnopqrstuvwxyz";
        public const string DigitSet = "0123456789";
        public const string SymbolSet = "!@#$%^&*()-_=+[]{};:,.<>/?~|";

        /// <summary>Characters easily confused with each other in many fonts.</summary>
        public const string AmbiguousSet = "Il1O0o|`'\";:.,";

        public static int WordlistSize => Wordlist.English.Length;

        public static string LabelFor(double bits) => bits switch
        {
            < 40 => "Very weak",
            < 60 => "Weak",
            < 80 => "Fair",
            < 100 => "Strong",
            _ => "Very strong",
        };

        /// <summary>
        /// Generates passwords. Every character is drawn uniformly from the combined pool with
        /// RandomNumberGenerator.GetInt32, which is unbiased (no modulo bias). Results missing
        /// a required group are discarded and redrawn (rejection sampling), which keeps the
        /// accepted results uniform.
        /// </summary>
        public static GeneratedPassword[] Generate(GeneratorOptions options)
        {
            if (options == null) throw new ArgumentNullException(nameof(options));
            if (options.Length < MinLength || options.Length > MaxLength)
                throw new ArgumentOutOfRangeException(nameof(options), "PV-GEN-001: Length must be between 8 and 128.");
            if (options.Count < 1 || options.Count > 20)
                throw new ArgumentOutOfRangeException(nameof(options), "PV-GEN-002: Generate between 1 and 20 passwords at a time.");

            var groups = new List<char[]>();
            void AddGroup(string set, bool enabled)
            {
                if (!enabled || string.IsNullOrEmpty(set)) return;
                var chars = set.Where(c => !options.ExcludeAmbiguous || AmbiguousSet.IndexOf(c) < 0)
                               .Where(c => !char.IsControl(c) && !char.IsSurrogate(c) && !char.IsWhiteSpace(c))
                               .Distinct().ToArray();
                if (chars.Length > 0) groups.Add(chars);
            }
            AddGroup(UppercaseSet, options.Uppercase);
            AddGroup(LowercaseSet, options.Lowercase);
            AddGroup(DigitSet, options.Digits);
            AddGroup(SymbolSet, options.Symbols);
            AddGroup(options.CustomCharacters, !string.IsNullOrEmpty(options.CustomCharacters));

            if (groups.Count == 0) throw new ArgumentException("PV-GEN-003: Choose at least one character set.");
            if (options.Length < groups.Count) throw new ArgumentException("PV-GEN-004: The length is shorter than the number of required character sets.");

            char[] pool = groups.SelectMany(g => g).Distinct().ToArray();
            double bits = options.Length * Math.Log2(pool.Length);

            var results = new GeneratedPassword[options.Count];
            var buffer = new char[options.Length];
            for (int n = 0; n < options.Count; n++)
            {
                for (int attempt = 0; ; attempt++)
                {
                    if (attempt > 10_000) throw new InvalidOperationException("PV-GEN-005: Could not satisfy the character-set requirements.");
                    for (int i = 0; i < buffer.Length; i++) buffer[i] = pool[RandomNumberGenerator.GetInt32(pool.Length)];
                    if (groups.All(g => buffer.Any(c => Array.IndexOf(g, c) >= 0))) break;
                }
                results[n] = new GeneratedPassword(new string(buffer), bits);
            }
            Array.Clear(buffer);
            return results;
        }

        /// <summary>
        /// Generates a passphrase from the 2048-word BIP-39 list (11 bits per word), plus about
        /// 3.3 bits for one digit when IncludeNumber is set (and log2(words) for its position).
        /// </summary>
        public static GeneratedPassword Passphrase(PassphraseOptions options)
        {
            if (options == null) throw new ArgumentNullException(nameof(options));
            if (options.Words < MinWords || options.Words > MaxWords)
                throw new ArgumentOutOfRangeException(nameof(options), "PV-GEN-006: Use between 4 and 12 words.");
            string sep = options.Separator ?? string.Empty;
            if (sep.Length > 3) throw new ArgumentException("PV-GEN-007: The separator can be at most 3 characters.");

            var words = new string[options.Words];
            for (int i = 0; i < words.Length; i++)
            {
                string w = Wordlist.English[RandomNumberGenerator.GetInt32(Wordlist.English.Length)];
                words[i] = options.Capitalize ? char.ToUpperInvariant(w[0]) + w.Substring(1) : w;
            }
            double bits = options.Words * Math.Log2(Wordlist.English.Length);
            if (options.IncludeNumber)
            {
                int at = RandomNumberGenerator.GetInt32(words.Length);
                words[at] += RandomNumberGenerator.GetInt32(10).ToString(System.Globalization.CultureInfo.InvariantCulture);
                bits += Math.Log2(10) + Math.Log2(words.Length);
            }
            return new GeneratedPassword(string.Join(sep, words), bits);
        }
    }
}
