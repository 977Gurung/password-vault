// Secure Personal Password Vault - security core.
// Master-password strength check, and comparison without managed strings.

using System;
using System.Runtime.InteropServices;
using System.Security;

namespace PasswordVault.Core
{
    public sealed class PasswordStrength
    {
        internal PasswordStrength(int length, int classes, double bits, string reason)
        {
            Length = length;
            CharacterClasses = classes;
            EstimatedBits = Math.Round(bits, 1);
            Reason = reason;
        }

        public int Length { get; }
        public int CharacterClasses { get; }
        public double EstimatedBits { get; }

        /// <summary>Ok, TooShort or TooPredictable.</summary>
        public string Reason { get; }
        public bool MeetsMinimum => Reason == "Ok";

        /// <summary>0-4 for the strength meter.</summary>
        public int Score => EstimatedBits switch { < 40 => 0, < 60 => 1, < 80 => 2, < 100 => 3, _ => 4 };
    }

    /// <summary>
    /// Minimum master-password policy: at least 12 characters and at least 60 bits estimated.
    /// The estimate is deliberately simple: length × log2(character pool), with repeated and
    /// sequential characters counted only once. Phase 4 adds a fuller estimator.
    /// </summary>
    public static class PasswordPolicy
    {
        public const int MinimumLength = 12;
        public const double MinimumBits = 60;

        public static PasswordStrength Evaluate(SecureString password)
        {
            if (password == null) throw new ArgumentNullException(nameof(password));
            char[] chars = null;
            IntPtr unmanaged = IntPtr.Zero;
            try
            {
                unmanaged = Marshal.SecureStringToGlobalAllocUnicode(password);
                int n = password.Length;
                chars = GC.AllocateArray<char>(n, pinned: true);
                Marshal.Copy(unmanaged, chars, 0, n);
                return EvaluateChars(chars);
            }
            finally
            {
                if (chars != null) Array.Clear(chars);
                if (unmanaged != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(unmanaged);
            }
        }

        internal static PasswordStrength EvaluateChars(char[] chars)
        {
            int length = 0;
            bool lower = false, upper = false, digit = false, symbol = false, other = false;
            int effective = 0;
            int prev = -1;

            for (int i = 0; i < chars.Length; i++)
            {
                char c = chars[i];
                if (char.IsLowSurrogate(c)) continue;     // count a surrogate pair once
                length++;
                if (c >= 'a' && c <= 'z') lower = true;
                else if (c >= 'A' && c <= 'Z') upper = true;
                else if (c >= '0' && c <= '9') digit = true;
                else if (c >= 0x21 && c <= 0x7e || c == ' ') symbol = true;
                else other = true;

                // Repeats ("aaaa") and runs ("abcd", "4321") add little entropy.
                bool predictable = prev >= 0 && (c == prev || c == prev + 1 || c == prev - 1);
                if (!predictable) effective++;
                prev = c;
            }

            int pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0);
            int classes = (lower ? 1 : 0) + (upper ? 1 : 0) + (digit ? 1 : 0) + (symbol ? 1 : 0) + (other ? 1 : 0);
            double bits = pool > 1 ? effective * Math.Log2(pool) : 0;

            string reason = length < MinimumLength ? "TooShort" : bits < MinimumBits ? "TooPredictable" : "Ok";
            return new PasswordStrength(length, classes, bits, reason);
        }

        /// <summary>Compares two SecureStrings in constant time (for "confirm password").</summary>
        public static bool AreEqual(SecureString a, SecureString b)
        {
            if (a == null || b == null) return false;
            using var x = SecureBuffer.FromSecureString(a);
            using var y = SecureBuffer.FromSecureString(b);
            return x.ContentEquals(y);
        }
    }
}
