// Secure Personal Password Vault - security core.
// AES-256-GCM sealing, HKDF subkeys, padding, randomness.

using System;
using System.Security.Cryptography;
using System.Text;

namespace PasswordVault.Core
{
    /// <summary>Ciphertext with its nonce and tag. Not secret.</summary>
    public sealed class EncryptedBlob
    {
        public EncryptedBlob(byte[] nonce, byte[] ciphertext, byte[] tag)
        {
            Nonce = nonce ?? throw new ArgumentNullException(nameof(nonce));
            Ciphertext = ciphertext ?? throw new ArgumentNullException(nameof(ciphertext));
            Tag = tag ?? throw new ArgumentNullException(nameof(tag));
        }

        public byte[] Nonce { get; }
        public byte[] Ciphertext { get; }
        public byte[] Tag { get; }
    }

    /// <summary>What a blob is. Part of the AAD, so a blob can't be moved between slots.</summary>
    public enum BlobKind
    {
        CredentialSummary = 1,
        CredentialSecret = 2,
        CategoryName = 3,
    }

    public static class VaultCrypto
    {
        public const int KeySize = 32;
        public const int NonceSize = 12;
        public const int TagSize = 16;
        public const int IdSize = 16;
        public const int SaltSize = 16;
        public const int PadBlock = 64;

        /// <summary>Fresh random 96-bit nonce from the OS CSPRNG.</summary>
        public static byte[] NewNonce() => RandomBytes(NonceSize);

        /// <summary>Fresh random 128-bit identifier (vault, record, category).</summary>
        public static byte[] NewId() => RandomBytes(IdSize);

        internal static byte[] RandomBytes(int count)
        {
            var b = new byte[count];
            RandomNumberGenerator.Fill(b);
            return b;
        }

        internal static SecureBuffer RandomKey()
        {
            var key = new SecureBuffer(KeySize);
            RandomNumberGenerator.Fill(key.Span);
            return key;
        }

        /// <summary>HKDF-SHA256 with an empty salt (the input key is already uniformly random).</summary>
        internal static SecureBuffer DeriveSubkey(SecureBuffer inputKey, string info)
        {
            var output = new SecureBuffer(KeySize);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKey.Span, output.Span, ReadOnlySpan<byte>.Empty, Encoding.ASCII.GetBytes(info));
            return output;
        }

        internal static EncryptedBlob Seal(SecureBuffer key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
        {
            var nonce = NewNonce();
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[TagSize];
            using (var gcm = new AesGcm(key.Span, TagSize))
                gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            return new EncryptedBlob(nonce, ciphertext, tag);
        }

        /// <summary>
        /// Authenticates and decrypts. On any failure the output is wiped and
        /// <see cref="TamperedDataException"/> is thrown, so no partial plaintext is ever returned.
        /// </summary>
        internal static SecureBuffer Open(SecureBuffer key, EncryptedBlob blob, ReadOnlySpan<byte> aad)
        {
            if (blob.Nonce.Length != NonceSize || blob.Tag.Length != TagSize) throw new TamperedDataException();
            var plaintext = new SecureBuffer(blob.Ciphertext.Length);
            try
            {
                using var gcm = new AesGcm(key.Span, TagSize);
                gcm.Decrypt(blob.Nonce, blob.Ciphertext, blob.Tag, plaintext.Span, aad);
                return plaintext;
            }
            catch (CryptographicException)
            {
                plaintext.Dispose();
                throw new TamperedDataException();
            }
        }

        /// <summary>ISO/IEC 7816-4 padding (0x80 then zeros) to a multiple of <see cref="PadBlock"/>.</summary>
        internal static SecureBuffer Pad(ReadOnlySpan<byte> data)
        {
            int padded = ((data.Length / PadBlock) + 1) * PadBlock;
            var output = new SecureBuffer(padded);
            data.CopyTo(output.Span);
            output.Span[data.Length] = 0x80;
            return output;
        }

        internal static SecureBuffer Unpad(SecureBuffer padded)
        {
            var span = padded.Span;
            if (span.Length == 0 || span.Length % PadBlock != 0) throw new TamperedDataException();
            int i = span.Length - 1;
            while (i >= 0 && span[i] == 0) i--;
            if (i < 0 || span[i] != 0x80) throw new TamperedDataException();
            return SecureBuffer.CopyFrom((ReadOnlySpan<byte>)span.Slice(0, i));
        }
    }
}
