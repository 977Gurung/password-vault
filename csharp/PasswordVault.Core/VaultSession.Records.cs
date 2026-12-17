// Secure Personal Password Vault - security core.
// Typed record encryption: credential summaries, credential secrets, categories.

using System;
using System.Collections.Generic;
using System.Security;

namespace PasswordVault.Core
{
    public sealed partial class VaultSession
    {
        /// <summary>Validates, encodes and encrypts the searchable part of a credential.</summary>
        public EncryptedBlob EncryptSummary(byte[] credentialId, CredentialSummary summary)
        {
            ThrowIfLocked();
            if (summary == null) throw new ArgumentNullException(nameof(summary));
            summary.Normalize();
            using var plain = CredentialCodec.EncodeSummary(summary);
            return Encrypt(BlobKind.CredentialSummary, credentialId, CredentialSummary.FormatVersion, plain);
        }

        public CredentialSummary DecryptSummary(byte[] credentialId, int formatVersion, EncryptedBlob blob)
        {
            using var plain = Decrypt(BlobKind.CredentialSummary, credentialId, formatVersion, blob);
            return CredentialCodec.DecodeSummary(plain);
        }

        /// <summary>
        /// Encrypts the secret part. The password is read from the SecureString straight into
        /// pinned memory. It never becomes a managed string here.
        /// </summary>
        public EncryptedBlob EncryptSecret(byte[] credentialId, SecureString password, string notes, IEnumerable<CustomField> protectedFields)
        {
            ThrowIfLocked();
            using var plain = CredentialCodec.EncodeSecret(password ?? new SecureString(), notes, protectedFields);
            return Encrypt(BlobKind.CredentialSecret, credentialId, CredentialSummary.FormatVersion, plain);
        }

        /// <summary>Decrypts the secret part on demand. Dispose the result when done.</summary>
        public CredentialSecret DecryptSecret(byte[] credentialId, int formatVersion, EncryptedBlob blob)
        {
            using var plain = Decrypt(BlobKind.CredentialSecret, credentialId, formatVersion, blob);
            return CredentialCodec.DecodeSecret(plain);
        }

        public EncryptedBlob EncryptCategory(byte[] categoryId, CategoryInfo category)
        {
            ThrowIfLocked();
            if (category == null) throw new ArgumentNullException(nameof(category));
            category.Normalize();
            using var plain = CredentialCodec.EncodeCategory(category);
            return Encrypt(BlobKind.CategoryName, categoryId, 1, plain);
        }

        public CategoryInfo DecryptCategory(byte[] categoryId, EncryptedBlob blob)
        {
            using var plain = Decrypt(BlobKind.CategoryName, categoryId, 1, blob);
            return CredentialCodec.DecodeCategory(plain);
        }
    }
}
