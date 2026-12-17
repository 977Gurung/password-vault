// Secure Personal Password Vault - security core.
// Vault header, envelope encryption, unlocked session and manifest MAC.

using System;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace PasswordVault.Core
{
    /// <summary>
    /// The non-secret contents of the VaultMetadata row. PowerShell maps it to and from the
    /// database. Every field is validated before use.
    /// </summary>
    public sealed class VaultHeader
    {
        public const int CurrentVersion = 1;

        public byte[] VaultId { get; set; }
        public int VaultVersion { get; set; } = CurrentVersion;
        public KdfAlgorithm KdfAlgorithm { get; set; }
        public byte[] KdfSalt { get; set; }
        public string KdfParametersJson { get; set; }
        public byte[] EncryptedDek { get; set; }
        public byte[] DekNonce { get; set; }
        public byte[] DekTag { get; set; }
        public long EncryptionCounter { get; set; }
        public byte[] ManifestMac { get; set; }
        public DateTime CreatedUtc { get; set; }
        public DateTime ModifiedUtc { get; set; }

        public VaultHeader Clone() => new VaultHeader
        {
            VaultId = (byte[])VaultId?.Clone(),
            VaultVersion = VaultVersion,
            KdfAlgorithm = KdfAlgorithm,
            KdfSalt = (byte[])KdfSalt?.Clone(),
            KdfParametersJson = KdfParametersJson,
            EncryptedDek = (byte[])EncryptedDek?.Clone(),
            DekNonce = (byte[])DekNonce?.Clone(),
            DekTag = (byte[])DekTag?.Clone(),
            EncryptionCounter = EncryptionCounter,
            ManifestMac = (byte[])ManifestMac?.Clone(),
            CreatedUtc = CreatedUtc,
            ModifiedUtc = ModifiedUtc,
        };

        internal KdfParameters ValidateAndGetKdf()
        {
            if (VaultVersion != CurrentVersion ||
                VaultId?.Length != VaultCrypto.IdSize ||
                KdfSalt?.Length != VaultCrypto.SaltSize ||
                EncryptedDek?.Length != VaultCrypto.KeySize ||
                DekNonce?.Length != VaultCrypto.NonceSize ||
                DekTag?.Length != VaultCrypto.TagSize ||
                ManifestMac?.Length != 32 ||
                EncryptionCounter < 0 ||
                string.IsNullOrEmpty(KdfParametersJson))
            {
                throw new InvalidVaultHeaderException();
            }
            return KdfParameters.FromJson(KdfParametersJson, KdfAlgorithm);
        }
    }

    /// <summary>One row's contribution to the manifest MAC: its ID and its GCM tag(s).</summary>
    public sealed class ManifestRecord
    {
        public ManifestRecord(byte[] id, byte[] tagA, byte[] tagB)
        {
            Id = id ?? throw new ArgumentNullException(nameof(id));
            TagA = tagA ?? throw new ArgumentNullException(nameof(tagA));
            TagB = tagB;
        }

        public byte[] Id { get; }
        public byte[] TagA { get; }
        public byte[] TagB { get; }
    }

    /// <summary>Result of <see cref="VaultSession.Create"/>: the header to store, and an unlocked session.</summary>
    public sealed class VaultCreation
    {
        internal VaultCreation(VaultHeader header, VaultSession session) { Header = header; Session = session; }
        public VaultHeader Header { get; }
        public VaultSession Session { get; }
    }

    /// <summary>
    /// An unlocked vault. Holds the DEK and its purpose subkeys in SecureBuffers.
    /// <see cref="Lock"/> (or Dispose) wipes them, and every later call throws
    /// <see cref="VaultLockedException"/>.
    /// </summary>
    public sealed partial class VaultSession : IDisposable
    {
        public const long MaxEncryptions = 1L << 31;

        private const string InfoKek = "PV1/kek";
        private const string InfoRecord = "PV1/record";
        private const string InfoMeta = "PV1/meta";
        private const string InfoManifest = "PV1/manifest";

        private readonly byte[] _vaultId;
        private SecureBuffer _dek;
        private SecureBuffer _recordKey;
        private SecureBuffer _metaKey;
        private SecureBuffer _manifestKey;
        private long _counter;
        private bool _locked;

        private VaultSession(byte[] vaultId, SecureBuffer dek, long counter)
        {
            _vaultId = (byte[])vaultId.Clone();
            _dek = dek;
            _recordKey = VaultCrypto.DeriveSubkey(dek, InfoRecord);
            _metaKey = VaultCrypto.DeriveSubkey(dek, InfoMeta);
            _manifestKey = VaultCrypto.DeriveSubkey(dek, InfoManifest);
            _counter = counter;
        }

        public bool IsUnlocked => !_locked;

        public byte[] VaultId => (byte[])_vaultId.Clone();

        /// <summary>Number of encryptions made under this DEK so far. Persist it with each write. Not secret.</summary>
        public long EncryptionCounter => _counter;

        public override string ToString() => _locked ? "VaultSession(locked)" : "VaultSession(unlocked)";

        // ------------------------------------------------------------------ create / unlock

        /// <summary>
        /// Creates a new vault: random VaultID, salt and DEK; DEK wrapped under a KEK derived
        /// from <paramref name="password"/>. The returned header's ManifestMac is all zeros:
        /// the caller computes it with <see cref="ComputeManifestMac"/> once settings are seeded.
        /// </summary>
        public static VaultCreation Create(SecureBuffer password, KdfParameters kdf)
        {
            CryptoRuntime.EnsureReady();
            if (password == null) throw new ArgumentNullException(nameof(password));
            if (kdf == null) throw new ArgumentNullException(nameof(kdf));

            var now = DateTime.UtcNow;
            var header = new VaultHeader
            {
                VaultId = VaultCrypto.NewId(),
                VaultVersion = VaultHeader.CurrentVersion,
                EncryptionCounter = 0,
                ManifestMac = new byte[32],
                CreatedUtc = now,
                ModifiedUtc = now,
            };

            var dek = VaultCrypto.RandomKey();
            try
            {
                WrapDek(header, dek, password, kdf);
                return new VaultCreation(header, new VaultSession(header.VaultId, dek, 0));
            }
            catch
            {
                dek.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Unwraps the DEK. A wrong password and a tampered header are indistinguishable by
        /// design. Both raise <see cref="InvalidMasterPasswordException"/>.
        /// </summary>
        public static VaultSession Unlock(VaultHeader header, SecureBuffer password)
        {
            CryptoRuntime.EnsureReady();
            if (header == null) throw new ArgumentNullException(nameof(header));
            if (password == null) throw new ArgumentNullException(nameof(password));

            var kdf = header.ValidateAndGetKdf();
            var dek = UnwrapDek(header, password, kdf);
            return new VaultSession(header.VaultId, dek, header.EncryptionCounter);
        }

        /// <summary>
        /// Re-wraps the DEK under a new password (and optionally new KDF settings), after
        /// re-checking the current password. Credential records are not touched.
        /// Returns the new header. Persist it in one transaction.
        /// </summary>
        public VaultHeader ChangePassword(VaultHeader current, SecureBuffer currentPassword, SecureBuffer newPassword, KdfParameters newKdf)
        {
            ThrowIfLocked();
            if (current == null || currentPassword == null || newPassword == null || newKdf == null)
                throw new ArgumentNullException();
            if (!current.VaultId.AsSpan().SequenceEqual(_vaultId)) throw new InvalidVaultHeaderException();

            using (var check = UnwrapDek(current, currentPassword, current.ValidateAndGetKdf()))
            {
                if (!check.ContentEquals(_dek)) throw new InvalidMasterPasswordException();
            }

            var updated = current.Clone();
            WrapDek(updated, _dek, newPassword, newKdf);
            updated.ModifiedUtc = DateTime.UtcNow;
            return updated;
        }

        private static void WrapDek(VaultHeader header, SecureBuffer dek, SecureBuffer password, KdfParameters kdf)
        {
            header.KdfAlgorithm = kdf.Algorithm;
            header.KdfParametersJson = kdf.ToJson();
            header.KdfSalt = VaultCrypto.RandomBytes(VaultCrypto.SaltSize);

            using var masterKey = kdf.Derive(password, header.KdfSalt);
            using var kek = VaultCrypto.DeriveSubkey(masterKey, InfoKek);
            var blob = VaultCrypto.Seal(kek, dek.Span, DekAad(header.VaultId, kdf));
            header.EncryptedDek = blob.Ciphertext;
            header.DekNonce = blob.Nonce;
            header.DekTag = blob.Tag;
        }

        private static SecureBuffer UnwrapDek(VaultHeader header, SecureBuffer password, KdfParameters kdf)
        {
            using var masterKey = kdf.Derive(password, header.KdfSalt);
            using var kek = VaultCrypto.DeriveSubkey(masterKey, InfoKek);
            try
            {
                return VaultCrypto.Open(kek, new EncryptedBlob(header.DekNonce, header.EncryptedDek, header.DekTag), DekAad(header.VaultId, kdf));
            }
            catch (TamperedDataException)
            {
                throw new InvalidMasterPasswordException();
            }
        }

        /// <summary>AAD = "PV1|dek|" || VaultID || canonical KDF parameters.</summary>
        private static byte[] DekAad(byte[] vaultId, KdfParameters kdf)
        {
            var prefix = Encoding.ASCII.GetBytes("PV1|dek|");
            var kdfBytes = Encoding.UTF8.GetBytes(kdf.ToJson());
            var aad = new byte[prefix.Length + vaultId.Length + kdfBytes.Length];
            prefix.CopyTo(aad, 0);
            vaultId.CopyTo(aad, prefix.Length);
            kdfBytes.CopyTo(aad, prefix.Length + vaultId.Length);
            return aad;
        }

        // ------------------------------------------------------------------ records

        /// <summary>
        /// Pads and encrypts one blob. AAD binds the vault, record, kind and format version,
        /// so a blob can't be replayed into another row, vault or slot.
        /// </summary>
        public EncryptedBlob Encrypt(BlobKind kind, byte[] recordId, int formatVersion, SecureBuffer plaintext)
        {
            ThrowIfLocked();
            if (plaintext == null) throw new ArgumentNullException(nameof(plaintext));
            if (_counter >= MaxEncryptions) throw new KeyRotationRequiredException();

            using var padded = VaultCrypto.Pad(plaintext.Span);
            var blob = VaultCrypto.Seal(KeyFor(kind), padded.Span, RecordAad(kind, recordId, formatVersion));
            _counter++;
            return blob;
        }

        /// <summary>Authenticates, decrypts and unpads. Throws <see cref="TamperedDataException"/> on any change.</summary>
        public SecureBuffer Decrypt(BlobKind kind, byte[] recordId, int formatVersion, EncryptedBlob blob)
        {
            ThrowIfLocked();
            if (blob == null) throw new ArgumentNullException(nameof(blob));
            using var padded = VaultCrypto.Open(KeyFor(kind), blob, RecordAad(kind, recordId, formatVersion));
            return VaultCrypto.Unpad(padded);
        }

        private SecureBuffer KeyFor(BlobKind kind) => kind switch
        {
            BlobKind.CredentialSummary => _recordKey,
            BlobKind.CredentialSecret => _recordKey,
            BlobKind.CategoryName => _metaKey,
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

        private byte[] RecordAad(BlobKind kind, byte[] recordId, int formatVersion)
        {
            if (recordId == null || recordId.Length != VaultCrypto.IdSize) throw new ArgumentException("PV-CRY-040: Record IDs must be 16 bytes.");
            if (formatVersion < 1 || formatVersion > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(formatVersion));

            var label = Encoding.ASCII.GetBytes("PV1|blob|");
            var aad = new byte[label.Length + 1 + VaultCrypto.IdSize + VaultCrypto.IdSize + 2];
            int o = 0;
            label.CopyTo(aad, o); o += label.Length;
            aad[o++] = (byte)kind;
            _vaultId.CopyTo(aad, o); o += VaultCrypto.IdSize;
            recordId.CopyTo(aad, o); o += VaultCrypto.IdSize;
            BinaryPrimitives.WriteUInt16BigEndian(aad.AsSpan(o), (ushort)formatVersion);
            return aad;
        }

        // ------------------------------------------------------------------ manifest

        /// <summary>
        /// HMAC-SHA256 over the whole record set: credential IDs and tags, category IDs and
        /// tags, vault settings, and the encryption counter. Any deletion, insertion or swap
        /// made outside the app changes it.
        /// </summary>
        public byte[] ComputeManifestMac(IEnumerable<ManifestRecord> credentials, IEnumerable<ManifestRecord> categories, IDictionary settings, long encryptionCounter)
        {
            ThrowIfLocked();
            using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, _manifestKey.Span);
            Span<byte> num = stackalloc byte[8];

            mac.AppendData(Encoding.ASCII.GetBytes("PV1|manifest|"));
            mac.AppendData(_vaultId);
            BinaryPrimitives.WriteInt64BigEndian(num, encryptionCounter);
            mac.AppendData(num);

            AppendRecords(mac, "creds", credentials);
            AppendRecords(mac, "cats", categories);

            mac.AppendData(Encoding.ASCII.GetBytes("|settings|"));
            var pairs = new List<KeyValuePair<string, string>>();
            if (settings != null)
            {
                foreach (DictionaryEntry e in settings)
                    pairs.Add(new KeyValuePair<string, string>(
                        Convert.ToString(e.Key, CultureInfo.InvariantCulture),
                        Convert.ToString(e.Value, CultureInfo.InvariantCulture) ?? string.Empty));
            }
            pairs.Sort((a, b) => string.CompareOrdinal(a.Key, b.Key));
            BinaryPrimitives.WriteInt64BigEndian(num, pairs.Count);
            mac.AppendData(num);
            foreach (var p in pairs)
            {
                AppendLengthPrefixed(mac, Encoding.UTF8.GetBytes(p.Key));
                AppendLengthPrefixed(mac, Encoding.UTF8.GetBytes(p.Value));
            }
            return mac.GetHashAndReset();
        }

        /// <summary>Constant-time check of a stored manifest MAC.</summary>
        public bool VerifyManifestMac(byte[] storedMac, IEnumerable<ManifestRecord> credentials, IEnumerable<ManifestRecord> categories, IDictionary settings, long encryptionCounter)
        {
            if (storedMac == null || storedMac.Length != 32) return false;
            var actual = ComputeManifestMac(credentials, categories, settings, encryptionCounter);
            return CryptographicOperations.FixedTimeEquals(actual, storedMac);
        }

        private static void AppendRecords(IncrementalHash mac, string label, IEnumerable<ManifestRecord> records)
        {
            var list = (records ?? Enumerable.Empty<ManifestRecord>()).ToList();
            list.Sort((a, b) => a.Id.AsSpan().SequenceCompareTo(b.Id));
            mac.AppendData(Encoding.ASCII.GetBytes("|" + label + "|"));
            Span<byte> num = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(num, list.Count);
            mac.AppendData(num);
            foreach (var r in list)
            {
                AppendLengthPrefixed(mac, r.Id);
                AppendLengthPrefixed(mac, r.TagA);
                AppendLengthPrefixed(mac, r.TagB ?? Array.Empty<byte>());
            }
        }

        private static void AppendLengthPrefixed(IncrementalHash mac, byte[] data)
        {
            Span<byte> len = stackalloc byte[4];
            BinaryPrimitives.WriteInt32BigEndian(len, data.Length);
            mac.AppendData(len);
            mac.AppendData(data);
        }

        // ------------------------------------------------------------------ lifecycle

        /// <summary>Wipes every key. The session can't be used afterwards.</summary>
        public void Lock()
        {
            if (_locked) return;
            _recordKey?.Dispose();
            _metaKey?.Dispose();
            _manifestKey?.Dispose();
            _dek?.Dispose();
            _locked = true;
        }

        public void Dispose() => Lock();

        private void ThrowIfLocked()
        {
            if (_locked) throw new VaultLockedException();
        }
    }
}
