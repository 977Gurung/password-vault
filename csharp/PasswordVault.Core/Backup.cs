// Secure Personal Password Vault - security core.
// Backup container (.pvbak v1). Design doc: "Backup container (.pvbak v1)".
//
// Layout (all integers big-endian):
//   header   "PVBK" | u16 format=1 | i64 created (UTC ticks) | VaultID[16]
//            | u8 KDF algorithm | u16 len | KDF JSON (UTF-8) | salt[16]
//            | wrapped backup key: nonce[12] ct[32] tag[16]
//            | wrapped DEK:        nonce[12] ct[32] tag[16]
//            | i64 encryption counter | payload nonce prefix[7] | u32 chunk size (1 MiB)
//   chunks   repeated: u32 ciphertext length | ciphertext | tag[16]
//
// Keys: BK = random 32 bytes. BK is wrapped under HKDF(KDF(backup password, salt), "PV1/backup-kek")
// with AAD "PV1|bkey|" || header bytes before the wrapped key. The DEK is wrapped under
// HKDF(BK, "PV1/backup-dek") with AAD "PV1|bdek|" || VaultID. Payload chunks use
// HKDF(BK, "PV1/backup-payload"), nonce = prefix[7] || u32 index || u8 last flag, and AAD
// "PV1|bchunk|" || the whole header, so the header can't be swapped, and a truncated,
// reordered or extended file fails.
//
// The payload is a logical export produced by the app: vault metadata and rows that are
// already ciphertext under the DEK. It holds no plaintext secrets.

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PasswordVault.Core
{
    /// <summary>The file is not a backup, is a newer format, or is malformed.</summary>
    public sealed class BackupFormatException : VaultSecurityException
    {
        public BackupFormatException(string code) : base(code) { }
    }

    /// <summary>The backup password didn't unwrap the backup key (or the header was altered).</summary>
    public sealed class InvalidBackupPasswordException : VaultSecurityException
    {
        public InvalidBackupPasswordException() : base("PV-BAK-003: The backup password is incorrect.") { }
    }

    /// <summary>Public, non-secret facts about a backup, readable without the password.</summary>
    public sealed class BackupInfo
    {
        internal BackupInfo(int format, DateTime createdUtc, byte[] vaultId, KdfParameters kdf, long counter)
        {
            FormatVersion = format; CreatedUtc = createdUtc; VaultId = vaultId; Kdf = kdf; EncryptionCounter = counter;
        }
        public int FormatVersion { get; }
        public DateTime CreatedUtc { get; }
        public byte[] VaultId { get; }
        public KdfParameters Kdf { get; }
        public long EncryptionCounter { get; }
        public string VaultIdHex => Convert.ToHexString(VaultId);
    }

    /// <summary>
    /// An opened, fully authenticated backup. Holds the vault DEK until disposed.
    /// The payload (non-secret export) is available as bytes.
    /// </summary>
    public sealed class OpenedBackup : IDisposable
    {
        private SecureBuffer _dek;

        internal OpenedBackup(BackupInfo info, SecureBuffer dek, byte[] payload)
        {
            Info = info; _dek = dek; Payload = payload;
        }

        public BackupInfo Info { get; }
        public byte[] Payload { get; }

        /// <summary>
        /// Builds a vault header for the restored vault: same VaultID and DEK, wrapped under
        /// <paramref name="masterPassword"/> with a fresh salt. Returns the header with a session
        /// to verify records and compute the manifest MAC.
        /// </summary>
        public VaultCreation CreateVault(SecureBuffer masterPassword, KdfParameters kdf)
        {
            if (_dek == null) throw new VaultLockedException();
            if (masterPassword == null || kdf == null) throw new ArgumentNullException();
            return VaultSession.FromBackup(Info.VaultId, _dek, Info.EncryptionCounter, masterPassword, kdf);
        }

        /// <summary>A session on the backed-up key, for verifying every record before restoring. Lock it when done.</summary>
        public VaultSession OpenSession()
        {
            if (_dek == null) throw new VaultLockedException();
            return VaultSession.FromDekCopy(Info.VaultId, _dek, Info.EncryptionCounter);
        }

        public void Dispose()
        {
            _dek?.Dispose();
            _dek = null;
        }
    }

    public static class BackupContainer
    {
        public const int FormatVersion = 1;
        public const int ChunkSize = 1024 * 1024;
        public const long MaxFileBytes = 1L << 30;     // 1 GiB: far above any realistic vault
        private const int PrefixSize = 7;
        private static readonly byte[] Magic = { (byte)'P', (byte)'V', (byte)'B', (byte)'K' };

        private const string InfoKek = "PV1/backup-kek";
        private const string InfoDek = "PV1/backup-dek";
        private const string InfoPayload = "PV1/backup-payload";

        // ------------------------------------------------------------------ write

        internal static byte[] Write(byte[] vaultId, SecureBuffer dek, long counter, byte[] payload, SecureBuffer backupPassword, KdfParameters kdf)
        {
            CryptoRuntime.EnsureReady();
            if (payload == null || backupPassword == null || kdf == null) throw new ArgumentNullException();
            if (payload.LongLength > MaxFileBytes / 2) throw new BackupFormatException("PV-BAK-004: The vault is too large to back up.");

            var salt = VaultCrypto.RandomBytes(VaultCrypto.SaltSize);
            var prefix = VaultCrypto.RandomBytes(PrefixSize);
            using var bk = VaultCrypto.RandomKey();

            var head = new MemoryStream();
            head.Write(Magic);
            WriteU16(head, FormatVersion);
            WriteI64(head, DateTime.UtcNow.Ticks);
            head.Write(vaultId);
            head.WriteByte((byte)kdf.Algorithm);
            var kdfJson = Encoding.UTF8.GetBytes(kdf.ToJson());
            WriteU16(head, kdfJson.Length);
            head.Write(kdfJson);
            head.Write(salt);
            var beforeKey = head.ToArray();

            EncryptedBlob wrappedBk;
            using (var masterKey = kdf.Derive(backupPassword, salt))
            using (var kek = VaultCrypto.DeriveSubkey(masterKey, InfoKek))
                wrappedBk = VaultCrypto.Seal(kek, bk.Span, Concat("PV1|bkey|", beforeKey));
            WriteBlob(head, wrappedBk);

            EncryptedBlob wrappedDek;
            using (var dekKey = VaultCrypto.DeriveSubkey(bk, InfoDek))
                wrappedDek = VaultCrypto.Seal(dekKey, dek.Span, Concat("PV1|bdek|", vaultId));
            WriteBlob(head, wrappedDek);

            WriteI64(head, counter);
            head.Write(prefix);
            WriteU32(head, ChunkSize);
            var header = head.ToArray();

            var output = new MemoryStream();
            output.Write(header);
            var chunkAad = Concat("PV1|bchunk|", header);
            using (var payloadKey = VaultCrypto.DeriveSubkey(bk, InfoPayload))
            using (var gcm = new AesGcm(payloadKey.Span, VaultCrypto.TagSize))
            {
                int chunks = Math.Max(1, (int)((payload.LongLength + ChunkSize - 1) / ChunkSize));
                for (int i = 0; i < chunks; i++)
                {
                    int offset = i * ChunkSize;
                    int length = (int)Math.Min(ChunkSize, payload.LongLength - offset);
                    var nonce = ChunkNonce(prefix, i, i == chunks - 1);
                    var ct = new byte[length];
                    var tag = new byte[VaultCrypto.TagSize];
                    gcm.Encrypt(nonce, payload.AsSpan(offset, length), ct, tag, chunkAad);
                    WriteU32(output, length);
                    output.Write(ct);
                    output.Write(tag);
                }
            }
            return output.ToArray();
        }

        // ------------------------------------------------------------------ read

        /// <summary>Parses the header only. No password needed. Throws BackupFormatException if it isn't a valid v1 backup.</summary>
        public static BackupInfo ReadInfo(byte[] file) => Parse(file).Info;

        /// <summary>
        /// Authenticates every chunk and unwraps the DEK. Any failure throws before any data is
        /// returned: wrong password (PV-BAK-003), damaged, truncated, reordered or extended file
        /// (PV-CRY-002), malformed or unsupported file (PV-BAK-001/002).
        /// </summary>
        public static OpenedBackup Open(byte[] file, SecureBuffer backupPassword)
        {
            CryptoRuntime.EnsureReady();
            if (backupPassword == null) throw new ArgumentNullException(nameof(backupPassword));
            var p = Parse(file);

            SecureBuffer bk;
            using (var masterKey = p.Info.Kdf.Derive(backupPassword, p.Salt))
            using (var kek = VaultCrypto.DeriveSubkey(masterKey, InfoKek))
            {
                try { bk = VaultCrypto.Open(kek, p.WrappedBk, Concat("PV1|bkey|", p.BeforeKey)); }
                catch (TamperedDataException) { throw new InvalidBackupPasswordException(); }
            }

            SecureBuffer dek = null;
            try
            {
                using (var dekKey = VaultCrypto.DeriveSubkey(bk, InfoDek))
                    dek = VaultCrypto.Open(dekKey, p.WrappedDek, Concat("PV1|bdek|", p.Info.VaultId));
                if (dek.Length != VaultCrypto.KeySize) throw new TamperedDataException();

                var chunkAad = Concat("PV1|bchunk|", p.Header);
                var payload = new MemoryStream();
                using (var payloadKey = VaultCrypto.DeriveSubkey(bk, InfoPayload))
                using (var gcm = new AesGcm(payloadKey.Span, VaultCrypto.TagSize))
                {
                    int pos = p.Header.Length;
                    int index = 0;
                    bool sawLast = false;
                    while (pos < file.Length)
                    {
                        if (sawLast) throw new TamperedDataException();              // data after the last chunk
                        if (file.Length - pos < 4) throw new TamperedDataException();
                        int length = (int)BinaryPrimitives.ReadUInt32BigEndian(file.AsSpan(pos, 4));
                        pos += 4;
                        if (length < 0 || length > ChunkSize || file.Length - pos < (long)length + VaultCrypto.TagSize)
                            throw new TamperedDataException();
                        bool last = pos + length + VaultCrypto.TagSize == file.Length;
                        var plain = new byte[length];
                        try
                        {
                            gcm.Decrypt(ChunkNonce(p.Prefix, index, last), file.AsSpan(pos, length),
                                        file.AsSpan(pos + length, VaultCrypto.TagSize), plain, chunkAad);
                        }
                        catch (CryptographicException) { throw new TamperedDataException(); }
                        if (!last && length != ChunkSize) throw new TamperedDataException();
                        payload.Write(plain);
                        pos += length + VaultCrypto.TagSize;
                        sawLast = last;
                        index++;
                    }
                    if (!sawLast) throw new TamperedDataException();                 // truncated
                }
                var result = new OpenedBackup(p.Info, dek, payload.ToArray());
                dek = null;
                return result;
            }
            finally
            {
                bk.Dispose();
                dek?.Dispose();
            }
        }

        // ------------------------------------------------------------------ helpers

        private sealed class Parsed
        {
            public BackupInfo Info;
            public byte[] Salt, BeforeKey, Header, Prefix;
            public EncryptedBlob WrappedBk, WrappedDek;
        }

        private static Parsed Parse(byte[] file)
        {
            if (file == null) throw new ArgumentNullException(nameof(file));
            if (file.LongLength > MaxFileBytes) throw new BackupFormatException("PV-BAK-001: This file is not a Password Vault backup.");
            var r = new Reader(file);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(r.Bytes(4), Magic)) throw new BackupFormatException("PV-BAK-001: This file is not a Password Vault backup.");
                int format = r.U16();
                if (format != FormatVersion) throw new BackupFormatException("PV-BAK-002: This backup was made by a newer version of Password Vault.");
                long ticks = r.I64();
                if (ticks < DateTime.MinValue.Ticks || ticks > DateTime.MaxValue.Ticks) throw new BackupFormatException("PV-BAK-001: This file is not a Password Vault backup.");
                var vaultId = r.Bytes(VaultCrypto.IdSize);
                var alg = (KdfAlgorithm)r.U8();
                var kdfJson = Encoding.UTF8.GetString(r.Bytes(r.U16()));
                var kdf = KdfParameters.FromJson(kdfJson, alg);     // enforces floors and caps
                var salt = r.Bytes(VaultCrypto.SaltSize);
                int beforeKeyLength = r.Position;
                var wrappedBk = new EncryptedBlob(r.Bytes(VaultCrypto.NonceSize), r.Bytes(VaultCrypto.KeySize), r.Bytes(VaultCrypto.TagSize));
                var wrappedDek = new EncryptedBlob(r.Bytes(VaultCrypto.NonceSize), r.Bytes(VaultCrypto.KeySize), r.Bytes(VaultCrypto.TagSize));
                long counter = r.I64();
                if (counter < 0 || counter > VaultSession.MaxEncryptions) throw new BackupFormatException("PV-BAK-001: This file is not a Password Vault backup.");
                var prefix = r.Bytes(PrefixSize);
                if (r.U32() != ChunkSize) throw new BackupFormatException("PV-BAK-001: This file is not a Password Vault backup.");
                return new Parsed
                {
                    Info = new BackupInfo(format, new DateTime(ticks, DateTimeKind.Utc), vaultId, kdf, counter),
                    Salt = salt, BeforeKey = file.AsSpan(0, beforeKeyLength).ToArray(), Header = file.AsSpan(0, r.Position).ToArray(),
                    Prefix = prefix, WrappedBk = wrappedBk, WrappedDek = wrappedDek,
                };
            }
            catch (EndOfStreamException) { throw new BackupFormatException("PV-BAK-001: This file is not a Password Vault backup."); }
            catch (KdfParameterException) { throw new BackupFormatException("PV-BAK-001: This file is not a Password Vault backup."); }
        }

        private static byte[] ChunkNonce(byte[] prefix, int index, bool last)
        {
            var nonce = new byte[VaultCrypto.NonceSize];
            prefix.CopyTo(nonce, 0);
            BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(PrefixSize, 4), (uint)index);
            nonce[11] = last ? (byte)1 : (byte)0;
            return nonce;
        }

        private static byte[] Concat(string label, byte[] data)
        {
            var l = Encoding.ASCII.GetBytes(label);
            var r = new byte[l.Length + data.Length];
            l.CopyTo(r, 0);
            data.CopyTo(r, l.Length);
            return r;
        }

        private static void WriteBlob(Stream s, EncryptedBlob b) { s.Write(b.Nonce); s.Write(b.Ciphertext); s.Write(b.Tag); }
        private static void WriteU16(Stream s, int v) { Span<byte> b = stackalloc byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, checked((ushort)v)); s.Write(b); }
        private static void WriteU32(Stream s, int v) { Span<byte> b = stackalloc byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, checked((uint)v)); s.Write(b); }
        private static void WriteI64(Stream s, long v) { Span<byte> b = stackalloc byte[8]; BinaryPrimitives.WriteInt64BigEndian(b, v); s.Write(b); }

        private sealed class Reader
        {
            private readonly byte[] _d;
            public int Position;
            public Reader(byte[] d) { _d = d; }
            public byte[] Bytes(int n)
            {
                if (n < 0 || _d.Length - Position < n) throw new EndOfStreamException();
                var r = _d.AsSpan(Position, n).ToArray();
                Position += n;
                return r;
            }
            public int U8() => Bytes(1)[0];
            public int U16() => BinaryPrimitives.ReadUInt16BigEndian(Bytes(2));
            public uint U32() => BinaryPrimitives.ReadUInt32BigEndian(Bytes(4));
            public long I64() => BinaryPrimitives.ReadInt64BigEndian(Bytes(8));
        }
    }

    public sealed partial class VaultSession
    {
        /// <summary>
        /// Writes this vault to a .pvbak container. <paramref name="payload"/> is the app's
        /// logical export (ciphertext rows and metadata). <paramref name="kdf"/> protects the
        /// backup password; pass the vault's own parameters (already tuned for this PC).
        /// </summary>
        public byte[] ExportBackup(byte[] payload, SecureBuffer backupPassword, KdfParameters kdf)
        {
            ThrowIfLocked();
            return BackupContainer.Write(_vaultId, _dek, _counter, payload, backupPassword, kdf);
        }

        /// <summary>True when <paramref name="password"/> is this vault's master password (re-check before using it for a backup).</summary>
        public bool CheckMasterPassword(VaultHeader current, SecureBuffer password)
        {
            ThrowIfLocked();
            if (current == null || password == null) throw new ArgumentNullException();
            if (!current.VaultId.AsSpan().SequenceEqual(_vaultId)) throw new InvalidVaultHeaderException();
            try
            {
                using var check = UnwrapDek(current, password, current.ValidateAndGetKdf());
                return check.ContentEquals(_dek);
            }
            catch (InvalidMasterPasswordException) { return false; }
        }

        internal static VaultSession FromDekCopy(byte[] vaultId, SecureBuffer dek, long counter)
        {
            CryptoRuntime.EnsureReady();
            return new VaultSession(vaultId, SecureBuffer.CopyFrom((ReadOnlySpan<byte>)dek.Span), counter);
        }

        internal static VaultCreation FromBackup(byte[] vaultId, SecureBuffer dek, long counter, SecureBuffer masterPassword, KdfParameters kdf)
        {
            CryptoRuntime.EnsureReady();
            var now = DateTime.UtcNow;
            var header = new VaultHeader
            {
                VaultId = (byte[])vaultId.Clone(),
                VaultVersion = VaultHeader.CurrentVersion,
                EncryptionCounter = counter,
                ManifestMac = new byte[32],
                CreatedUtc = now,
                ModifiedUtc = now,
            };
            var copy = SecureBuffer.CopyFrom((ReadOnlySpan<byte>)dek.Span);
            try
            {
                WrapDek(header, copy, masterPassword, kdf);
                return new VaultCreation(header, new VaultSession(header.VaultId, copy, counter));
            }
            catch
            {
                copy.Dispose();
                throw;
            }
        }
    }
}
