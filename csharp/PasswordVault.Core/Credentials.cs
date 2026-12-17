// Secure Personal Password Vault - security core.
// Credential models and their encrypted JSON encoding.

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PasswordVault.Core
{
    /// <summary>The 12 credential types from the specification (section 5.3).</summary>
    public enum CredentialType
    {
        Website = 1,
        Email = 2,
        WindowsAccount = 3,
        ActiveDirectory = 4,
        Vpn = 5,
        Database = 6,
        NetworkDevice = 7,
        CloudService = 8,
        Application = 9,
        SecureNote = 10,
        ApiKey = 11,
        Custom = 12,
    }

    /// <summary>A user-defined field. Protected fields are stored in the secret blob and masked in the UI.</summary>
    public sealed class CustomField
    {
        public string Name { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
        public bool IsProtected { get; set; }

        public CustomField Clone() => new CustomField { Name = Name, Value = Value, IsProtected = IsProtected };
    }

    /// <summary>
    /// The searchable part of a credential: everything except the password, the notes and
    /// protected fields. Decrypted for every record at unlock, to power search and lists.
    /// </summary>
    public sealed class CredentialSummary
    {
        public const int FormatVersion = 1;

        public CredentialType Type { get; set; } = CredentialType.Website;
        public string CustomTypeName { get; set; } = string.Empty;
        public string Title { get; set; } = string.Empty;
        public string Username { get; set; } = string.Empty;
        public string Url { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public List<string> Tags { get; set; } = new List<string>();
        public bool Favorite { get; set; }
        public DateTime CreatedUtc { get; set; }
        public DateTime ModifiedUtc { get; set; }
        public DateTime PasswordChangedUtc { get; set; }
        public List<CustomField> Fields { get; set; } = new List<CustomField>();

        public CredentialSummary Clone() => new CredentialSummary
        {
            Type = Type,
            CustomTypeName = CustomTypeName,
            Title = Title,
            Username = Username,
            Url = Url,
            Description = Description,
            Tags = new List<string>(Tags ?? new List<string>()),
            Favorite = Favorite,
            CreatedUtc = CreatedUtc,
            ModifiedUtc = ModifiedUtc,
            PasswordChangedUtc = PasswordChangedUtc,
            Fields = (Fields ?? new List<CustomField>()).Select(f => f.Clone()).ToList(),
        };

        /// <summary>Trims and checks limits. Throws ArgumentException with a PV-CRD code.</summary>
        internal void Normalize()
        {
            Title = (Title ?? string.Empty).Trim();
            Username = (Username ?? string.Empty).Trim();
            Url = (Url ?? string.Empty).Trim();
            Description = Description ?? string.Empty;
            CustomTypeName = (CustomTypeName ?? string.Empty).Trim();
            Tags = (Tags ?? new List<string>())
                .Select(t => (t ?? string.Empty).Trim())
                .Where(t => t.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            Fields = (Fields ?? new List<CustomField>()).Where(f => f != null).ToList();

            if (!Enum.IsDefined(typeof(CredentialType), Type)) throw new ArgumentException("PV-CRD-001: Unknown credential type.");
            if (Title.Length == 0) throw new ArgumentException("PV-CRD-002: A title is required.");
            if (Title.Length > 200) throw new ArgumentException("PV-CRD-003: The title is longer than 200 characters.");
            if (Username.Length > 256) throw new ArgumentException("PV-CRD-004: The username is longer than 256 characters.");
            if (Url.Length > 2048) throw new ArgumentException("PV-CRD-005: The website address is longer than 2048 characters.");
            if (Description.Length > 4000) throw new ArgumentException("PV-CRD-006: The description is longer than 4000 characters.");
            if (Tags.Count > 30 || Tags.Any(t => t.Length > 50)) throw new ArgumentException("PV-CRD-007: Use at most 30 tags of up to 50 characters.");
            if (Fields.Count > 50) throw new ArgumentException("PV-CRD-008: Use at most 50 custom fields.");
            foreach (var f in Fields)
            {
                f.Name = (f.Name ?? string.Empty).Trim();
                f.Value ??= string.Empty;
                if (f.IsProtected) throw new ArgumentException("PV-CRD-009: Protected fields belong in the secret part.");
                if (f.Name.Length == 0 || f.Name.Length > 100 || f.Value.Length > 4000)
                    throw new ArgumentException("PV-CRD-010: Custom field names need 1 to 100 characters, values up to 4000.");
            }
        }
    }

    /// <summary>
    /// The secret part of a credential, decrypted only on demand. The password stays a
    /// SecureString. Dispose as soon as it's no longer needed.
    /// </summary>
    public sealed class CredentialSecret : IDisposable
    {
        public SecureString Password { get; internal set; } = new SecureString();
        public string Notes { get; internal set; } = string.Empty;
        public List<CustomField> Fields { get; } = new List<CustomField>();
        public bool HasPassword => Password != null && Password.Length > 0;

        public void Dispose()
        {
            Password?.Dispose();
            Notes = string.Empty;
            Fields.Clear();
        }

        public override string ToString() => "CredentialSecret";
    }

    /// <summary>A category's encrypted contents.</summary>
    public sealed class CategoryInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public DateTime CreatedUtc { get; set; }

        internal void Normalize()
        {
            Name = (Name ?? string.Empty).Trim();
            Description = (Description ?? string.Empty).Trim();
            if (Name.Length == 0 || Name.Length > 60) throw new ArgumentException("PV-CRD-020: Category names need 1 to 60 characters.");
            if (Description.Length > 500) throw new ArgumentException("PV-CRD-021: The category description is longer than 500 characters.");
        }
    }

    /// <summary>
    /// The only place where a stored password becomes a managed string, and the reverse.
    /// .NET strings can't be wiped, so call these only when the user explicitly asks to
    /// see, edit or copy a value.
    /// </summary>
    public static class SecretText
    {
        public static string Reveal(SecureString value)
        {
            if (value == null || value.Length == 0) return string.Empty;
            IntPtr p = IntPtr.Zero;
            try
            {
                p = Marshal.SecureStringToGlobalAllocUnicode(value);
                return Marshal.PtrToStringUni(p, value.Length);
            }
            finally
            {
                if (p != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(p);
            }
        }

        public static SecureString FromString(string value)
        {
            var s = new SecureString();
            if (value != null) foreach (char c in value) s.AppendChar(c);
            return s;
        }
    }

    /// <summary>IBufferWriter on pinned arrays that wipes every old buffer when it grows, and wipes itself on Dispose.</summary>
    internal sealed class SecureBufferWriter : IBufferWriter<byte>, IDisposable
    {
        private byte[] _buffer = GC.AllocateArray<byte>(512, pinned: true);
        private int _written;

        public void Advance(int count) => _written += count;

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            Ensure(sizeHint);
            return _buffer.AsMemory(_written);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            Ensure(sizeHint);
            return _buffer.AsSpan(_written);
        }

        private void Ensure(int sizeHint)
        {
            int needed = _written + Math.Max(sizeHint, 1);
            if (needed <= _buffer.Length) return;
            var bigger = GC.AllocateArray<byte>(Math.Max(needed, _buffer.Length * 2), pinned: true);
            _buffer.AsSpan(0, _written).CopyTo(bigger);
            CryptographicOperations.ZeroMemory(_buffer);
            _buffer = bigger;
        }

        public SecureBuffer ToSecureBuffer() => SecureBuffer.CopyFrom((ReadOnlySpan<byte>)_buffer.AsSpan(0, _written));

        public void Dispose() => CryptographicOperations.ZeroMemory(_buffer);
    }

    /// <summary>UTF-8 JSON encoding of credentials and categories, straight into SecureBuffers.</summary>
    internal static class CredentialCodec
    {
        private static readonly JsonSerializerOptions Options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            Converters = { new JsonStringEnumConverter() },
        };

        internal static SecureBuffer EncodeSummary(CredentialSummary summary)
        {
            using var writer = new SecureBufferWriter();
            using (var json = new Utf8JsonWriter(writer))
                JsonSerializer.Serialize(json, summary, Options);
            return writer.ToSecureBuffer();
        }

        internal static CredentialSummary DecodeSummary(SecureBuffer plain)
        {
            try
            {
                return JsonSerializer.Deserialize<CredentialSummary>((ReadOnlySpan<byte>)plain.Span, Options)
                       ?? throw new TamperedDataException();
            }
            catch (JsonException) { throw new TamperedDataException(); }
        }

        internal static SecureBuffer EncodeCategory(CategoryInfo category)
        {
            using var writer = new SecureBufferWriter();
            using (var json = new Utf8JsonWriter(writer))
                JsonSerializer.Serialize(json, category, Options);
            return writer.ToSecureBuffer();
        }

        internal static CategoryInfo DecodeCategory(SecureBuffer plain)
        {
            try
            {
                return JsonSerializer.Deserialize<CategoryInfo>((ReadOnlySpan<byte>)plain.Span, Options)
                       ?? throw new TamperedDataException();
            }
            catch (JsonException) { throw new TamperedDataException(); }
        }

        /// <summary>
        /// Writes {"v":1,"password":…,"notes":…,"fields":[…]}. The password goes from the
        /// SecureString to the pinned output through a pinned char array that is wiped
        /// straight afterwards, so no managed string of it is created.
        /// </summary>
        internal static SecureBuffer EncodeSecret(SecureString password, string notes, IEnumerable<CustomField> protectedFields)
        {
            var fields = (protectedFields ?? Enumerable.Empty<CustomField>()).Where(f => f != null).ToList();
            if (fields.Count > 50) throw new ArgumentException("PV-CRD-008: Use at most 50 custom fields.");
            if ((notes?.Length ?? 0) > 100_000) throw new ArgumentException("PV-CRD-011: The notes are longer than 100,000 characters.");
            if ((password?.Length ?? 0) > 4096) throw new ArgumentException("PV-CRD-012: The password is longer than 4096 characters.");

            using var writer = new SecureBufferWriter();
            using (var json = new Utf8JsonWriter(writer))
            {
                json.WriteStartObject();
                json.WriteNumber("v", 1);

                char[] chars = null;
                IntPtr p = IntPtr.Zero;
                try
                {
                    int n = password?.Length ?? 0;
                    chars = GC.AllocateArray<char>(n, pinned: true);
                    if (n > 0)
                    {
                        p = Marshal.SecureStringToGlobalAllocUnicode(password);
                        Marshal.Copy(p, chars, 0, n);
                    }
                    json.WriteString("password", chars.AsSpan(0, n));
                }
                finally
                {
                    if (chars != null) Array.Clear(chars);
                    if (p != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(p);
                }

                json.WriteString("notes", notes ?? string.Empty);
                json.WriteStartArray("fields");
                foreach (var f in fields)
                {
                    string name = (f.Name ?? string.Empty).Trim();
                    if (name.Length == 0 || name.Length > 100 || (f.Value?.Length ?? 0) > 4000)
                        throw new ArgumentException("PV-CRD-010: Custom field names need 1 to 100 characters, values up to 4000.");
                    json.WriteStartObject();
                    json.WriteString("name", name);
                    json.WriteString("value", f.Value ?? string.Empty);
                    json.WriteEndObject();
                }
                json.WriteEndArray();
                json.WriteEndObject();
            }
            return writer.ToSecureBuffer();
        }

        internal static CredentialSecret DecodeSecret(SecureBuffer plain)
        {
            var secret = new CredentialSecret();
            try
            {
                var reader = new Utf8JsonReader((ReadOnlySpan<byte>)plain.Span);
                Expect(ref reader, JsonTokenType.StartObject);
                while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
                {
                    string prop = reader.GetString();
                    reader.Read();
                    switch (prop)
                    {
                        case "v":
                            if (reader.GetInt32() != 1) throw new TamperedDataException();
                            break;
                        case "password":
                            secret.Password.Dispose();
                            secret.Password = ReadSecureString(ref reader);
                            break;
                        case "notes":
                            secret.Notes = reader.GetString() ?? string.Empty;
                            break;
                        case "fields":
                            if (reader.TokenType != JsonTokenType.StartArray) throw new TamperedDataException();
                            while (reader.Read() && reader.TokenType == JsonTokenType.StartObject)
                            {
                                var f = new CustomField { IsProtected = true };
                                while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
                                {
                                    string fp = reader.GetString();
                                    reader.Read();
                                    if (fp == "name") f.Name = reader.GetString() ?? string.Empty;
                                    else if (fp == "value") f.Value = reader.GetString() ?? string.Empty;
                                    else reader.Skip();
                                }
                                secret.Fields.Add(f);
                            }
                            break;
                        default:
                            reader.Skip();
                            break;
                    }
                }
                return secret;
            }
            catch (Exception e) when (e is JsonException || e is InvalidOperationException || e is FormatException)
            {
                secret.Dispose();
                throw new TamperedDataException();
            }
            catch
            {
                secret.Dispose();
                throw;
            }
        }

        private static void Expect(ref Utf8JsonReader reader, JsonTokenType type)
        {
            if (!reader.Read() || reader.TokenType != type) throw new TamperedDataException();
        }

        private static SecureString ReadSecureString(ref Utf8JsonReader reader)
        {
            if (reader.TokenType != JsonTokenType.String) throw new TamperedDataException();
            // An unescaped value never has more UTF-16 chars than its UTF-8 bytes.
            int max = reader.HasValueSequence ? (int)reader.ValueSequence.Length : reader.ValueSpan.Length;
            char[] chars = GC.AllocateArray<char>(max, pinned: true);
            try
            {
                int n = reader.CopyString(chars);
                var s = new SecureString();
                for (int i = 0; i < n; i++) s.AppendChar(chars[i]);
                return s;
            }
            finally
            {
                Array.Clear(chars);
            }
        }
    }
}
