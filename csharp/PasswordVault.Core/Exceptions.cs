// Secure Personal Password Vault - security core.
// Exception types. Messages are fixed text with a PV-CRY code. They never carry data.

using System;
using System.Security.Cryptography;

namespace PasswordVault.Core
{
    /// <summary>Base type for all security-core failures.</summary>
    public class VaultSecurityException : CryptographicException
    {
        public VaultSecurityException(string message) : base(message) { }
        public override string StackTrace => null;   // keep internals out of logs and dialogs
    }

    /// <summary>The master password didn't unwrap the vault key (or the header was altered).</summary>
    public sealed class InvalidMasterPasswordException : VaultSecurityException
    {
        public InvalidMasterPasswordException() : base("PV-CRY-001: The master password is incorrect.") { }
    }

    /// <summary>Authenticated decryption failed: the data was modified, truncated or moved.</summary>
    public sealed class TamperedDataException : VaultSecurityException
    {
        public TamperedDataException() : base("PV-CRY-002: Encrypted data failed its integrity check.") { }
    }

    /// <summary>The session was locked. Its keys have been wiped.</summary>
    public sealed class VaultLockedException : VaultSecurityException
    {
        public VaultLockedException() : base("PV-CRY-003: The vault is locked.") { }
    }

    /// <summary>KDF parameters are outside the allowed range (protects against downgrades).</summary>
    public sealed class KdfParameterException : VaultSecurityException
    {
        public KdfParameterException(string code) : base(code) { }
    }

    /// <summary>The vault key has reached its encryption budget and must be rotated.</summary>
    public sealed class KeyRotationRequiredException : VaultSecurityException
    {
        public KeyRotationRequiredException() : base("PV-CRY-004: The vault key must be rotated before more data can be encrypted.") { }
    }

    /// <summary>The native crypto library is missing, or failed its start-up self-test.</summary>
    public sealed class CryptoUnavailableException : VaultSecurityException
    {
        public CryptoUnavailableException(string code) : base(code) { }
    }

    /// <summary>The vault header is malformed (wrong field sizes or version).</summary>
    public sealed class InvalidVaultHeaderException : VaultSecurityException
    {
        public InvalidVaultHeaderException() : base("PV-CRY-005: The vault header is invalid.") { }
    }
}
