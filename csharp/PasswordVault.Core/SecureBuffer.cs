// Secure Personal Password Vault - security core.
// SecureBuffer: pinned, zeroable storage for keys and plaintext secrets.

using System;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace PasswordVault.Core
{
    /// <summary>
    /// A fixed-size byte buffer on the pinned object heap, so the garbage collector never
    /// moves it or leaves copies behind. Wiped on <see cref="Dispose"/>. Best effort: it
    /// also tries to lock its pages in RAM so they aren't written to the pagefile.
    /// </summary>
    /// <remarks>
    /// Secrets travel between PowerShell and the core only as SecureBuffer (or SecureString)
    /// objects. ToString() never reveals content or length, so PowerShell module logging
    /// (which records parameter values by ToString) learns nothing.
    /// </remarks>
    public sealed class SecureBuffer : IDisposable
    {
        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

        private readonly byte[] _data;
        private readonly bool _locked;
        private bool _disposed;

        internal SecureBuffer(int length)
        {
            if (length < 0) throw new ArgumentOutOfRangeException(nameof(length));
            _data = GC.AllocateArray<byte>(length, pinned: true);
            _locked = MemoryLock.TryLock(_data);
        }

        /// <summary>Number of bytes held.</summary>
        public int Length => _data.Length;

        /// <summary>True once wiped. A disposed buffer can't be read.</summary>
        public bool IsDisposed => _disposed;

        internal Span<byte> Span
        {
            get { ThrowIfDisposed(); return _data; }
        }

        /// <summary>The pinned array itself, for P/Invoke only. Never hand it out.</summary>
        internal byte[] PinnedArray
        {
            get { ThrowIfDisposed(); return _data; }
        }

        /// <summary>
        /// Converts a SecureString (as produced by WPF's PasswordBox) to strict UTF-8 bytes.
        /// No managed string is created. The transient UTF-16 copies are wiped before returning.
        /// </summary>
        public static SecureBuffer FromSecureString(SecureString value)
        {
            if (value == null) throw new ArgumentNullException(nameof(value));

            IntPtr unmanaged = IntPtr.Zero;
            char[] chars = null;
            try
            {
                unmanaged = Marshal.SecureStringToGlobalAllocUnicode(value);
                int count = value.Length;
                chars = GC.AllocateArray<char>(count, pinned: true);
                Marshal.Copy(unmanaged, chars, 0, count);

                int byteCount = StrictUtf8.GetByteCount(chars, 0, count);
                var buffer = new SecureBuffer(byteCount);
                StrictUtf8.GetBytes(chars, 0, count, buffer._data, 0);
                return buffer;
            }
            catch (EncoderFallbackException)
            {
                throw new ArgumentException("PV-CRY-010: The text contains invalid Unicode characters.");
            }
            finally
            {
                if (chars != null) Array.Clear(chars);
                if (unmanaged != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(unmanaged);
            }
        }

        /// <summary>
        /// Copies bytes into a new SecureBuffer. The caller should wipe its own array afterwards
        /// with <see cref="Wipe(byte[])"/>.
        /// </summary>
        public static SecureBuffer CopyFrom(byte[] source)
        {
            if (source == null) throw new ArgumentNullException(nameof(source));
            var buffer = new SecureBuffer(source.Length);
            source.AsSpan().CopyTo(buffer._data);
            return buffer;
        }

        internal static SecureBuffer CopyFrom(ReadOnlySpan<byte> source)
        {
            var buffer = new SecureBuffer(source.Length);
            source.CopyTo(buffer._data);
            return buffer;
        }

        /// <summary>Zeroes an ordinary byte array.</summary>
        public static void Wipe(byte[] data)
        {
            if (data != null) CryptographicOperations.ZeroMemory(data);
        }

        /// <summary>Constant-time comparison of content (lengths are compared first).</summary>
        public bool ContentEquals(SecureBuffer other)
        {
            if (other == null) return false;
            ThrowIfDisposed();
            other.ThrowIfDisposed();
            return _data.Length == other._data.Length &&
                   CryptographicOperations.FixedTimeEquals(_data, other._data);
        }

        public void Dispose()
        {
            if (_disposed) return;
            CryptographicOperations.ZeroMemory(_data);
            if (_locked) MemoryLock.Unlock(_data);
            _disposed = true;
        }

        public override string ToString() => "SecureBuffer";

        private void ThrowIfDisposed()
        {
            if (_disposed) throw new ObjectDisposedException("SecureBuffer");
        }
    }

    /// <summary>Best-effort page locking (VirtualLock on Windows). Failure is not an error.</summary>
    internal static class MemoryLock
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualLock(IntPtr address, UIntPtr size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualUnlock(IntPtr address, UIntPtr size);

        internal static bool TryLock(byte[] pinned)
        {
            if (pinned.Length == 0 || !OperatingSystem.IsWindows()) return false;
            try { return VirtualLock(Marshal.UnsafeAddrOfPinnedArrayElement(pinned, 0), (UIntPtr)pinned.Length); }
            catch { return false; }
        }

        internal static void Unlock(byte[] pinned)
        {
            if (pinned.Length == 0 || !OperatingSystem.IsWindows()) return;
            try { VirtualUnlock(Marshal.UnsafeAddrOfPinnedArrayElement(pinned, 0), (UIntPtr)pinned.Length); }
            catch { /* best effort */ }
        }
    }
}
