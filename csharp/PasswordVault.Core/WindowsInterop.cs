// Secure Personal Password Vault - security core.
// Small Windows interop helpers: clipboard sequence number, screen-capture exclusion,
// and a watcher for "Windows locked / disconnected / going to sleep".

using System;
using System.Runtime.InteropServices;

namespace PasswordVault.Core
{
    public static class WindowsInterop
    {
        [DllImport("user32.dll")]
        private static extern uint GetClipboardSequenceNumber();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

        private const uint WDA_NONE = 0x0;
        private const uint WDA_EXCLUDEFROMCAPTURE = 0x11;

        /// <summary>
        /// Increments whenever anyone changes the clipboard. Used to clear the clipboard only
        /// if it still holds what we put there. Returns 0 outside Windows.
        /// </summary>
        public static uint ClipboardSequenceNumber => OperatingSystem.IsWindows() ? GetClipboardSequenceNumber() : 0u;

        /// <summary>Excludes a window from screenshots, recording and screen sharing (Windows 10 2004+).</summary>
        public static bool SetCaptureProtection(IntPtr windowHandle, bool enabled)
        {
            if (!OperatingSystem.IsWindows() || windowHandle == IntPtr.Zero) return false;
            return SetWindowDisplayAffinity(windowHandle, enabled ? WDA_EXCLUDEFROMCAPTURE : WDA_NONE);
        }
    }

    /// <summary>
    /// Watches one window for session-lock, disconnect and suspend messages by chaining its
    /// window procedure. The UI polls <see cref="LockRequested"/> on its own thread, so no
    /// callback ever runs PowerShell code on a foreign thread.
    /// </summary>
    public sealed class SessionLockWatcher : IDisposable
    {
        private const int GWLP_WNDPROC = -4;
        private const uint WM_WTSSESSION_CHANGE = 0x02B1;
        private const uint WM_POWERBROADCAST = 0x0218;
        private const int WTS_CONSOLE_DISCONNECT = 0x2;
        private const int WTS_REMOTE_DISCONNECT = 0x4;
        private const int WTS_SESSION_LOCK = 0x7;
        private const int PBT_APMSUSPEND = 0x4;
        private const int NOTIFY_FOR_THIS_SESSION = 0;

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate IntPtr WndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", SetLastError = true)]
        private static extern IntPtr SetWindowLongPtr(IntPtr hWnd, int nIndex, IntPtr newLong);

        [DllImport("user32.dll", EntryPoint = "CallWindowProcW")]
        private static extern IntPtr CallWindowProc(IntPtr prev, IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSRegisterSessionNotification(IntPtr hWnd, int flags);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSUnRegisterSessionNotification(IntPtr hWnd);

        private readonly IntPtr _hwnd;
        private readonly WndProc _proc;      // kept alive for as long as the window uses it
        private IntPtr _previous;
        private volatile bool _lockRequested;
        private volatile string _reason = string.Empty;
        private bool _disposed;

        public SessionLockWatcher(IntPtr windowHandle)
        {
            _hwnd = windowHandle;
            if (!OperatingSystem.IsWindows() || windowHandle == IntPtr.Zero) return;
            _proc = Hook;
            _previous = SetWindowLongPtr(_hwnd, GWLP_WNDPROC, Marshal.GetFunctionPointerForDelegate(_proc));
            WTSRegisterSessionNotification(_hwnd, NOTIFY_FOR_THIS_SESSION);
        }

        public bool LockRequested => _lockRequested;

        /// <summary>SessionLock, ConsoleDisconnect, RemoteDisconnect or Suspend.</summary>
        public string Reason => _reason;

        public void Reset()
        {
            _lockRequested = false;
            _reason = string.Empty;
        }

        private IntPtr Hook(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
        {
            if (msg == WM_WTSSESSION_CHANGE)
            {
                int code = wParam.ToInt32();
                if (code == WTS_SESSION_LOCK) Request("SessionLock");
                else if (code == WTS_CONSOLE_DISCONNECT) Request("ConsoleDisconnect");
                else if (code == WTS_REMOTE_DISCONNECT) Request("RemoteDisconnect");
            }
            else if (msg == WM_POWERBROADCAST && wParam.ToInt32() == PBT_APMSUSPEND)
            {
                Request("Suspend");
            }
            return CallWindowProc(_previous, hWnd, msg, wParam, lParam);
        }

        private void Request(string reason)
        {
            _reason = reason;
            _lockRequested = true;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            if (_previous != IntPtr.Zero)
            {
                WTSUnRegisterSessionNotification(_hwnd);
                SetWindowLongPtr(_hwnd, GWLP_WNDPROC, _previous);
                _previous = IntPtr.Zero;
            }
        }
    }
}
