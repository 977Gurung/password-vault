// Password Vault release host - entry point.
//
// Order matters:
//   1. Turn off PowerShell telemetry and the update check, before any PowerShell type loads
//      (spec 8: no telemetry, no external connectivity).
//   2. Restrict DLL loading to the app folder and System32 (no DLL planting from the
//      current directory or PATH).
//   3. Check the app files against the integrity record embedded at build time.
//   4. Run src\Main.ps1 in an embedded PowerShell 7.6 on this STA thread.
// Nothing secret is stored in this executable (spec rule 10): only a public hash and a flag.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;

namespace PasswordVault.Host
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            Environment.SetEnvironmentVariable("POWERSHELL_TELEMETRY_OPTOUT", "1");
            Environment.SetEnvironmentVariable("POWERSHELL_UPDATECHECK", "Off");
            NativeMethods.HardenDllSearch();

            HostOptions options = null;
            var lines = new List<string>();
            int code;
            try
            {
                options = HostOptions.Parse(args);
                if (options.SelfTest) NativeMethods.TryAttachParentConsole();
                Action<string> output = line =>
                {
                    lines.Add(line);
                    if (options.SelfTest) Console.WriteLine(line);
                };
                code = HostCore.ExecuteSealed(AppContext.BaseDirectory, BuildInfo.SealedCode, BuildInfo.SealKey,
                    BuildInfo.ManifestSha256, BuildInfo.RequireSignatures, options, output);
            }
            catch (HostException ex)
            {
                code = ex.ExitCode;
                lines.Add(ex.Message);
                if (options?.SelfTest == true) Console.WriteLine(ex.Message);
                else NativeMethods.ShowError(ex.Message);
            }
            catch (Exception ex)
            {
                // Show only the type: messages from the runtime could carry paths or data.
                code = 10;
                string msg = $"PV-HOST-010: Password Vault could not start ({ex.GetType().Name}).";
                lines.Add(msg);
                if (options?.SelfTest == true) Console.WriteLine(msg);
                else NativeMethods.ShowError(msg);
            }

            if (!string.IsNullOrEmpty(options?.ReportPath))
            {
                try { File.WriteAllLines(options.ReportPath, lines.Append($"EXIT {code}")); }
                catch (Exception) { if (code == 0) code = 11; }
            }
            return code;
        }
    }

    internal static class BuildInfo
    {
        private static string Meta(string key) =>
            typeof(Program).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().FirstOrDefault(a => a.Key == key)?.Value ?? string.Empty;

        public static string ManifestSha256 => Meta("PVAppManifestSha256");

        public static bool RequireSignatures => string.Equals(Meta("PVRequireSignatures"), "true", StringComparison.OrdinalIgnoreCase);

        /// <summary>The key for the sealed scripts, embedded at build time (Base64).</summary>
        public static byte[] SealKey
        {
            get
            {
                string b64 = Meta("PVSealKey");
                if (string.IsNullOrEmpty(b64)) throw new HostException(5, "PV-HOST-005: This copy of Password Vault was not built correctly (no program package key). Reinstall it.");
                return Convert.FromBase64String(b64);
            }
        }

        /// <summary>The sealed scripts, embedded in the EXE as the "PasswordVault.sealed" resource.</summary>
        public static byte[] SealedCode
        {
            get
            {
                var asm = typeof(Program).Assembly;
                using var s = asm.GetManifestResourceStream("PasswordVault.sealed");
                if (s == null) throw new HostException(5, "PV-HOST-005: This copy of Password Vault is missing its program package. Reinstall it.");
                using var ms = new MemoryStream();
                s.CopyTo(ms);
                return ms.ToArray();
            }
        }
    }

    internal static class NativeMethods
    {
        private const uint LOAD_LIBRARY_SEARCH_APPLICATION_DIR = 0x00000200;
        private const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;
        private const uint LOAD_LIBRARY_SEARCH_USER_DIRS = 0x00000400;
        private const int ATTACH_PARENT_PROCESS = -1;
        private const uint MB_ICONERROR = 0x10;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetDefaultDllDirectories(uint directoryFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetDllDirectoryW(string pathName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AttachConsole(int processId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

        public static void HardenDllSearch()
        {
            if (!OperatingSystem.IsWindows()) return;
            SetDllDirectoryW(string.Empty);    // remove the current directory from the search path
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_USER_DIRS);
        }

        public static void TryAttachParentConsole()
        {
            if (OperatingSystem.IsWindows()) AttachConsole(ATTACH_PARENT_PROCESS);
        }

        public static void ShowError(string message)
        {
            if (OperatingSystem.IsWindows()) MessageBoxW(IntPtr.Zero, message, "Password Vault", MB_ICONERROR);
            else Console.Error.WriteLine(message);
        }
    }
}
