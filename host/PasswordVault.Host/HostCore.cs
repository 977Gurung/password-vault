// Password Vault release host - runs src\Main.ps1 in an embedded PowerShell runspace.
//
// Everything that touches System.Management.Automation lives in this class, so Program.Main
// can set the telemetry opt-out before any PowerShell type is loaded.

using System;
using System.Collections.Generic;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Runtime.CompilerServices;
using System.Threading;

namespace PasswordVault.Host
{
    public sealed class HostOptions
    {
        public bool SelfTest { get; set; }
        public string ReportPath { get; set; }

        /// <summary>Accepts --self-test and --report &lt;file&gt;. Anything else is refused (PV-HOST-001).</summary>
        public static HostOptions Parse(string[] args)
        {
            var o = new HostOptions();
            for (int i = 0; i < (args?.Length ?? 0); i++)
            {
                string a = args[i];
                if (string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase)) o.SelfTest = true;
                else if (string.Equals(a, "--report", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length) o.ReportPath = args[++i];
                else throw new HostException(1, "PV-HOST-001: Unknown option. Use no options to start Password Vault, or --self-test [--report <file>].");
            }
            return o;
        }
    }

    public static class HostCore
    {
        private static bool IsSignatureProblem(Exception ex)
        {
            for (var e = ex; e != null; e = e.InnerException)
            {
                if (e is PSSecurityException) return true;
                if (e is RuntimeException re && (re.ErrorRecord?.FullyQualifiedErrorId?.Contains("UnauthorizedAccess") ?? false)) return true;
            }
            return false;
        }

        /// <summary>Exception chain (type and message) plus the script position, for start-up diagnostics.</summary>
        public static string Describe(Exception ex)
        {
            var sb = new System.Text.StringBuilder();
            int depth = 0;
            for (var e = ex; e != null && depth < 6; e = e.InnerException, depth++)
            {
                sb.Append(depth == 0 ? "" : "  caused by ").Append(e.GetType().Name).Append(": ").AppendLine(e.Message.Trim());
                if (e is IContainsErrorRecord c && c.ErrorRecord?.InvocationInfo != null)
                {
                    var ii = c.ErrorRecord.InvocationInfo;
                    if (!string.IsNullOrEmpty(ii.ScriptName)) sb.Append("  at ").Append(System.IO.Path.GetFileName(ii.ScriptName)).Append(" line ").Append(ii.ScriptLineNumber).Append(": ").AppendLine((ii.Line ?? "").Trim());
                    if (!string.IsNullOrEmpty(c.ErrorRecord.ScriptStackTrace)) sb.Append("  stack: ").AppendLine(c.ErrorRecord.ScriptStackTrace.Split('\n')[0].Trim());
                }
            }
            return sb.ToString().TrimEnd();
        }

        /// <summary>
        /// Verifies the on-disk files, unseals the scripts from the EXE into an owner-only temporary
        /// folder, runs them (with the install folder as the app root, so bin\, lib\, config\ and
        /// the data folder resolve there), and deletes the temporary folder afterwards.
        /// </summary>
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static int ExecuteSealed(string installDir, byte[] sealedBlob, byte[] key, string expectedManifestSha256, bool requireSignatures, HostOptions options, Action<string> output)
        {
            AppIntegrity.Verify(installDir, expectedManifestSha256);
            string scriptRoot = CodeSeal.UnsealToTemp(sealedBlob, key);
            try { return RunMain(scriptRoot, installDir, requireSignatures, options, output); }
            finally { CodeSeal.CleanUp(scriptRoot); }
        }

        /// <summary>
        /// Verifies the app files under <paramref name="root"/> and runs the scripts from there
        /// (loose layout, used for the host's own tests, not the release). See <see cref="ExecuteSealed"/>.
        /// </summary>
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static int Execute(string root, string expectedManifestSha256, bool requireSignatures, HostOptions options, Action<string> output)
        {
            AppIntegrity.Verify(root, expectedManifestSha256);
            return RunMain(root, root, requireSignatures, options, output);
        }

        /// <summary>
        /// Runs src\Main.ps1 from <paramref name="scriptRoot"/> on the calling thread (STA on Windows,
        /// so WPF works), with <paramref name="appRoot"/> as the app root for binaries and data.
        /// </summary>
        private static int RunMain(string scriptRoot, string appRoot, bool requireSignatures, HostOptions options, Action<string> output)
        {
            string main = Path.Combine(scriptRoot, "src", "Main.ps1");
            Environment.SetEnvironmentVariable("PV_APP_ROOT", appRoot);
            // CreateDefault (not CreateDefault2): the built-in commands (Split-Path, Get-Content,
            // ConvertTo-Json...) are loaded straight from the bundled assemblies, instead of being
            // found later through PowerShell's module folders, which a packaged app may not have.
            var iss = InitialSessionState.CreateDefault();
            // The scripts come from the sealed, authenticated package inside the (signed) EXE, not
            // as individually-signed files, so the process policy is Bypass: their integrity is
            // the AES-GCM seal plus the EXE's own signature, checked before they ever run. A machine
            // Group Policy (AllSigned/WDAC) still takes precedence; on such a machine the sealed
            // scripts, being unsigned, are refused (PV-HOST-004) - see the security assessment.
            if (OperatingSystem.IsWindows())
            {
                iss.ExecutionPolicy = Microsoft.PowerShell.ExecutionPolicy.Bypass;
                iss.ApartmentState = ApartmentState.STA;
            }
            iss.ThreadOptions = PSThreadOptions.UseCurrentThread;

            using var runspace = RunspaceFactory.CreateRunspace(iss);
            runspace.Open();
            using var ps = PowerShell.Create();
            ps.Runspace = runspace;
            ps.AddCommand(main);
            if (options.SelfTest) ps.AddParameter("SelfTest");

            ps.Streams.Information.DataAdded += (s, e) => output(Convert.ToString(ps.Streams.Information[e.Index].MessageData));
            ps.Streams.Error.DataAdded += (s, e) => output("ERROR: " + ps.Streams.Error[e.Index].Exception?.Message);

            try
            {
                ps.Invoke();
            }
            catch (Exception ex) when (IsSignatureProblem(ex))
            {
                throw new HostException(4, "PV-HOST-004: Windows policy on this PC (AllSigned or Application Control) blocked Password Vault's scripts. This machine requires every script to be individually signed, which the packaged build does not provide. Run it on a PC without that policy, or ask an administrator to allow it.\n\n" + Describe(ex));
            }
            catch (Exception ex)
            {
                // Start-up failures happen before any vault is opened, so the details hold no
                // secrets: show them, so the cause can be found.
                throw new HostException(10, "PV-HOST-010: Password Vault could not start.\n\n" + Describe(ex));
            }

            object last = runspace.SessionStateProxy.GetVariable("LASTEXITCODE");
            if (last is int code) return code;
            return ps.HadErrors ? 1 : 0;
        }
    }
}
