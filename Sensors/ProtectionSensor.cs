using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Watchtower;

public static class ProtectionSensor
{
    const string Defender = "Microsoft Defender", Signatures = "Defender signatures", Firewall = "Windows Firewall";
    const string Manual = "Open Windows Security → Virus & threat protection → Protection updates.";
    const string Standard = @"root\StandardCimv2";
    private static int updating;

    public static List<Health> Check()
    {
        List<Health> result = [];
        try
        {
            var status = ReadDefender();
            result.Add(status.Protection());
            result.Add(status.SignatureStatus());
        }
        catch (Exception e)
        {
            result.Add(Unavailable(Defender, e));
            result.Add(new(Signatures, "limited", "Version and age unavailable. " + Manual));
        }
        try { result.Add(ReadFirewall()); }
        catch (Exception e) { result.Add(Unavailable(Firewall, e)); }
        return result;
    }

    private static Health Unavailable(string source, Exception e) => new(source, "limited",
        $"Windows status unavailable (0x{e.HResult:X8}). Check the active provider in Windows Security.");

    internal sealed record DefenderStatus(string Mode, bool? Service, bool? Antivirus, bool? RealTime,
        bool? Tamper, string? Signature, uint? Age, bool? Outdated, string? Platform)
    {
        internal bool Active => Service == true && Antivirus == true &&
            string.Equals(Mode, "Normal", StringComparison.OrdinalIgnoreCase);

        internal Health Protection()
        {
            static string State(bool? enabled) => enabled switch { true => "on", false => "off", null => "unknown" };
            string details = $"{Mode} · service {State(Service)} · antivirus {State(Antivirus)} · real-time {State(RealTime)} · tamper protection {State(Tamper)}";
            if (!Active) details += ". Verify your active antivirus in Windows Security.";
            return new(Defender, Active && RealTime == true && Tamper == true ? "ok" : "limited", details);
        }

        internal Health SignatureStatus()
        {
            string age = Age switch
            {
                null => "age unknown",
                >= 65535 => "no recorded update",
                0 => "less than 1 day old",
                1 => "1 day old",
                _ => $"{Age} days old"
            };
            bool known = !string.IsNullOrWhiteSpace(Signature) && Signature != "0.0.0.0";
            bool fresh = known && Age < 3 && Outdated != true;
            string detail = $"{(known ? Signature : "Version unavailable")} · {age}";
            if (Outdated == true) detail += " · Defender reports out of date";
            return new(Signatures, fresh ? "ok" : "limited", detail);
        }
    }

    internal static DefenderStatus ReadDefender()
    {
        var d = Query(@"root\Microsoft\Windows\Defender", """
            SELECT AMRunningMode, AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled,
                   IsTamperProtected, AntivirusSignatureVersion, AntivirusSignatureAge,
                   DefenderSignaturesOutOfDate, AMProductVersion FROM MSFT_MpComputerStatus
            """).Single();
        return new(d.GetValueOrDefault("AMRunningMode") as string ?? "Mode unavailable",
            d.GetValueOrDefault("AMServiceEnabled") as bool?, d.GetValueOrDefault("AntivirusEnabled") as bool?,
            d.GetValueOrDefault("RealTimeProtectionEnabled") as bool?, d.GetValueOrDefault("IsTamperProtected") as bool?,
            d.GetValueOrDefault("AntivirusSignatureVersion") as string, d.GetValueOrDefault("AntivirusSignatureAge") as uint?,
            d.GetValueOrDefault("DefenderSignaturesOutOfDate") as bool?, d.GetValueOrDefault("AMProductVersion") as string);
    }

    private static Health ReadFirewall()
    {
        var profiles = Query(Standard, "SELECT Name, Enabled, DisabledInterfaceAliases FROM MSFT_NetFirewallProfile", true);
        string[] names = ["Public", "Private", "Domain"];
        var active = new HashSet<int>();
        try
        {
            foreach (var row in Query(Standard, "SELECT NetworkCategory FROM MSFT_NetConnectionProfile"))
                if (row["NetworkCategory"] != null) active.Add(Convert.ToInt32(row["NetworkCategory"]));
        }
        catch (Exception) { /* Keep the effective profile settings if network identification fails. */ }

        bool? service = null;
        try
        {
            service = Query(@"root\cimv2", "SELECT Started FROM Win32_Service WHERE Name='MpsSvc'")
                .SingleOrDefault()?["Started"] as bool?;
        }
        catch (Exception) { /* Independent of policy retrieval. */ }
        bool enabled = service == true;
        var details = new List<string>();
        if (!enabled) details.Add(service == false ? "Service stopped" : "Service status unknown");
        for (int i = 0; i < names.Length; i++)
        {
            var p = profiles.FirstOrDefault(x => Equals(x["Name"], names[i]));
            string state = p?["Enabled"] switch { (ushort)1 => "on", (ushort)0 => "off", _ => "unknown" };
            bool exclusions = p?["DisabledInterfaceAliases"] is string[] interfaces &&
                interfaces.Any(a => !string.IsNullOrWhiteSpace(a) && a != "NotConfigured");
            enabled &= state == "on" && !exclusions;
            details.Add($"{names[i]} {state}" + (active.Contains(i) ? " (active)" : "") +
                (exclusions ? " · interface exclusions" : ""));
        }
        if (active.Count == 0) details.Add("Active network unknown");
        return new(Firewall, enabled && active.Count > 0 ? "ok" : "limited", string.Join(" · ", details));
    }

    private static List<Dictionary<string, object?>> Query(string scope, string wql, bool effectivePolicy = false)
    {
        using var search = new ManagementObjectSearcher(scope, wql);
        search.Options.Timeout = TimeSpan.FromSeconds(5);
        search.Options.Rewindable = false;
        if (effectivePolicy) search.Options.Context.Add("PolicyStore", "ActiveStore");
        using var results = search.Get();
        var rows = new List<Dictionary<string, object?>>();
        foreach (ManagementObject item in results)
        {
            using (item)
                rows.Add(item.Properties.Cast<PropertyData>().ToDictionary(p => p.Name, p => (object?)p.Value,
                    StringComparer.OrdinalIgnoreCase));
        }
        return rows;
    }

    // Only the explicit user action calls this method. No shell, runas verb,
    // custom source, policy change or update check from the health poller.
    public static async Task<string> UpdateSignaturesAsync()
    {
        if (Interlocked.Exchange(ref updating, 1) != 0)
            throw new InvalidOperationException("A signature update is already in progress.");
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("The Defender command requires administrator access. " + Manual);

            using var process = await Task.Run(StartUpdate).ConfigureAwait(false);
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            try { await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                // Terminate only the command launched here, never the Defender service.
                try { if (!process.HasExited) process.Kill(); }
                catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
                throw new TimeoutException("Defender did not respond within 3 minutes. Verify update status. " + Manual);
            }
            if (process.ExitCode != 0)
                throw new InvalidOperationException($"Defender update failed (0x{process.ExitCode:X8}). " + Manual);
            return "Defender completed the security intelligence check. It may already have been up to date.";
        }
        finally { Volatile.Write(ref updating, 0); }
    }

    private static Process StartUpdate()
    {
        DefenderStatus status;
        try { status = ReadDefender(); }
        catch (Exception e) { throw new InvalidOperationException("Cannot verify Defender status. " + Manual, e); }
        if (!status.Active) throw new InvalidOperationException("Defender is not the active antivirus. Check Windows Security.");

        // Keep a read lock through CreateProcess to prevent file replacement.
        using var executable = OpenUpdater(status.Platform);
        VerifySignature(executable, cacheOnly: false);
        var start = new ProcessStartInfo(executable.Name)
        {
            WorkingDirectory = Path.GetDirectoryName(executable.Name)!,
            UseShellExecute = false, CreateNoWindow = true,
            ArgumentList = { "-SignatureUpdate" }
        };
        start.Environment["PATH"] = Environment.SystemDirectory;
        return Process.Start(start) ?? throw new InvalidOperationException("Defender did not start. " + Manual);
    }

    internal static FileStream OpenUpdater(string? platform)
    {
        const string exe = "MpCmdRun.exe";
        var data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var files = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        // Prefer the version Windows reports as active. Accept only a canonical
        // 4-part version and never follow the CurrentVersion junction.
        string? target = null;
        if (Version.TryParse(platform, out var v) && v.Revision >= 0 && v.ToString() == platform && data.Length > 0)
            target = Path.Combine(data, "Microsoft", "Windows Defender", "Platform", v + "-0", exe);
        if (!File.Exists(target)) target = Path.Combine(files, "Windows Defender", exe);
        if (!Path.IsPathFullyQualified(target) || !File.Exists(target) ||
            !string.Equals(Path.GetPathRoot(target), Path.GetPathRoot(Environment.SystemDirectory), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Installed Defender update tool unavailable. " + Manual);

        var file = new FileInfo(target);
        for (var dir = file.Directory; dir?.Parent != null; dir = dir.Parent)
            ValidatePath(dir, dir.GetAccessControl(), string.Equals(dir.FullName, data, StringComparison.OrdinalIgnoreCase));
        ValidatePath(file, file.GetAccessControl(), false);
        return file.Open(FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    private static void ValidatePath(FileSystemInfo entry, FileSystemSecurity access, bool sharedRoot)
    {
        // SYSTEM, Administrators and TrustedInstaller. Reject permissive or
        // user-owned installations even if the executable is correctly signed.
        static bool Trusted(IdentityReference? owner) => owner?.Value is "S-1-5-18" or "S-1-5-32-544" or
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        const FileSystemRights mutation = FileSystemRights.Delete | FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership | FileSystemRights.DeleteSubdirectoriesAndFiles |
            (FileSystemRights)0x50000000; // GENERIC_WRITE, GENERIC_ALL
        // ProgramData permits sibling creation, but must not allow deletion of
        // the already-existing protected Microsoft subtree.
        var forbidden = sharedRoot ? mutation : mutation | FileSystemRights.Write;
        if ((entry.Attributes & FileAttributes.ReparsePoint) != 0 ||
            !Trusted(access.GetOwner(typeof(SecurityIdentifier))) ||
            new RawSecurityDescriptor(access.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl == null ||
            access.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Any(rule =>
                rule.AccessControlType == AccessControlType.Allow && !Trusted(rule.IdentityReference) &&
                !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) && (rule.FileSystemRights & forbidden) != 0))
            throw new InvalidOperationException("Could not verify the Defender installation path. " + Manual);
    }

    // Authenticode validates the actual executable. Check the *verified*
    // signer's chain against Windows' Microsoft root policy as a separate step.
    internal static void VerifySignature(FileStream file, bool cacheOnly)
    {
        Guid action = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        var input = new TrustFile
        {
            Size = Marshal.SizeOf<TrustFile>(), Handle = file.SafeFileHandle.DangerousGetHandle(),
            Path = Marshal.StringToCoTaskMemUni(file.Name)
        };
        var verify = new TrustData
        {
            Size = Marshal.SizeOf<TrustData>(), UI = 2, Choice = 1, Action = 1,
            // Offline validation is only used by read-only diagnostics tests.
            Flags = 0x2000 | (cacheOnly ? 0x1000 : 0x80),
            File = Marshal.AllocHGlobal(input.Size)
        };
        try
        {
            Marshal.StructureToPtr(input, verify.File, false);
            int error = WinVerifyTrust(-1, ref action, ref verify);
            if (error != 0)
                throw new InvalidOperationException($"Could not verify Microsoft's Defender updater (0x{error:X8}). " + Manual);
            if (verify.State == 0 || !MicrosoftRoot(verify.State) ||
                !string.Equals(FileVersionInfo.GetVersionInfo(file.Name).OriginalFilename, "MpCmdRun.exe", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Could not verify the Defender executable and its Microsoft signer. " + Manual);
        }
        finally
        {
            verify.Action = 2;
            WinVerifyTrust(-1, ref action, ref verify);
            Marshal.FreeHGlobal(verify.File);
            Marshal.FreeCoTaskMem(input.Path);
            GC.KeepAlive(file);
        }
    }

    private static bool MicrosoftRoot(nint state)
    {
        var provider = WTHelperProvDataFromStateData(state);
        var ptr = provider == 0 ? 0 : WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if (ptr == 0 || Marshal.ReadInt32(ptr) < Marshal.SizeOf<Signer>()) return false;
        var signer = Marshal.PtrToStructure<Signer>(ptr);
        var result = new PolicyStatus { Size = Marshal.SizeOf<PolicyStatus>() };
        return signer.Chain != 0 && signer.Error == 0 &&
            CertVerifyCertificateChainPolicy(7, signer.Chain, 0, ref result) && result.Error == 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustFile { public int Size; public nint Path, Handle, Subject; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public int Size;
        public nint Callback, SipClient;
        public int UI, Revocation, Choice;
        public nint File;
        public int Action;
        public nint State, Url;
        public int Flags, Context;
        public nint Settings;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Signer
    {
        public int Size, TimeLow, TimeHigh, Count;
        public nint Certificates;
        public int Type;
        public nint SignerInfo;
        public int Error, Countersigners;
        public nint Counter, Chain;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct PolicyStatus { public int Size, Error, Chain, Element; public nint Extra; }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(nint window, ref Guid action, ref TrustData data);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint WTHelperProvDataFromStateData(nint state);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint WTHelperGetProvSignerFromChain(nint provider, int index, int counterSigner, int counterIndex);
    [DllImport("crypt32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CertVerifyCertificateChainPolicy(nint policy, nint chain, nint options, ref PolicyStatus status);
}
