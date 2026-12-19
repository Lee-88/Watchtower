using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Watchtower;

/// A narrowly scoped auditpol /get. Only call after native user confirmation.
/// No arguments come from the dashboard. The returned flags are a point-in-time
/// reading, independent of subscriptions, per-user policy and folder audit entries.
internal static class AuditSnapshot
{
    private const string Untrusted = "Windows tools could not be verified. The settings check was cancelled.";
    private const string Invalid = "Windows did not return four readable settings. Check the audit policy in an administrator terminal.";

    // No profile, module import, shell redirection, temporary report, clipboard or
    // arbitrary path. SystemDirectory comes from Windows inside both processes.
    private const string Request = """
        $ErrorActionPreference = 'Stop'
        $PSModuleAutoLoadingPreference = 'None'
        $policy = [IO.Path]::Combine([Environment]::SystemDirectory, 'auditpol.exe')
        $lines = @(& $policy /get '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030},{0CCE9224-69AE-11D9-BED3-505054503030},{0CCE9244-69AE-11D9-BED3-505054503030},{0CCE921D-69AE-11D9-BED3-505054503030}' /r)
        if ($LASTEXITCODE -ne 0) { exit 10 }
        """;

    // /get /r normally returns six columns. Validate the exact English labels.
    // If a numeric column is present it must agree. Never guess unknown values.
    internal const string ParseReport = """
        $shifts = @{
          '{0CCE9215-69AE-11D9-BED3-505054503030}' = 0
          '{0CCE9224-69AE-11D9-BED3-505054503030}' = 2
          '{0CCE9244-69AE-11D9-BED3-505054503030}' = 4
          '{0CCE921D-69AE-11D9-BED3-505054503030}' = 6
        }
        $settings = @{'No Auditing'=0; 'Success'=1; 'Failure'=2; 'Success and Failure'=3}
        $header = 'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting'
        $width = 0
        $machine = ''
        $result = 0x575400
        foreach ($line in $lines) {
          if ([string]::IsNullOrWhiteSpace($line)) { continue }
          if ($line.Length -gt 2048) { exit 11 }
          $row = $line.Trim().Split(',')
          if ($width -eq 0) {
            if ($line.Trim() -notin @($header, ($header+',Setting Value'))) { exit 11 }
            $width = $row.Length
            continue
          }
          if ($row.Length -ne $width -or !$row[0] -or $row[1] -ne 'System' -or !$row[2] -or $row[5]) { exit 11 }
          if (!$machine) { $machine = $row[0] }
          if ($machine -ne $row[0] -or !$shifts.ContainsKey($row[3]) -or !$settings.ContainsKey($row[4])) { exit 11 }
          $n = $settings[$row[4]]
          if ($width -eq 7 -and $row[6] -ne [string]$n) { exit 11 }
          $result = $result -bor ($n -shl $shifts[$row[3]])
          $shifts.Remove($row[3])
        }
        if ($shifts.Count -ne 0) { exit 11 }
        exit $result
        """;

    // A successful reply encodes exactly four two-bit flags, ordered as
    // Logon, File Share, Detailed File Share and File System. Never accept
    // a generic zero exit code or treat an error as four disabled policies.
    internal static uint[] Decode(int code)
    {
        if ((code & ~255) != 0x575400)
            throw new InvalidOperationException(code == 11
                ? "Windows returned an unfamiliar audit report. This check supports English system reports."
                : Invalid);
        return [(uint)code & 3, (uint)(code >> 2) & 3, (uint)(code >> 4) & 3, (uint)(code >> 6) & 3];
    }

    internal static async Task<uint[]> CheckAsync()
    {
        try
        {
            return await Task.Run(RunAsync).WaitAsync(TimeSpan.FromMinutes(2)).ConfigureAwait(false);
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            throw new OperationCanceledException("Windows permission was declined. No settings were changed.");
        }
        catch (TimeoutException)
        {
            throw new TimeoutException("The settings check timed out. No result was applied.");
        }
        catch (Exception e) when (e is Win32Exception or IOException or UnauthorizedAccessException or
            System.Security.SecurityException or EntryPointNotFoundException)
        {
            throw new InvalidOperationException("Windows could not run the read-only audit check.");
        }
    }

    private static async Task<uint[]> RunAsync()
    {
        using var shell = OpenSystemTool(true);
        using var policy = OpenSystemTool(false);
        var start = new ProcessStartInfo(shell.Name)
        {
            WorkingDirectory = Environment.SystemDirectory, UseShellExecute = true, Verb = "runas",
            WindowStyle = ProcessWindowStyle.Normal,
            ArgumentList = { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", Request + "\n" + ParseReport }
        };
        using var child = Process.Start(start) ?? throw new InvalidOperationException(Invalid);
        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
        return Decode(child.ExitCode);
    }

    internal static FileStream OpenSystemTool(bool shell)
    {
        string system = Environment.SystemDirectory;
        string os = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!Environment.Is64BitProcess || !Path.IsPathFullyQualified(os) || os.StartsWith(@"\\") ||
            !system.Equals(Path.Combine(os, "System32"), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(Untrusted);
        var file = new FileInfo(Path.Combine(system, shell ? @"WindowsPowerShell\v1.0\powershell.exe" : "auditpol.exe"));
        for (var dir = file.Directory; dir?.Parent != null; dir = dir.Parent)
            Validate(dir, dir.GetAccessControl());
        Validate(file, file.GetAccessControl());
        var stream = file.Open(FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (!HasWindowsSignature(stream)) throw new InvalidOperationException(Untrusted);
            return stream;
        }
        catch { stream.Dispose(); throw; }
    }

    private static void Validate(FileSystemInfo entry, FileSystemSecurity acl)
    {
        static bool SystemOwner(IdentityReference? id) => id?.Value is "S-1-5-18" or "S-1-5-32-544" or
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        const FileSystemRights writes = FileSystemRights.Write | FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership | (FileSystemRights)0x50000000;
        if ((entry.Attributes & FileAttributes.ReparsePoint) != 0 ||
            !SystemOwner(acl.GetOwner(typeof(SecurityIdentifier))) ||
            new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl == null ||
            acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Any(r =>
                r.AccessControlType == AccessControlType.Allow && !SystemOwner(r.IdentityReference) &&
                !r.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) && (r.FileSystemRights & writes) != 0))
            throw new InvalidOperationException(Untrusted);
    }

    // Inbox tools are signed via the Windows catalog, often without an embedded
    // signature. Verify membership by SHA-256 and validate the Microsoft chain
    // offline while the exact files remain locked against write and replacement.
    internal static bool HasWindowsSignature(FileStream file)
    {
        if (!CryptCATAdminAcquireContext2(out var admin, 0, "SHA256", 0, 0)) return false;
        nint catalog = 0;
        try
        {
            var hash = new byte[32];
            int size = hash.Length;
            var handle = file.SafeFileHandle.DangerousGetHandle();
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, hash, 0) || size != hash.Length) return false;
            catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, 0);
            var name = new CatalogName { Size = Marshal.SizeOf<CatalogName>() };
            if (catalog == 0 || !CryptCATCatalogInfoFromContext(catalog, ref name, 0)) return false;
            var member = new CatalogMember
            {
                Size = Marshal.SizeOf<CatalogMember>(), CatalogPath = name.Path,
                MemberTag = Convert.ToHexString(hash), FilePath = file.Name, File = handle, Admin = admin
            };
            return VerifyMember(member);
        }
        finally
        {
            if (catalog != 0) CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            CryptCATAdminReleaseContext(admin, 0);
            GC.KeepAlive(file);
        }
    }

    private static bool VerifyMember(CatalogMember member)
    {
        Guid action = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        var data = new TrustData
        {
            Size = Marshal.SizeOf<TrustData>(), UI = 2, Choice = 2, Action = 1,
            Flags = 0x3000, Member = Marshal.AllocHGlobal(member.Size)
        };
        try
        {
            Marshal.StructureToPtr(member, data.Member, false);
            try
            {
                if (WinVerifyTrust(-1, ref action, ref data) != 0 || data.State == 0) return false;
                nint provider = WTHelperProvDataFromStateData(data.State);
                nint ptr = provider == 0 ? 0 : WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
                if (ptr == 0 || Marshal.ReadInt32(ptr) < Marshal.SizeOf<Signer>()) return false;
                var signer = Marshal.PtrToStructure<Signer>(ptr);
                var status = new ChainResult { Size = Marshal.SizeOf<ChainResult>() };
                return signer.Error == 0 && signer.Chain != 0 &&
                    CertVerifyCertificateChainPolicy(7, signer.Chain, 0, ref status) && status.Error == 0;
            }
            finally
            {
                data.Action = 2;
                WinVerifyTrust(-1, ref action, ref data);
                Marshal.DestroyStructure<CatalogMember>(data.Member);
            }
        }
        finally { Marshal.FreeHGlobal(data.Member); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogName
    {
        public int Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Path;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogMember
    {
        public int Size, Version;
        public string CatalogPath, MemberTag, FilePath;
        public nint File, Hash;
        public int HashLength;
        public nint Context, Admin;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public int Size;
        public nint Callback, Sip;
        public int UI, Revocation, Choice;
        public nint Member;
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
    private struct ChainResult { public int Size, Error, Chain, Element; public nint Extra; }

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminAcquireContext2(out nint admin, nint guid, string algorithm, nint policy, int flags);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(nint admin, nint file, ref int length, [Out] byte[] hash, int flags);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint CryptCATAdminEnumCatalogFromHash(nint admin, byte[] hash, int length, int flags, nint previous);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATCatalogInfoFromContext(nint catalog, ref CatalogName name, int flags);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminReleaseCatalogContext(nint admin, nint catalog, int flags);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminReleaseContext(nint admin, int flags);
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
    private static extern bool CertVerifyCertificateChainPolicy(nint policy, nint chain, nint options, ref ChainResult result);
}
