using System.Diagnostics;
using System.Security.Principal;
using Watchtower;

public static class AuditSnapshotTests
{
    private const string Header = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting";
    private const string Detailed = "PC,System,Detailed File Share,{0CCE9244-69AE-11D9-BED3-505054503030},Failure,";
    private const string Files = "PC,System,File System,{0CCE921D-69AE-11D9-BED3-505054503030},Success,";
    private const string Share = "PC,System,File Share,{0CCE9224-69AE-11D9-BED3-505054503030},No Auditing,";
    private const string Logon = "PC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,";

    public static void Run()
    {
        foreach (int code in new[] { -1, 0, 1, 10, 11, 1223, 1314, 0x575500, 0x5753FF })
        {
            try { AuditSnapshot.Decode(code); }
            catch (InvalidOperationException) { continue; }
            throw new InvalidOperationException("Invalid audit reply was accepted.");
        }
        for (int n=0;n<256;n++)
        {
            var values=AuditSnapshot.Decode(0x575400 | n);
            Check(values.Length==4 && values.All(v=>v<4) &&
                values[0] + 4*values[1] + 16*values[2] + 64*values[3] == n, "Audit result bit order");
        }
        using var identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return;
        using var shell = AuditSnapshot.OpenSystemTool(true);
        using var tool = AuditSnapshot.OpenSystemTool(false);
        using var unsigned = File.OpenRead(typeof(AuditSnapshotTests).Assembly.Location);
        Check(!AuditSnapshot.HasWindowsSignature(unsigned), "Uncatalogued files must be rejected");

        // Use only stdin fixtures. The command has no auditpol invocation, no
        // external parameters, no shell execution and no elevation path.
        int Parse(params string[] input)
        {
            var info = new ProcessStartInfo(shell.Name)
            {
                UseShellExecute=false, CreateNoWindow=true, WorkingDirectory=Environment.SystemDirectory,
                RedirectStandardInput=true, RedirectStandardError=true, RedirectStandardOutput=true,
                ArgumentList={ "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                    "$ErrorActionPreference='Stop'\n$PSModuleAutoLoadingPreference='None'\n" +
                    "$lines=[Console]::In.ReadToEnd() -split '[\\r\\n]+'\n" + AuditSnapshot.ParseReport }
            };
            using var process=Process.Start(info)!;
            process.StandardInput.WriteLine(string.Join("\r\n", input));
            process.StandardInput.Close();
            Check(process.WaitForExit(6000), "Audit parser timeout");
            Check(process.StandardError.ReadToEnd().Length==0 && process.StandardOutput.ReadToEnd().Length==0,
                "Audit parser must return only an exit code");
            return process.ExitCode;
        }
        var first=AuditSnapshot.Decode(Parse(Header,Logon,Detailed,Files,Share));
        Check(first.SequenceEqual(new uint[]{3,0,2,1}),"Reordered six-column English report");
        var second=AuditSnapshot.Decode(Parse(Header+",Setting Value",Share+",0",Files+",1",Logon+",3",Detailed+",2"));
        Check(first.SequenceEqual(second), "Numeric report");
        Check(Parse(Header,Files,Detailed,Logon,Logon)==11, "Duplicate GUID");
        Check(Parse(Header,Files,Share,Logon)==11, "Incomplete report");
        Check(Parse(Header,Files,Share,Logon,Detailed.Replace("Failure","Unknown"))==11, "Unknown setting");
        Check(Parse(Header+",Setting Value",Share+",3",Files+",1",Logon+",3",Detailed+",2")==11, "Conflicting values");
    }
    private static void Check(bool ok,string description)
    {
        if (!ok) throw new InvalidOperationException(description);
    }
}
