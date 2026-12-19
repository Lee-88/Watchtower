using System.Collections.Concurrent;
using System.Xml.Linq;

namespace Watchtower;

public static class AuditTests
{
    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static string Fields(params (string Name, string Value)[] values) =>
        new XElement("Event", new XElement("EventData",
            values.Select(pair => new XElement("Data", new XAttribute("Name", pair.Name), pair.Value)))).ToString();

    public static void Run()
    {
        var context = new SensorContext(_ => { }, @"C:\Docs\Watchtower") { Folders = [@"C:\Docs"] };
        var rules = new AuditRules(context);
        var when = DateTimeOffset.UtcNow;
        Finding? Parse(int id, string xml, int seconds = 0, bool denied = false) =>
            rules.Decode(id, xml, when.AddSeconds(seconds), "test", denied);
        string Logon(string kind, string ip) =>
            Fields(("LogonType", kind), ("IpAddress", ip), ("TargetUserName", "Analyst"));
        const string peer = "192.0.2.3";
        var rdp = Logon("10", "::ffff:" + peer);
        Require(Parse(4624, rdp) is { Severity: "high", Ip: peer }, "Unlisted remote interactive sign-in");
        Require(Parse(4624, Logon("2", peer)) == null, "Local sign-in");
        Require(Parse(4624, Logon("3", "127.0.0.1")) == null, "Loopback network sign-in");
        Require(Parse(4624, Logon("10", "-")) is { Severity: "notice", Ip: null }, "Missing origin");
        Require(Parse(4624, Logon("3", peer))?.Severity == "notice", "Network logon is not an RDP login");
        context.Trusted = [peer];
        Require(Parse(4624, rdp)?.Severity == "info", "Explicit trust");
        context.Trusted = [];
        for (var i = 0; i < 5; i++)
            Require(Parse(4625, rdp, i)?.Severity == (i == 4 ? "high" : "notice"), "Failure threshold");
        Require(Parse(4625, rdp, 5)?.Severity == "notice", "Limit failure popups");
        Require(Parse(4624, rdp, 6)?.Severity == "critical", "Success after failures");
        for (var i = 0; i < 5; i++) Parse(4625, rdp, 12 + i);
        Require(Parse(4624, rdp, 200)?.Severity == "high", "Expired failures");
        Require(Parse(4778, Fields(("SessionName", "Console"), ("ClientAddress", peer))) == null, "Local switching");
        Require(Parse(4778, Fields(("SessionName", "RDP-Tcp#1"), ("ClientAddress", peer)))?.Severity == "high",
            "RDP reconnect");

        const string session = "<Event><UserData><EventXML xmlns='urn:events'><Address>192.0.2.3</Address>" +
            "<User>Analyst</User><SessionID>3</SessionID></EventXML></UserData></Event>";
        Require(Parse(21, session) is { Severity: "high", Ip: peer }, "Terminal Services UserData");
        Require(Parse(21, session.Replace(peer, "LOCAL")) == null, "Local console logon");
        Require(Parse(24, session)?.Severity == "info", "Session ending");
        string share = Fields(("ShareName", @"\\*\C$"), ("IpAddress", peer), ("RelativeTargetName", "one.txt"));
        Require(Parse(5140, share)?.Severity == "high", "Administrative share accessed");
        Require(Parse(5140, share, denied: true)?.Severity == "notice", "Denied share access");
        Require(Parse(5145, share) is { Path: @"\\*\C$\one.txt", Severity: "info" }, "Share check only");

        string Audit(string path, string mask) => Fields(("ObjectType", "File"), ("AccessMask", mask),
            ("ObjectName", path), ("ProcessName", @"C:\Windows\notepad.exe"));
        var read = Parse(4663, Audit(@"C:\Docs\one.txt", "0x100081"));
        Require(read is { Source: "Files", Process: "notepad.exe" } && read.Title.Contains("Read data"), "Read evidence");
        Require(Parse(4663, Audit(@"C:\Docs\one.txt", "0x80"))?.Title.Contains("metadata") == true, "Metadata only");
        foreach (string path in new[] { @"C:\Docs2\a.txt", @"C:\Docs\..\a.txt", @"C:\Docs\Watchtower\self.db" })
            Require(Parse(4663, Audit(path, "0x1")) == null, "Path scope " + path);
        Require(Parse(1119, Fields(("Threat Name", "Example")))?.Severity == "critical", "Defender error");
        Require(Parse(4732, Fields(("TargetSid", "S-1-5-32-544")))?.Severity == "high", "Added administrator");
        Finding? Change(string category, string code) => Parse(4719, Fields(
            ("SubcategoryGuid",category+"-69ae-11d9-bed3-505054503030"),("AuditPolicyChanges",code)));
        Require(Change("0cce9215","%%8450")?.Severity=="high" && Change("0cce9224","%%8448")?.Severity=="high",
            "Warn about reported reductions even when a policy query is restricted");
        Require(Change("0cce9244","%%8448")?.Severity=="info" && Change("0cce9244","%%8451")?.Severity=="info" &&
                Change("0cce921d","%%8448")?.Severity=="high" && Change("0cce921d","%%8450")?.Severity=="info",
            "Only reductions of monitored policy flags should trigger an alert");
        Require(Change("0cce9215","%%8450,unknown")?.Severity=="info" && Change("0cce9216","%%8450")==null,
            "Do not guess when policy fields are unrecognized");
        var task = Parse(4698, Fields(("TaskName", "test\n\u202efile"), ("TaskContent", "sensitive test content")));
        Require(task != null && !task.Detail.Contains("sensitive") && !task.Detail.Contains('\n') &&
            !task.Detail.Contains('\u202e'), "Discard unneeded contents and controls");
        using var folders = new AuditFolders(context);
        for (int i = 0; i < 29; i++)
            Require(!folders.DocumentBurst($"{i}.txt", i), "Burst threshold");
        Require(!folders.DocumentBurst("0.txt", 60), "Ignore duplicates");
        Require(folders.DocumentBurst("30.txt", 65), "Rapid removals");
        Require(!folders.DocumentBurst("31.txt", 67), "Burst cooldown");
        Require(AuditPolicy.Describe(3) == "success + failure" && AuditPolicy.Describe(4) == "off" &&
            AuditPolicy.Describe(null) == "unverified", "Interpret audit policy flags");
        var policy = new AuditPolicy();
        policy.Refresh();
        Require(policy.FileHealth(true, false).State == "off", "No folders selected");
        Require(policy.FileHealth(false, true).State == "off", "Security channel inaccessible");
        Require(policy.FileHealth(true, true).State != "ok", "Policy alone cannot establish coverage of a folder");
        var unreadable=new PolicyReading("restricted",0,null,null,null,null);
        Require(unreadable.RemoteGap==null,"Missing policy rights alone are not a collection gap");
        var full=new PolicyReading("direct",1,3,3,2,1);
        Require(full.RemoteGap==null,"Normal read-only coverage");
        Require((full with {Logon=1}).RemoteGap!=null && (full with {Share=0}).RemoteGap!=null &&
                (full with {DetailedShare=1}).RemoteGap!=null, "Verified missing coverage remains visible");
        long revision=policy.Revision;
        Require(!policy.AcceptSnapshot([1,2,3,4],revision,1) && !policy.AcceptSnapshot([1,2],revision,1),"Reject malformed readings");
        Require(policy.AcceptSnapshot([3,3,2,1],revision,5) && policy.Current.Source=="snapshot" &&
                policy.Current.RemoteGap==null && policy.FileHealth(true,true).State=="info","Do not imply complete read coverage");
        policy.Invalidate();
        Require(!policy.AcceptSnapshot([3,3,2,1],revision,6) && policy.Current.Source=="pending","Invalidate on audit changes");
        Require(policy.AcceptSnapshot([3,3,2,0],policy.Revision,7) && policy.FileHealth(true,true).State=="limited",
                "Known disabled read auditing must warn");
        LiveSmokeTest();
    }

    private static void LiveSmokeTest()
    {
        var directory = Directory.CreateTempSubdirectory("Watchtower_test_");
        string file = Path.Combine(directory.FullName, "sample.txt");
        var results = new ConcurrentQueue<Finding>();
        try
        {
            var context = new SensorContext(results.Enqueue) { Folders = [directory.FullName] };
            using var sensor = new AuditSensor(context);
            var statuses = sensor.Poll();
            Require(statuses.Single(h => h.Name == "Folder changes").State == "ok", "Folder subscription");
            foreach (var row in statuses)
                Console.WriteLine($"{row.Name} · {row.State} · {row.Detail}");
            File.WriteAllText(file, "metadata test");
            Require(SpinWait.SpinUntil(() => results.Any(f => f.Path == file &&
                f.Title.Contains("Created")), 4000), "Live file change callback");
            context.Folders = [];
            Require(sensor.Poll().Single(h => h.Name == "Folder changes").State == "off", "Stop folder subscription");
        }
        finally
        {
            File.Delete(file);
            directory.Delete();
        }
    }
}
