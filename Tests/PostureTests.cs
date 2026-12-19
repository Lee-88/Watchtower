using Watchtower;
using static Watchtower.PostureSensor;

public static class PostureTests
{
    public static void Run()
    {
        Require(Effective(0, 1) is { Value: false, Managed: true }, "Managed off trumps local on");
        Require(Effective(null, 1) is { Value: true, Managed: false }, "Local fallback");
        Require(Effective("true", 1).Value == null && Effective(null, 17).Value == null, "Unexpected value types");
        Require(Desktop(new(true), new(false)).State == "ok", "RDP disabled");
        Require(Desktop(new(false), new(false)).State == "attention", "RDP without NLA");
        Require(Desktop(new(false), new(true)).State == "review", "RDP with NLA");
        Require(Desktop(new(false), default).State == "review", "Enabled RDP with unreadable NLA");
        Require(Desktop(default, new(true)).State == "unknown", "No RDP setting");
        Require(Assistance(new(false)).State == "ok" && Assistance(new(true)).State == "review", "Invitations");
        Require(Management(false).State == "ok" && Management(true).State == "review", "WinRM");
        Require(FileSharing(false).State == "ok" && FileSharing(true).State == "attention", "SMB1");
        Require(Restart(false).State == "ok" && Restart(true).State == "review", "Restart");
        foreach (var unknown in new[] { Assistance(default), Management(null), FileSharing(null), Restart(null) })
            Require(unknown.State == "unknown", "Unavailable Windows setting reported as active");

        var normal = new Profile(true, true, false);
        Dictionary<string, Profile> profiles = new() { ["Private"] = normal, ["Public"] = normal, ["Domain"] = normal };
        Require(Firewall(profiles, true).State == "ok", "Block all default profiles");
        Require(Firewall(profiles, null).State == "unknown" && Firewall(profiles, false).State == "attention", "Firewall service");
        profiles["Private"] = normal with { Exclusions = true };
        Require(Firewall(profiles, true).State == "review", "Interface exclusions");
        profiles["Private"] = normal with { Block = null };
        Require(Firewall(profiles, true).State == "unknown", "No effective inbound default");
        profiles["Public"] = normal with { Block = false };
        Require(Firewall(profiles, true).State == "attention", "Known allow outweighs unknown");
        profiles["Public"] = normal with { Enabled = false };
        Require(Firewall(profiles, true).State == "attention", "Disabled firewall profile");
        profiles.Remove("Public");
        Require(Firewall(profiles, true).State == "unknown", "Missing firewall profile");

        if (Environment.GetEnvironmentVariable("WATCHTOWER_CHECK_LOCAL_POSTURE") == "1")
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var checks = Check();
            Console.WriteLine($"Local posture read in {clock.ElapsedMilliseconds} ms");
            foreach (var check in checks)
            {
                Console.WriteLine($"{check.Title} · {check.State} · {check.Evidence}");
                Require(check.State is "ok" or "attention" or "review" or "unknown", "Unexpected state");
                Require(check.Settings is "remote" or "firewall" or "update" or "security" or null, "Invalid settings action");
            }
            Require(checks.Select(c => c.Id).Distinct().Count() == 6, "Missing or duplicate checks");
        }
    }

    static void Require(bool condition, string hint)
    {
        if (!condition) throw new InvalidOperationException(hint);
    }
}
