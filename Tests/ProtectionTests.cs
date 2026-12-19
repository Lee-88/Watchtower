using Watchtower;

public static class ProtectionTests
{
    public static void Run()
    {
        var normal = new ProtectionSensor.DefenderStatus("Normal", true, true, true, true,
            "1.2.3.4", 0, false, "4.18.1234.5");
        Check(normal.Active && normal.Protection().State == "ok" && normal.SignatureStatus().State == "ok",
            "Normal Defender status");
        Check(!(normal with { Mode = "Passive" }).Active && !(normal with { Service = false }).Active,
            "No signature updates for passive or inactive Defender");
        Check((normal with { RealTime = false }).Protection().State == "limited", "Real-time protection status");
        Check((normal with { Tamper = false }).Protection().State == "limited", "Tamper protection status");
        foreach (var status in new[]
        {
            normal with { Age = 65535 }, normal with { Age = 3 }, normal with { Age = null },
            normal with { Signature = null }, normal with { Outdated = true }
        })
            Check(status.SignatureStatus().State == "limited", "Unknown, missing and old definitions");

        using (var unsigned = File.OpenRead(typeof(ProtectionTests).Assembly.Location))
        {
            bool rejected = false;
            try { ProtectionSensor.VerifySignature(unsigned, cacheOnly: true); }
            catch (InvalidOperationException) { rejected = true; }
            Check(rejected, "Do not trust an unsigned local assembly");
        }

        // Optional read-only integration check for Windows machines with Defender installed.
        // This never calls the update command or requests network verification.
        if (Environment.GetEnvironmentVariable("WATCHTOWER_CHECK_LOCAL_DEFENDER") == "1")
        {
            var health = ProtectionSensor.Check();
            foreach (var item in health) Console.WriteLine($"{item.Name} · {item.State} · {item.Detail}");
            Check(health.Count == 3 && health.All(h => !h.Detail.Contains("unavailable")), "WMI status query");
            var active = ProtectionSensor.ReadDefender();
            using var tool = ProtectionSensor.OpenUpdater(active.Platform);
            ProtectionSensor.VerifySignature(tool, cacheOnly: true);
            Check(Path.IsPathFullyQualified(tool.Name), "Absolute verified tool path");
            using var fallback = ProtectionSensor.OpenUpdater(@"..\..\bad");
            Check(fallback.Name.Equals(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Windows Defender", "MpCmdRun.exe"), StringComparison.OrdinalIgnoreCase), "Invalid version cannot change the updater path");
            ProtectionSensor.VerifySignature(fallback, cacheOnly: true);
        }
    }

    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }
}
