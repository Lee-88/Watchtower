using Watchtower;

foreach (var name in new[] { "CoreTests", "NetworkTests", "AuditTests", "AuditEvidenceTests", "AuditSnapshotTests", "TransferTests", "ProtectionTests", "IntelTests", "VersionTests", "PostureTests", "AdvisoryTests", "FirewallReviewTests", "UpdateCacheTests", "UpgradeTests", "HardwareEventTests", "DriveInventoryTests", "HardwareMonitorTests", "PortActivityTests", "CookieTests", "SavedCookieTests" })
{
    if (args.Length > 0 && !args.Contains(name)) continue;
    var test = typeof(Program).Assembly.GetTypes().Single(t => t.Name == name);
    test.GetMethod("Run")!.Invoke(null, null);
    Console.WriteLine(name + " passed");
}
