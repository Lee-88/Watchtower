using Watchtower;

public static class FirewallReviewTests
{
    public static void Run()
    {
        Require(FirewallReview.AppliesTo(4, int.MaxValue), "All profiles include Public");
        Require(FirewallReview.AppliesTo(5, 3), "One active profile in common");
        Require(!FirewallReview.AppliesTo(4, 3) && !FirewallReview.AppliesTo(0, int.MaxValue), "Inactive profile");
        Require(!FirewallReview.AppliesTo(8, 8), "Undefined profile bits");
        Require(FirewallReview.AddressScope("*") == "Any address", "Wildcard address");
        Require(FirewallReview.AddressScope(" localsubnet ") == "Local subnet", "Subnet token");
        Require(FirewallReview.AddressScope(null) == "Unknown", "Missing address scope");
        Require(FirewallReview.AddressScope("LocalSubnet,192.0.2.0/24") == "Address filter", "Mixed scope");
        Require(FirewallReview.Ports(" 1, 80, 443, 65535 ").SequenceEqual([1, 80, 443, 65535]), "Explicit ports");
        Require(FirewallReview.Ports("45-47,46-48,65535").SequenceEqual([45, 46, 47, 48, 65535]), "Overlapping ranges");
        Require(FirewallReview.Ports("1-32").Count == 32, "Exact expansion bound");
        foreach (var text in new[] { null, "", "*", "1-65535", "1-33", "20-1", "0", "65536", "RPC", "80,RPC",
            "-3", "4-", "1-2-3", "443,,80", "200,0", " 80, ", "80-65536", "+1", "80\0", "1-32,33", new string('1', 513) })
            Require(FirewallReview.Ports(text).Count == 0, "Unknown or oversized port set accepted");

        if (Environment.GetEnvironmentVariable("WATCHTOWER_CHECK_LOCAL_POSTURE") != "1") return;
        var timer = System.Diagnostics.Stopwatch.StartNew();
        var report = FirewallReview.Read();
        Console.WriteLine($"Local firewall review in {timer.ElapsedMilliseconds} ms · {report.State} · {report.Detail}");
        Require(report.State is "ok" or "limited" or "error", "Invalid state");
        Require(report.Rules.Count <= 2048 && report.Rules.Distinct().Count() == report.Rules.Count, "Report bound");
        foreach (var rule in report.Rules)
            Require(rule.Protocol is "TCP" or "UDP" && rule.Action is "Allow" or "Block" &&
                rule.Port is > 0 and <= 65535 && !string.IsNullOrWhiteSpace(rule.Name) &&
                rule.Scope is "Local subnet" or "Any address" or "Address filter" or "Unknown", "Bad firewall entry");
    }

    static void Require(bool condition, string hint)
    {
        if (!condition) throw new InvalidOperationException(hint);
    }
}
