using System.Net;
using System.Text;
using System.Text.Json;

namespace Watchtower;

public static class IntelTests
{
    private static void Require(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    private static void Reject(Action test, string reason)
    {
        try { test(); }
        catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException or ArgumentException or
                                  JsonException or KeyNotFoundException or FormatException) { return; }
        throw new InvalidOperationException("Accepted malformed input · " + reason);
    }

    private static string Fixture(string cidr, DateTimeOffset at, string sblid = "SBL123", int count = 1)
    {
        string rows = JsonSerializer.Serialize(new { cidr, sblid }) + "\n";
        return rows + JsonSerializer.Serialize(new
        {
            type = "metadata", records = count, size = Encoding.UTF8.GetByteCount(rows),
            timestamp = at.ToUnixTimeSeconds(), copyright = "(c) test"
        }) + "\n";
    }

    public static void Run()
    {
        const string v4 = "1.1.1.0/24";
        const string v6 = "2606:4700::/32";
        var now = DateTimeOffset.UtcNow;
        string a = Fixture(v4, now);
        string b = Fixture(v6, now.AddHours(-1));
        var pair = Intelligence.ParseFeed([a, b]);
        Require(pair.Rules.Length == 2 && pair.Credits == "(c) test" &&
                pair.Date.ToUnixTimeSeconds() == now.AddHours(-1).ToUnixTimeSeconds(), "Earliest source date and credits");
        Reject(() => Intelligence.ParseFeed([a]), "missing list");
        Reject(() => Intelligence.ParseFeed([b, a]), "reversed families");
        Reject(() => Intelligence.ParseFeed([Fixture(v4, now, "SBLoops"), b]), "invalid ID");
        Reject(() => Intelligence.ParseFeed([Fixture("0.0.0.0/0", now), b]), "too broad");
        Reject(() => Intelligence.ParseFeed([Fixture(v4, now, count: 2), b]), "wrong number of rows");
        Reject(() => Intelligence.ParseFeed([a.Replace("SBL123", "SBL12345"), b]), "wrong byte count");
        Reject(() => Intelligence.ParseFeed([a.Split('\n')[0], b]), "missing metadata");
        Reject(() => Intelligence.ParseFeed([a, Fixture(v6, now.AddDays(1))]), "future timestamp");

        const string bootstrap = """
            {"services":[
              [["1.0.0.0/8"],["https://rdap.arin.net/registry/"]],
              [["1.1.1.0/24"],["http://rdap.apnic.net/","https://rdap.apnic.net/"]],
              [["2600::/12"],["https://rdap.db.ripe.net/"]]
            ]}
            """;
        var testIp = IPAddress.Parse("1.1.1.1");
        var registry = Intelligence.ResolveRegistry(testIp, bootstrap);
        Require(registry.AbsoluteUri == "https://rdap.apnic.net/", "Longest-prefix selection over HTTPS");
        Require(Intelligence.ResolveRegistry(IPAddress.Parse("2606:4700::1"), bootstrap).Host == "rdap.db.ripe.net",
            "IPv6 bootstrap");
        Reject(() => Intelligence.ResolveRegistry(testIp, bootstrap.Replace("apnic.net", "example.net")),
            "unknown authority, no fall-through");
        const string valid = """
            {"objectClassName":"ip network","name":"Example\n\u202eNet","startAddress":"1.1.1.0","endAddress":"1.1.1.255"}
            """;
        var details = Intelligence.ParseRegistration(testIp.ToString(), registry, valid);
        Require(details.Name == "ExampleNet" && details.Country == "—", "Sanitize names and tolerate absent country");
        Reject(() => Intelligence.ParseRegistration("1.1.2.1", registry, valid), "range above response");
        Reject(() => Intelligence.ParseRegistration("1.1.0.255", registry, valid), "range below response");
        Reject(() => Intelligence.ParseRegistration("2606:4700::1", registry, valid), "wrong family");

        var dir = Directory.CreateTempSubdirectory("Watchtower_intel_");
        var file = Path.Combine(dir.FullName, "spamhaus.json");
        try
        {
            Intelligence Load(string first, string second)
            {
                File.WriteAllText(file, JsonSerializer.Serialize(new[] { first, second }));
                return new(dir.FullName);
            }
            var active = Load(a, b);
            var reports = new List<Finding>();
            var context = new SensorContext(reports.Add);
            TransferRow Sample(string ip) => new(now, "UDP", "Outbound", 1, "test", "192.168.1.8", 1234, ip, 443, 54, 1);
            List<TransferRow> rows = [Sample("::ffff:1.1.1.1"), Sample("2606:4700::42"), Sample("192.168.1.1")];
            active.Inspect(context, [], rows);
            active.Inspect(context, [], rows);
            Require(active.Status().State == "ok" && reports.Count == 2 && reports.All(f => f.Severity == "high"),
                "Local matching, address family normalization and duplicate suppression");
            var stale = Load(Fixture(v4, now.AddDays(-3)), b);
            stale.Inspect(context, [], rows);
            Require(stale.Status().State == "limited" && reports.Count == 2, "Expired indicator matching");
            Require(Load(a, "bad").Status().State == "error", "Reject corrupt cached files");
            foreach (string local in new[] { "127.0.0.1", "192.168.1.2", "::1", "::ffff:10.0.0.2", "fe80::1", "not-an-IP" })
            {
                Require(!AddressPolicy.IsPublic(local), "Never query a local address");
                Reject(() => active.Lookup(local).GetAwaiter().GetResult(), "non-public registry request");
            }
            if (Environment.GetEnvironmentVariable("WATCHTOWER_INTEL_LIVE") == "1")
                LiveChecks(dir.FullName).GetAwaiter().GetResult();
        }
        finally
        {
            File.Delete(file);
            File.Delete(file + ".tmp");
            dir.Delete();
        }
    }

    // Opt in to HTTPS calls only. Never test against a user address or the installed cache.
    private static async Task LiveChecks(string directory)
    {
        var cache = Path.Combine(directory, "spamhaus.json");
        File.Delete(cache);
        var intel = new Intelligence(directory);
        var sampleDirectory = Environment.GetEnvironmentVariable("WATCHTOWER_DROP_SAMPLES");
        if (string.IsNullOrEmpty(sampleDirectory))
        {
            Console.WriteLine(await intel.Refresh());
            Require(new Intelligence(directory).Status().State == "ok", "Load the live application cache");
        }
        else
        {
            string Read(string name) => File.ReadAllText(Path.Combine(sampleDirectory, name));
            var parsed = Intelligence.ParseFeed([Read("drop_v4.json"), Read("drop_v6.json")]);
            Console.WriteLine($"Verified {parsed.Rules.Length} published rows · {parsed.Date:u} · {parsed.Credits}");
        }
        var registration = await intel.Lookup("1.1.1.1");
        Require(registration.Registry == "rdap.apnic.net" && registration.Ip == "1.1.1.1", "IANA and APNIC lookup");
        Console.WriteLine($"Verified {registration.Registry} · {registration.Start} – {registration.End}");
    }
}
