using System.Net;
using System.Text;
using System.Text.Json;

namespace Watchtower;

public static class AdvisoryTests
{
    private static void Check(bool allowed, string reason)
    {
        if (!allowed) throw new InvalidOperationException(reason);
    }

    private sealed class Source(string content, HttpStatusCode code = HttpStatusCode.OK, string type = "application/json") : HttpMessageHandler
    {
        public int Count;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Count++;
            Check(request.Method == HttpMethod.Get && request.Content == null && !request.Headers.Any() &&
                request.RequestUri?.AbsoluteUri == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                "Download only the fixed public catalog without user data");
            return Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(content, Encoding.UTF8, type) });
        }
    }

    private static string Sample(DateTimeOffset at)
    {
        string[] products = ["Windows", "Chromium", "Wi-Fi Router", "Media Player"];
        return JsonSerializer.Serialize(new
        {
            catalogVersion = at.ToString("yyyy.MM.dd", System.Globalization.CultureInfo.InvariantCulture),
            dateReleased = at,
            count = 60,
            vulnerabilities = Enumerable.Range(0, 60).Select(i => new
            {
                cveID = $"CVE-2025-{10000 + i}",
                vendorProject = "Sample",
                product = products[i % products.Length],
                vulnerabilityName = "Test program Information Disclosure",
                dateAdded = at.AddDays(i - 60).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                dueDate = "2028-01-31",
                shortDescription = "DiscardMe",
                requiredAction = "DiscardMe",
                notes = "https://example.invalid/"
            })
        });
    }

    private static void Reject(Advisories reader, Source handler)
    {
        try { reader.RefreshUsingAsync(handler).GetAwaiter().GetResult(); }
        catch (InvalidOperationException e) when (e.Message.StartsWith("Could not", StringComparison.Ordinal)) { return; }
        throw new InvalidOperationException("Invalid advisory response accepted");
    }

    private sealed class NvdSource(string content, HttpStatusCode code = HttpStatusCode.OK) : HttpMessageHandler
    {
        public int Count;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Count++;
            Check(request.Method == HttpMethod.Get && request.Content == null && !request.Headers.Any() &&
                request.RequestUri?.AbsoluteUri == "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=CVE-2025-1234",
                "Fixed public NVD endpoint with one CVE identifier");
            return Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(content, Encoding.UTF8, "application/json") });
        }
    }

    private static void Lookups(string directory)
    {
        const string id = "CVE-2025-1234";
        const string json = """
            {"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-1234",
             "published":"2025-01-02T08:00:00.000","lastModified":"2025-02-03T16:30:00.000",
             "vulnStatus":"Analyzed","descriptions":[{"value":"DiscardMe"}],
             "metrics":{"cvssMetricV31":[
               {"type":"Secondary","cvssData":{"baseSeverity":"MEDIUM"}},
               {"type":"Primary","cvssData":{"baseSeverity":"HIGH","vectorString":"DiscardMe"}}],
               "cvssMetricV2":[{"baseSeverity":"LOW"}]}}}]}
            """;
        var reader = new Advisories(directory);
        foreach (string invalid in new[] { "", "CVE-2025-123", "cve-2025-1234", id + "\n", id + "&bad=1",
                 "CVE-2025-１２３４", id + "," + id, "CVE-2024-12345678901234567890", "localhost" })
        {
            var bad = new NvdSource(json);
            try { reader.LookupUsingAsync(invalid, bad).GetAwaiter().GetResult(); }
            catch (ArgumentException) when (bad.Count == 0) { continue; }
            throw new InvalidOperationException("Malformed CVE should be rejected locally");
        }
        string result = reader.LookupUsingAsync(id, new NvdSource(json)).GetAwaiter().GetResult();
        Check(result.Contains(id) && result.Contains("HIGH") && result.Contains("CVSS 3.1") &&
            result.Contains("2025-02-03") && !result.Contains("DiscardMe"), "Show only approved metadata");
        var again = new NvdSource(json);
        try { reader.LookupUsingAsync(id, again).GetAwaiter().GetResult(); }
        catch (InvalidOperationException ex) when (ex.Message.Contains("wait")) { }
        Check(again.Count == 0, "NVD cooldown");
        string Read(string response, HttpStatusCode code = HttpStatusCode.OK) =>
            new Advisories(directory).LookupUsingAsync(id, new NvdSource(response, code)).GetAwaiter().GetResult();
        Check(Read(json.Replace("metrics", "unavailable")).Contains("Severity unavailable"), "Missing optional metrics");
        Check(Read(json.Replace("cvssMetricV31", "unavailable")).Contains("CVSS 2.0"), "Legacy rating");
        Check(Read(json.Replace("cvssMetricV31", "cvssMetricV40")).Contains("CVSS 4.0"), "Current rating");
        Check(Read(json.Replace("Analyzed","BadStatus")).Contains("Status unavailable"), "Unknown status");
        Check(Read(json, HttpStatusCode.Redirect).Contains("did not return"), "No NVD redirects");
        Check(Read(json, HttpStatusCode.TooManyRequests).Contains("30 seconds"), "NVD backoff");
        Check(Read("""{"totalResults":0,"vulnerabilities":[]}""").Contains("no published"), "Unknown ID");
        foreach (string invalid in new[] { "{}", json.Replace(id, "CVE-2025-1235"), json.Replace("2025-02-03","invalid"),
                     json.Replace("Analyzed","<html>"), new string(' ', 1024 * 1024 + 1) + json })
        {
            try { Read(invalid); }
            catch (InvalidOperationException e) when (e.Message.StartsWith("Could not verify", StringComparison.Ordinal)) { continue; }
            throw new InvalidOperationException("NVD response validation failed");
        }
        if (Environment.GetEnvironmentVariable("WATCHTOWER_NVD_LIVE") == "1")
        {
            // This fixed example comes from NIST's public CVE API documentation.
            string live = new Advisories(directory).LookupAsync("CVE-2019-1010218").GetAwaiter().GetResult();
            Check(live.StartsWith("NIST NVD · CVE-2019-1010218", StringComparison.Ordinal), "Live NVD example");
            Console.WriteLine("Verified the fixed NIST NVD public metadata example.");
        }
        Check(!Directory.EnumerateFileSystemEntries(directory).Any(), "NVD queries remain uncached");
    }

    public static void Run()
    {
        var dir = Directory.CreateTempSubdirectory("Watchtower-advisory-tests-");
        string file = Path.Combine(dir.FullName, "cisa-advisories.json");
        try
        {
            Lookups(dir.FullName);
            var reader = new Advisories(dir.FullName);
            Check(reader.Status().State == "off" && reader.Read("", "all", 0).Matches == 0 &&
                !File.Exists(file), "No automatic catalog download");
            var now = DateTimeOffset.UtcNow;
            var sample = Sample(now);
            var old = Sample(now.AddDays(-8)).Replace("CVE-2025-10002","CVE-2025-20002");
            reader.RefreshUsingAsync(new Source(old)).GetAwaiter().GetResult();
            Check(reader.Read("", "new", 0).Matches == 0, "The initial catalog is a reference");
            Check(reader.Status().State == "limited", "Old publication date is visible even on a fresh download");
            var source = new Source(sample);
            reader.RefreshUsingAsync(source).GetAwaiter().GetResult();
            var first = reader.Read("", "all", 0);
            Check(first.Status.NewCount==1 && reader.Read("", "new", 0).Rows.Single().Id=="CVE-2025-10002",
                "Identify new entries by CVE even when the catalog size is unchanged");
            reader.RefreshUsingAsync(new Source(sample)).GetAwaiter().GetResult();
            first = reader.Read("", "all", 0);
            Check(first.Status.NewCount==1, "Refreshing one revision again retains the comparison");
            Check(first is { Matches: 60, Rows.Count: 50, Status.State: "ok", Status.Count: 60 } &&
                first.Rows[0].Id == "CVE-2025-10059" && first.Rows[0].Title.Contains("Private information"), "Recent first, local impact titles");
            Check(reader.Read("", "all", 50).Rows.Count == 10 && reader.Read("", "all", 100).Rows.Count == 0,
                "Catalog page boundaries");
            foreach (string category in new[] { "browser", "windows", "network" })
                Check(reader.Read("", category, 0).Matches == 15, "Category filter " + category);
            Check(reader.Read("sample Wi-Fi", "all", 0).Matches == 15 &&
                reader.Read("cve-2025-10001", "browser", 0).Matches == 1 && source.Count == 1, "Search is local");
            string cache = File.ReadAllText(file);
            Check(!cache.Contains("example.invalid") && !cache.Contains("DiscardMe") && !cache.Contains("vulnerabilityName"),
                "Do not store feed links, descriptions, instructions or remote titles");
            Reject(reader, new Source(old));
            Reject(reader, new Source(Sample(now.AddDays(1))));
            Reject(reader, new Source(sample.Replace("10001", "10000")));
            Reject(reader, new Source(sample.Replace("CVE-2025-", "CVE-X-")));
            Reject(reader, new Source(sample.Replace("\"count\":60", "\"count\":61")));
            Reject(reader, new Source(sample.Replace("\"count\":60", "\"count\":60,\"count\":60")));
            Reject(reader, new Source(sample.Replace("Windows", "<html>")));
            Reject(reader, new Source(sample.Replace("Sample", "https://example.invalid")));
            Reject(reader, new Source(sample.Replace("Sample", "Sample\\u202e")));
            Reject(reader, new Source("{"));
            Reject(reader, new Source(sample, HttpStatusCode.Redirect));
            Reject(reader, new Source(sample, type: "text/html"));
            Reject(reader, new Source(new string(' ', 8388609) + sample));
            Check(reader.Status() == first.Status && File.ReadAllText(file) == cache &&
                Directory.GetFiles(dir.FullName).Length == 1, "Preserve previous good cache after rejected data");
            var reopened = new Advisories(dir.FullName);
            Check(reopened.Read("Wi-Fi", "new", 0).Matches==1,"Saved changes can be filtered locally");
            Check(reopened.Status() == first.Status && reopened.Read("", "all", 0).Rows.SequenceEqual(first.Rows), "Revalidate cache");
            File.WriteAllText(file, cache.Replace("privacy", "unexpected"));
            Check(new Advisories(dir.FullName).Status().State == "error", "Reject unrecognized cached categories");
            File.WriteAllText(file, "{");
            var broken = new Advisories(dir.FullName);
            Check(broken.Status().State == "error" && broken.Read("", "all", 0).Matches == 0, "Fail closed on malformed cache");
            if (Environment.GetEnvironmentVariable("WATCHTOWER_KEV_LIVE") == "1")
            {
                Console.WriteLine(broken.RefreshAsync().GetAwaiter().GetResult());
                var online = new Advisories(dir.FullName);
                Check(online.Status().Count > 0 && online.Status() == broken.Status(), "Round-trip public CISA feed");
                Console.WriteLine($"CISA {online.Status().Version} · {new FileInfo(file).Length:N0} bytes cached");
                foreach (var category in new[] { "windows", "browser", "network" })
                    Console.WriteLine($"{category} · {online.Read("",category,0).Matches} advisory labels");
            }
        }
        finally
        {
            File.Delete(file);
            dir.Delete();
        }
    }
}
