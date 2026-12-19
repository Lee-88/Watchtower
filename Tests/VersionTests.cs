using System.Net;
using System.Reflection;
using System.Text.Json;
using Watchtower;

public static class VersionTests
{
    public static void Run()
    {
        var fake = new MetadataHandler();
        string result = VersionCheck.CheckUsingAsync(fake).GetAwaiter().GetResult();
        Check(fake.Count == 5, "One metadata request per component");
        Check(result.Contains("→ 10.0.99999 (security release)"), "Runtime servicing update");
        Check(result.Contains("→ 10.8.13") && !result.Contains("11.0.0") && !result.Contains("10.9"),
            "Require exact NuGet ID, stable release and matching major");
        Check(result.Contains("→ 1.0.99999.1"), "Four-part WebView2 version comparison");
        Check(result.Contains("TraceEvent (HTTP 302)") && result.Contains("System.Management (unexpected response)"),
            "Independent checks preserve partial failures");

        var overflow = new MetadataHandler { Oversize = true };
        result = VersionCheck.CheckUsingAsync(overflow).GetAwaiter().GetResult();
        Check(result.Contains("Could not check") && !result.Contains("Current") && !result.Contains("Newer"),
            "Oversized replies must not report success");

        if (Environment.GetEnvironmentVariable("WATCHTOWER_CHECK_PUBLIC_VERSIONS") == "1")
        {
            string live = VersionCheck.CheckAsync().GetAwaiter().GetResult();
            Console.WriteLine(live);
            Check(!live.Contains("Could not check"), "Public metadata check");
        }
    }

    private sealed class MetadataHandler : HttpMessageHandler
    {
        internal bool Oversize;
        internal int Count;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Count++;
            var uri = request.RequestUri!;
            Check(request.Method == HttpMethod.Get && request.Content == null && !request.Headers.Any() &&
                uri.Scheme == "https" && uri.IsDefaultPort && uri.UserInfo.Length == 0, "Read-only anonymous requests");
            static Task<HttpResponseMessage> Reply(string text, HttpStatusCode code = HttpStatusCode.OK) =>
                Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(text) });
            if (Oversize) return Reply(new string('X', 129 * 1024));
            if (uri.Host == "builds.dotnet.microsoft.com")
            {
                Check(uri.PathAndQuery == "/dotnet/release-metadata/releases-index.json", "Fixed runtime index");
                return Reply("""
                    {"releases-index":[
                      {"channel-version":"11.0","latest-runtime":"11.0.0","support-phase":"active"},
                      {"channel-version":"10.0","latest-runtime":"10.0.99999","security":true,"support-phase":"active"}]}
                    """);
            }
            Check(uri.Host == "azuresearch-usnc.nuget.org" && uri.AbsolutePath == "/query", "Fixed NuGet search endpoint");
            var id = typeof(VersionCheck).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().Single(m =>
                uri.Query == $"?q=packageid%3A{m.Key.ToLowerInvariant()}&take=1&prerelease=false&semVerLevel=2.0.0").Key;
            if (id == "System.Management") return Reply("{");
            if (id == "Microsoft.Diagnostics.Tracing.TraceEvent") return Reply("", HttpStatusCode.Found);
            string[] versions = id == "Microsoft.Data.Sqlite" ? ["10.8.13+build", "10.7.1", "10.9.0-rc", "11.0.0"]
                                                            : ["1.0.99999.1", "1.0.99999.0"];
            return Reply(JsonSerializer.Serialize(new
            {
                data = new object[] {
                    new { id = "wrong", versions = new[] { new { version = "10.99.99" } } },
                    new { id, versions = versions.Select(version => new { version }) }
                }
            }));
        }
    }

    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }
}
