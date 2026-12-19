using System.Reflection;
using System.Text.Json;

namespace Watchtower;

// An explicit, read-only check. All five URLs are independent of the device,
// its observations and its installed versions. Ignore links returned by feeds.
internal static class VersionCheck
{
    private const string RuntimeIndex = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json";
    // NuGet v3 SearchQueryService filters unlisted releases. The flat container does not.
    private const string Search = "https://azuresearch-usnc.nuget.org/query?q=packageid%3A";
    private static readonly (string Label, string Id)[] Packages =
    [
        ("Microsoft.Data.Sqlite", "Microsoft.Data.Sqlite"),
        ("System.Management", "System.Management"),
        ("TraceEvent", "Microsoft.Diagnostics.Tracing.TraceEvent"),
        ("WebView2 SDK", "Microsoft.Web.WebView2")
    ];
    private sealed record Result(string Label, string State, string Detail);

    public static Task<string> CheckAsync() => CheckUsingAsync(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        ActivityHeadersPropagator = null,
        ConnectTimeout = TimeSpan.FromSeconds(5),
        MaxResponseHeadersLength = 32
    });

    internal static async Task<string> CheckUsingAsync(HttpMessageHandler handler)
    {
        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(12),
            MaxResponseContentBufferSize = 128 * 1024
        };
        var metadata = typeof(VersionCheck).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().ToArray();
        var tasks = new List<Task<Result>> { Read(".NET runtime", null, Environment.Version) };
        foreach (var (label, id) in Packages)
        {
            var value = metadata.FirstOrDefault(m => m.Key == id)?.Value;
            tasks.Add(Read(label, id, Stable(value)));
        }
        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        var text = new List<string>();
        Add("update", "Newer stable releases");
        Add("review", "Review");
        Add("ok", "Current within each major version");
        Add("unknown", "Could not check");
        text.Add("Nothing installed.");
        return string.Join(" ", text);

        void Add(string state, string title)
        {
            var items = results.Where(r => r.State == state).Select(r => $"{r.Label} {r.Detail}").ToArray();
            if (items.Length > 0) text.Add($"{title} · {string.Join(", ", items)}.");
        }

        async Task<Result> Read(string label, string? id, Version? local)
        {
            if (local == null) return new(label, "unknown", "(build version unavailable)");
            string url = id == null ? RuntimeIndex : $"{Search}{id.ToLowerInvariant()}&take=1&prerelease=false&semVerLevel=2.0.0";
            try
            {
                var bytes = await client.GetByteArrayAsync(url).ConfigureAwait(false);
                using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
                var root = json.RootElement;
                Version? available;
                string note = "";
                if (id == null)
                {
                    var runtime = root.GetProperty("releases-index").EnumerateArray()
                        .Single(r => r.GetProperty("channel-version").GetString() == local.ToString(2));
                    available = Stable(runtime.GetProperty("latest-runtime").GetString());
                    if (available?.Major != local.Major || available.Minor != local.Minor) available = null;
                    if (runtime.GetProperty("support-phase").GetString() == "eol")
                        return new(label, "review", $"{local} (support ended)");
                    if (runtime.TryGetProperty("security", out var flag) && flag.ValueKind == JsonValueKind.True)
                        note = " (security release)";
                }
                else
                {
                    var package = root.GetProperty("data").EnumerateArray().Single(p =>
                        string.Equals(p.GetProperty("id").GetString(), id, StringComparison.OrdinalIgnoreCase));
                    available = package.GetProperty("versions").EnumerateArray()
                        .Select(v => Stable(v.GetProperty("version").GetString()))
                        .Where(v => v?.Major == local.Major).Max();
                }
                if (available == null) return new(label, "unknown", "(no matching version)");
                if (available > local) return new(label, "update", $"{local} → {available}{note}");
                if (available < local) return new(label, "review", $"{local} (ahead of feed)");
                return new(label, "ok", local.ToString());
            }
            catch (OperationCanceledException) { return new(label, "unknown", "(timeout)"); }
            catch (HttpRequestException e)
            {
                return new(label, "unknown", e.StatusCode is { } code ? $"(HTTP {(int)code})" : "(request failed)");
            }
            catch (IOException) { return new(label, "unknown", "(response interrupted)"); }
            catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
            {
                return new(label, "unknown", "(unexpected response)");
            }
        }
    }

    private static Version? Stable(string? raw)
    {
        if (raw is not { Length: > 0 and <= 128 }) return null;
        // Build metadata does not affect SemVer ordering. Preserve the fourth
        // component used by the WebView2 SDK and exclude prereleases.
        var value = raw.Split('+', 2)[0];
        if (!value.All(c => c == '.' || char.IsAsciiDigit(c)) || !Version.TryParse(value, out var v) || v.Build < 0)
            return null;
        return v.Revision == 0 ? new Version(v.Major, v.Minor, v.Build) : v;
    }
}
