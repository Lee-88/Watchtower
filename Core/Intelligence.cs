using System.Text;
using System.Text.Json;
using Net = System.Net.IPNetwork;

namespace Watchtower;

public sealed record Registration(string Ip, string Name, string Handle, string Country, string Start, string End, string Registry, DateTimeOffset Retrieved);
public sealed record Indicator(Net Range, string Reference);

/// Only fixed HTTPS origins. Redirects for RDAP are validated manually, including path and IP.
internal sealed class Intelligence
{
    static readonly Uri[] Registries = new[] {
        "https://rdap.afrinic.net/rdap/", "https://rdap.apnic.net/",
        "https://rdap.arin.net/registry/", "https://rdap.db.ripe.net/", "https://rdap.lacnic.net/rdap/"
    }.Select(x => new Uri(x)).ToArray();
    static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
    { Timeout = TimeSpan.FromSeconds(18), MaxResponseContentBufferSize = 2_500_000 };
    static Intelligence() => Http.DefaultRequestHeaders.UserAgent.ParseAdd("Watchtower-Desktop/1.0");
    readonly Dictionary<string,(DateTimeOffset At,string Json)> bootstrap = [];
    readonly Dictionary<string,Registration> cache = [];
    readonly SemaphoreSlim online = new(1,1);
    readonly string feedFile;
    volatile Feed? feed;
    volatile string? problem;
    public sealed record Feed(DateTimeOffset Date, string Credits, Indicator[] Rules);

    public Intelligence(string directory)
    {
        feedFile = Path.Combine(directory,"spamhaus.json");
        if (!File.Exists(feedFile)) return;
        try
        {
            if (new FileInfo(feedFile).Length > 6000000) throw new InvalidDataException();
            var texts = JsonSerializer.Deserialize<string[]>(File.ReadAllText(feedFile))!;
            feed = ParseFeed(texts);
        }
        catch { problem = "Unreadable DROP cache. Request a fresh list."; }
    }

    internal static Uri ResolveRegistry(IPAddress ip, string bootstrap)
    {
        using var doc = JsonDocument.Parse(bootstrap);
        int best = -1;
        Uri? selected = null;
        foreach (var service in doc.RootElement.GetProperty("services").EnumerateArray())
        {
            var u = service[1].EnumerateArray().Select(x => x.GetString())
                .Select(x => Registries.FirstOrDefault(r => r.AbsoluteUri == x)).FirstOrDefault(x => x != null);
            foreach (var entry in service[0].EnumerateArray())
                // Do not send the address to a less-specific registry if the authority is unknown.
                if (Net.TryParse(entry.GetString(),out var range) && range.Contains(ip) &&
                    (range.PrefixLength > best || (range.PrefixLength == best && selected == null)))
                    (best, selected) = (range.PrefixLength, u);
        }
        return selected ?? throw new InvalidOperationException("No recognized regional registry for this IP.");
    }

    public async Task<Registration> Lookup(string ip)
    {
        if (!AddressPolicy.IsPublic(ip)) throw new ArgumentException("Only public IPs can be looked up. Local and special addresses stay here.");
        ip = AddressPolicy.Normalize(IPAddress.Parse(ip));
        await online.WaitAsync();
        try
        {
            if (cache.TryGetValue(ip,out var prior) && DateTimeOffset.UtcNow - prior.Retrieved < TimeSpan.FromHours(6)) return prior;
            var family = ip.Contains(':') ? "ipv6" : "ipv4";
            if (!bootstrap.TryGetValue(family,out var list) || DateTimeOffset.UtcNow - list.At > TimeSpan.FromDays(1))
                bootstrap[family] = list = (DateTimeOffset.UtcNow,await Http.GetStringAsync($"https://data.iana.org/rdap/{family}.json"));
            var registry = ResolveRegistry(IPAddress.Parse(ip),list.Json);
            for (var i=0;i<4;i++)
            {
                using var res = await Http.GetAsync(new Uri(registry,"ip/"+ip));
                if ((int)res.StatusCode is 301 or 302 or 303 or 307 or 308)
                {
                    var redirect = res.Headers.Location;
                    registry = Registries.FirstOrDefault(r => redirect == new Uri(r,"ip/"+ip))
                        ?? throw new InvalidDataException("Registry referral did not match an approved address.");
                    continue;
                }
                res.EnsureSuccessStatusCode();
                var record = ParseRegistration(ip, registry, await res.Content.ReadAsStringAsync());
                if (cache.Count >= 256) cache.Clear();
                return cache[ip] = record;
            }
            throw new InvalidDataException("Too many registry referrals.");
        }
        finally { online.Release(); }
    }

    internal static Registration ParseRegistration(string ip, Uri registry, string json)
    {
        using var doc = JsonDocument.Parse(json);
        string Read(string name) => doc.RootElement.TryGetProperty(name, out var x) && x.ValueKind == JsonValueKind.String
            ? new string(x.GetString()!.Where(c => !char.IsControl(c) &&
                char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format).Take(180).ToArray())
            : "—";
        var requested = IPAddress.Parse(ip);
        // Compare bytes in network order. A valid HTTP response can still describe an unrelated block.
        if (!string.Equals(Read("objectClassName"), "ip network", StringComparison.OrdinalIgnoreCase) ||
            !IPAddress.TryParse(Read("startAddress"), out var first) || !IPAddress.TryParse(Read("endAddress"), out var last) ||
            first.AddressFamily != requested.AddressFamily || last.AddressFamily != requested.AddressFamily ||
            first.GetAddressBytes().AsSpan().SequenceCompareTo(requested.GetAddressBytes()) > 0 ||
            last.GetAddressBytes().AsSpan().SequenceCompareTo(requested.GetAddressBytes()) < 0)
            throw new InvalidDataException("The registry did not return a network covering this address.");
        return new(ip, Read("name"), Read("handle"), Read("country"), first.ToString(), last.ToString(),
            registry.Host, DateTimeOffset.UtcNow);
    }

    internal static Feed ParseFeed(string[] texts)
    {
        if (texts.Length != 2) throw new InvalidDataException("Both DROP lists required.");
        List<Indicator> rules = [];
        List<string> notices = [];
        DateTimeOffset date = DateTimeOffset.MaxValue;
        for (int i=0;i<2;i++)
        {
            var before = rules.Count;
            var bytes = 0;
            foreach (var line in texts[i].Split('\n'))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                if (notices.Count != i) throw new InvalidDataException("Expected the DROP metadata at the end.");
                using var doc = JsonDocument.Parse(line);
                var item = doc.RootElement;
                if (item.TryGetProperty("cidr",out var cidr))
                {
                    var n = Net.Parse(cidr.GetString()!);
                    var id = item.GetProperty("sblid").GetString();
                    if (n.BaseAddress.GetAddressBytes().Length != (i==0 ? 4 : 16) || n.PrefixLength < (i==0 ? 8 : 12) ||
                        id is not { Length: > 3 and <= 24 } || !id.StartsWith("SBL",StringComparison.Ordinal) ||
                        !id.Skip(3).All(char.IsAsciiDigit) || rules.Count >= 40000)
                        throw new InvalidDataException("Unexpected DROP range or reference.");
                    rules.Add(new(n,id));
                    bytes += Encoding.UTF8.GetByteCount(line) + 1; // The LF is part of the published byte count.
                }
                else
                {
                    var credit = item.GetProperty("copyright").GetString();
                    if (item.GetProperty("type").GetString() != "metadata" ||
                        item.GetProperty("records").GetInt32() != rules.Count - before ||
                        item.GetProperty("size").GetInt32() != bytes ||
                        string.IsNullOrWhiteSpace(credit) || credit.Length > 240 || credit.Any(char.IsControl))
                        throw new InvalidDataException("Invalid DROP metadata or incomplete download.");
                    var stamp = DateTimeOffset.FromUnixTimeSeconds(item.GetProperty("timestamp").GetInt64());
                    if (stamp > DateTimeOffset.UtcNow.AddHours(1)) throw new InvalidDataException("DROP timestamp is in the future.");
                    if (stamp < date) date = stamp;
                    notices.Add(credit);
                }
            }
            if (rules.Count == before || notices.Count != i+1) throw new InvalidDataException("Incomplete DROP list.");
        }
        return new(date,string.Join(" · ",notices.Distinct()),rules.ToArray());
    }
    public async Task<string> Refresh()
    {
        await online.WaitAsync();
        try
        {
            if (feed != null && File.GetLastWriteTimeUtc(feedFile) > DateTime.UtcNow.AddHours(-1))
                throw new InvalidOperationException("Already downloaded in the past hour. Please wait before refreshing.");
            string[] raw = [await Http.GetStringAsync("https://www.spamhaus.org/drop/drop_v4.json"),
                            await Http.GetStringAsync("https://www.spamhaus.org/drop/drop_v6.json")];
            var parsed = ParseFeed(raw);
            if (!Fresh(parsed)) throw new InvalidDataException("The source lists are older than 48 hours.");
            await Task.Run(()=>LocalFile.Write(feedFile,JsonSerializer.Serialize(raw)));
            feed = parsed;
            problem = null;
            return $"Updated {parsed.Rules.Length:N0} network ranges. Matching is local.";
        }
        finally { online.Release(); }
    }
    static bool Fresh(Feed? f) => f != null && f.Date <= DateTimeOffset.UtcNow.AddHours(1) &&
        DateTimeOffset.UtcNow - f.Date < TimeSpan.FromHours(48);
    public Health Status()
    {
        var f = feed;
        if (f == null) return new("Spamhaus DROP", problem == null ? "off":"error",problem ?? "No list loaded. Request a download in Controls.");
        return new("Spamhaus DROP",Fresh(f)?"ok":"limited",
            $"{f.Rules.Length:N0} ranges · {f.Date:u} · {f.Credits}" + (Fresh(f)?"":" · Expired. Matching paused."));
    }

    readonly Dictionary<string,DateTimeOffset> last = [];
    Feed? inspected;
    public void Inspect(SensorContext ctx, List<SocketRow> sockets, List<TransferRow> transfers)
    {
        var f = feed;
        if (!Fresh(f)) return;
        var now = DateTimeOffset.UtcNow;
        // Refresh() can swap the list on another thread. Only the monitor worker mutates this cache.
        if (!ReferenceEquals(inspected, f) || last.Count > 4096) last.Clear();
        inspected = f;
        var peers = sockets.Where(x => x.State=="Established").Select(x => (x.RemoteIp,x.Process))
            .Concat(transfers.Select(x => (x.RemoteIp,x.Process))).Distinct();
        foreach (var (ip,process) in peers)
        {
            if (last.TryGetValue(ip,out var until) && now < until || !AddressPolicy.IsPublic(ip)) continue;
            var addr = IPAddress.Parse(ip);
            if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
            var hit = f!.Rules.FirstOrDefault(x => x.Range.Contains(addr));
            last[ip] = now.AddMinutes(hit==null?1:30);
            if (hit != null) ctx.Report(new("Network","high","Spamhaus DROP match",
                $"{process} · {ip} in {hit.Range} · {hit.Reference} · list {f.Date:u}. Verify the process and endpoint before taking action.",
                ip,process,Key:"drop-"+ip));
        }
    }
}
