using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Watchtower;

internal sealed record AdvisoryStatus(int Count, DateTimeOffset? Downloaded, string Version, string State, string Detail, int NewCount = 0);
internal sealed record AdvisoryPage(AdvisoryStatus Status, int Matches, List<AdvisoryRow> Rows);
internal sealed record AdvisoryRow(string Id, string Vendor, string Product, string Title, string Added, string Action);

/// The public catalog is a reading list, independent of machine inventory and observed events.
/// Only an explicit refresh or individual NVD lookup uses the network. Catalog searches and filters run locally.
internal sealed class Advisories(string directory)
{
    private const string Source = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    // The current NVD API uses the plural parameter. Accept exactly one CVE, never a list or device identifier.
    private const string Nvd = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=";
    private const int ByteLimit = 8 * 1024 * 1024, ItemLimit = 10000, PageSize = 50;
    private readonly string file = Path.Combine(directory, "cisa-advisories.json");
    private readonly object gate = new();
    private readonly SemaphoreSlim updating = new(1, 1);
    private bool loaded, invalid;
    private bool lookingUp;
    private long nextLookup;
    private Catalog? current;
    private static readonly JsonDocumentOptions Options = new() { MaxDepth = 12, AllowDuplicateProperties = false };
    private static readonly Regex Cve = new(@"\ACVE-[0-9]{4}-[0-9]{4,19}\z", RegexOptions.NonBacktracking);
    private static readonly Regex Revision = new(@"\A[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,5})?\z", RegexOptions.NonBacktracking);

    // Cache only product labels and local classifications. Never retain or follow feed
    // links, commands, notes, remediation instructions or vulnerability descriptions.
    private sealed record Item(string Id, string Vendor, string Product, string Added, string Category, string Impact, bool IsNew = false);
    private sealed record Catalog(int Format, string Version, DateTimeOffset Published, DateTimeOffset Downloaded, int Count, Item[] Items)
    {
        [System.Text.Json.Serialization.JsonIgnore]
        public int NewCount { get; init; } = Items.Count(i => i.IsNew);
    }
    private static readonly Dictionary<string, string> Titles = new()
    {
        ["permissions"] = "An account could gain extra permissions",
        ["privacy"] = "Private information could be exposed",
        ["access"] = "A security check could be bypassed",
        ["code"] = "Unwanted code could run",
        ["availability"] = "The product could stop responding",
        ["review"] = "Check the vendor’s security guidance"
    };
    private static readonly Dictionary<string, string> Actions = new()
    {
        ["windows"] = "If you use this product, check Windows Update. Follow the vendor’s guidance for this CVE and restart if asked.",
        ["browser"] = "Check for updates in your browser’s About menu. Save your work before restarting it. Replace unsupported browsers.",
        ["network"] = "Check your model in the manufacturer’s app or support site. Ask your provider about updates for equipment they manage.",
        ["other"] = "If you use this product, look up the CVE on the vendor’s support site. Follow their update or replacement advice."
    };

    private static string Category(string product, string name)
    {
        string label = product + " " + name;
        bool Has(string s) => label.Contains(s, StringComparison.OrdinalIgnoreCase);
        if (Has("Chromium") || Has("Chrome") || Has("Firefox") || Has("Safari") || Has("WebKit") ||
            Has("Microsoft Edge") || Has("Internet Explorer") || Has("Browser")) return "browser";
        if (Has("Windows") || Has("Win32k") || Has("Microsoft Defender")) return "windows";
        if (Has("Router") || Has("Firewall") || Has("Gateway") || Has("Wi-Fi") || Has("Wireless") ||
            Has("Modem") || Has("Network Appliance") || Has("VPN") || Has("Network Attached Storage") ||
            Has("Network-Attached Storage") || Has("FortiOS") || Has("PAN-OS")) return "network";
        return "other";
    }

    private static string Impact(string name)
    {
        bool Has(string s) => name.Contains(s, StringComparison.OrdinalIgnoreCase);
        if (Has("Elevation of Privilege") || Has("Privilege Escalation")) return "permissions";
        if (Has("Information Disclosure") || Has("Information Exposure")) return "privacy";
        if (Has("Bypass") || Has("Improper Authentication")) return "access";
        if (Has("Code Execution") || Has("Command Injection")) return "code";
        if (Has("Denial of Service")) return "availability";
        return "review";
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidDataException("CISA catalog validation failed.");
    }

    private static string Text(JsonElement obj, string key, int limit)
    {
        var value = obj.GetProperty(key);
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { } s ||
            string.IsNullOrWhiteSpace(s) || s.Length > limit || s.Contains("://", StringComparison.Ordinal) ||
            s.Any(c => c is '<' or '>' || char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format))
            throw new InvalidDataException("Unexpected CISA catalog field.");
        return s.Trim();
    }

    private static Catalog Parse(JsonDocument document, DateTimeOffset now, bool cached)
    {
        var root = document.RootElement;
        if (cached) Require(root.GetProperty("Format").GetInt32() == 1);
        var version = Text(root, cached ? "Version" : "catalogVersion", 30);
        var published = root.GetProperty(cached ? "Published" : "dateReleased").GetDateTimeOffset();
        var downloaded = cached ? root.GetProperty("Downloaded").GetDateTimeOffset() : now;
        Require(Revision.IsMatch(version) && published.Year >= 2021 && published.Offset == TimeSpan.Zero &&
            published <= downloaded.AddHours(1) && downloaded <= now.AddHours(1));
        var count = root.GetProperty(cached ? "Count" : "count").GetInt32();
        var array = root.GetProperty(cached ? "Items" : "vulnerabilities");
        Require(count is > 0 and <= ItemLimit && array.GetArrayLength() == count);
        var seen = new HashSet<string>(count, StringComparer.Ordinal);
        Item[] items = new Item[count];
        int index = 0;
        foreach (var row in array.EnumerateArray())
        {
            var id = Text(row, cached ? "Id" : "cveID", 28);
            var vendor = Text(row, cached ? "Vendor" : "vendorProject", 128);
            var product = Text(row, cached ? "Product" : "product", 320);
            var added = Text(row, cached ? "Added" : "dateAdded", 10);
            Require(Cve.IsMatch(id) && seen.Add(id));
            Require(DateOnly.TryParseExact(added, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
                && date.Year >= 2021 && date <= DateOnly.FromDateTime(published.UtcDateTime));
            string category, impact;
            if (cached)
            {
                category = Text(row, "Category", 8);
                impact = Text(row, "Impact", 16);
                Require(Actions.ContainsKey(category) && Titles.ContainsKey(impact));
            }
            else
            {
                var name = Text(row, "vulnerabilityName", 512);
                Require(row.GetProperty("shortDescription").ValueKind == JsonValueKind.String &&
                    row.GetProperty("requiredAction").ValueKind == JsonValueKind.String &&
                    DateOnly.TryParseExact(Text(row,"dueDate",10), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _));
                category = Category(product, name);
                impact = Impact(name);
            }
            bool isNew = cached && row.TryGetProperty("IsNew", out var flag) && flag.GetBoolean();
            items[index++] = new(id, vendor, product, added, category, impact, isNew);
        }
        Array.Sort(items, (a, b) => a.Added == b.Added
            ? string.CompareOrdinal(a.Id, b.Id) : string.CompareOrdinal(b.Added, a.Added));
        return new(1, version, published, downloaded, count, items);
    }

    private Catalog? Load()
    {
        lock (gate)
        {
            if (loaded) return current;
            loaded = true;
            try
            {
                using var input = File.OpenRead(file);
                Require(input.Length is > 0 and <= ByteLimit);
                using var document = JsonDocument.Parse(input, Options);
                current = Parse(document, DateTimeOffset.UtcNow, true);
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
            catch (Exception e) when (IsInvalid(e) || e is IOException or UnauthorizedAccessException) { invalid = true; }
            return current;
        }
    }

    private static bool IsInvalid(Exception e) => e is InvalidDataException or JsonException or InvalidOperationException
        or FormatException or KeyNotFoundException or ArgumentOutOfRangeException;

    private static SocketsHttpHandler PublicSource() => new()
    {
        AllowAutoRedirect = false, UseCookies = false, ActivityHeadersPropagator = null,
        ConnectTimeout = TimeSpan.FromSeconds(7), MaxResponseHeadersLength = 32
    };

    public Task<string> RefreshAsync() => RefreshUsingAsync(PublicSource());

    public Task<string> LookupAsync(string id) => LookupUsingAsync(id, PublicSource());

    internal async Task<string> LookupUsingAsync(string id, HttpMessageHandler handler)
    {
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 1024 * 1024 };
        if (id is not { Length: >= 13 and <= 28 } || !Cve.IsMatch(id))
            throw new ArgumentException("Enter one public CVE ID in the form CVE-YYYY-1234.");
        lock (gate)
        {
            long now = Environment.TickCount64;
            if (lookingUp) throw new InvalidOperationException("A lookup is already in progress.");
            if (nextLookup > now)
                throw new InvalidOperationException($"Please wait {(nextLookup - now + 999) / 1000} seconds before another NVD lookup.");
            nextLookup = now + 7000;
            lookingUp = true;
        }
        try
        {
            using var response = await client.GetAsync(Nvd + id).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                lock (gate) nextLookup = Environment.TickCount64 + 30000;
                return "NVD is limiting requests. Wait at least 30 seconds before trying again.";
            }
            if (response.StatusCode != HttpStatusCode.OK ||
                !string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase))
                return "NVD did not return a usable record. Check the ID and try again later.";
            using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var json = JsonDocument.Parse(stream, Options);
            var root = json.RootElement;
            var rows = root.GetProperty("vulnerabilities");
            int count = root.GetProperty("totalResults").GetInt32();
            Require(count is 0 or 1 && rows.GetArrayLength() == count);
            if (count == 0) return $"NVD returned no published record for {id}. Check the ID and try again later.";
            var cve = rows[0].GetProperty("cve");
            Require(cve.GetProperty("id").GetString() == id);
            string Date(string key) => cve.GetProperty(key).GetDateTimeOffset().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string status = Text(cve, "vulnStatus", 40);
            if (status is not ("Received" or "Awaiting Analysis" or "Undergoing Analysis" or "Analyzed" or "Modified"
                or "Rejected" or "Deferred" or "Awaiting Enrichment" or "Undergoing Enrichment" or "Enriched" or "Not Scheduled"))
                status = "Status unavailable";
            string advice = status == "Rejected" ? "This record was rejected. Check the vendor’s current security guidance."
                : "This public rating cannot tell whether your device is affected. Check the vendor’s guidance for your version.";
            return $"NIST NVD · {id} · {status} · {Severity(cve)} · Published {Date("published")} · Updated {Date("lastModified")}. {advice}";
        }
        catch (Exception e) when (IsInvalid(e) || e is OperationCanceledException or HttpRequestException or IOException)
        {
            throw new InvalidOperationException("Could not verify the NVD record. Check the ID and try again later.");
        }
        finally { lock (gate) lookingUp = false; }
    }

    // Use the newest available CVSS generation. Prefer the primary rating within that generation.
    // No response text, configuration data, vector strings or links enter the UI or the cache.
    private static string Severity(JsonElement cve)
    {
        if (cve.TryGetProperty("metrics", out var metrics))
        {
            foreach (var (name, version) in new[] { ("cvssMetricV40","4.0"), ("cvssMetricV31","3.1"),
                      ("cvssMetricV30","3.0"), ("cvssMetricV2","2.0") })
            {
                if (!metrics.TryGetProperty(name, out var ratings)) continue;
                string? fallback = null;
                foreach (var rating in ratings.EnumerateArray())
                {
                    var data = version == "2.0" ? rating : rating.GetProperty("cvssData");
                    if (!data.TryGetProperty("baseSeverity", out var field)) continue;
                    var level = field.GetString();
                    if (level is not ("NONE" or "LOW" or "MEDIUM" or "HIGH" or "CRITICAL")) continue;
                    string result = $"Severity {level} (CVSS {version})";
                    if (rating.TryGetProperty("type", out var type) && type.GetString() == "Primary") return result;
                    fallback ??= result;
                }
                if (fallback != null) return fallback;
            }
        }
        return "Severity unavailable";
    }

    internal async Task<string> RefreshUsingAsync(HttpMessageHandler handler)
    {
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(25), MaxResponseContentBufferSize = ByteLimit };
        if (!await updating.WaitAsync(0).ConfigureAwait(false)) return "A CISA refresh is already in progress.";
        try
        {
            using var response = await client.GetAsync(Source).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK ||
                !string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Unexpected catalog response.");
            using var body = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var document = JsonDocument.Parse(body, Options);
            var next = Parse(document, DateTimeOffset.UtcNow, false);
            if (Load() is { } previous)
            {
                Require(next.Published >= previous.Published);
                // Compare identifiers, not dates. A late addition can have an older date.
                // Checking the same revision twice should not clear the additions.
                var existing = previous.Items.ToDictionary(i => i.Id, i => i.IsNew, StringComparer.Ordinal);
                int count = 0;
                for (int i=0; i<next.Items.Length; i++)
                {
                    var item = next.Items[i];
                    if (!existing.TryGetValue(item.Id, out var fresh) || (previous.Version == next.Version && fresh))
                    {
                        next.Items[i] = item with { IsNew = true };
                        count++;
                    }
                }
                next = next with { NewCount = count };
            }
            string temp = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    await JsonSerializer.SerializeAsync(stream, next).ConfigureAwait(false);
                    Require(stream.Length <= ByteLimit);
                    stream.Flush(true);
                }
                File.Move(temp, file, true);
            }
            finally
            {
                try { File.Delete(temp); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
            lock (gate) { current = next; invalid = false; }
            return $"Downloaded {next.Count:N0} CISA advisories. No software was installed.";
        }
        catch (Exception e) when (IsInvalid(e) || e is OperationCanceledException or HttpRequestException or IOException or UnauthorizedAccessException)
        {
            string message = IsInvalid(e) ? "Could not verify the CISA catalog. The saved copy was left unchanged."
                : "Could not download or save the CISA catalog. Check your connection and local storage.";
            // The desktop displays GetBaseException(). Keep parser details and untrusted
            // response data out of error messages.
            throw new InvalidOperationException(message);
        }
        finally { updating.Release(); }
    }

    public AdvisoryStatus Status() => StatusFor(Load());

    private AdvisoryStatus StatusFor(Catalog? data)
    {
        if (data == null) return invalid
            ? new(0, null, "", "error", "The saved CISA catalog is unreadable. Request a fresh download.")
            : new(0, null, "", "off", "Download the public CISA catalog to browse advisories on this computer.");
        var cutoff = DateTimeOffset.UtcNow.AddDays(-7);
        bool stale = data.Published < cutoff || data.Downloaded < cutoff;
        return new(data.Count, data.Downloaded, data.Version, stale ? "limited" : "ok",
            $"CISA published this catalog on {data.Published:yyyy-MM-dd}. " +
            (stale ? "This copy is over a week old. Check for updates. " : "") +
            "A listing alone cannot tell whether your computer is affected.", data.NewCount);
    }

    public AdvisoryPage Read(string text, string category, int offset)
    {
        var data = Load();
        var status = StatusFor(data);
        if (data == null) return new(status, 0, []);
        offset = Math.Max(0, offset);
        var words = text[..Math.Min(text.Length, 120)].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        int matches = 0;
        List<AdvisoryRow> rows = [];
        foreach (var item in data.Items)
        {
            if (category == "new" ? !item.IsNew : category != "all" && item.Category != category) continue;
            var title = Titles[item.Impact];
            if (!ContainsAll(item, title, words)) continue;
            if (matches++ < offset || rows.Count == PageSize) continue;
            rows.Add(new(item.Id, item.Vendor, item.Product, title, item.Added, Actions[item.Category]));
        }
        return new(status, matches, rows);
    }

    private static bool ContainsAll(Item item, string title, string[] words)
    {
        const StringComparison ic = StringComparison.OrdinalIgnoreCase;
        foreach (var word in words)
            if (!item.Vendor.Contains(word, ic) && !item.Product.Contains(word, ic) &&
                !item.Id.Contains(word, ic) && !title.Contains(word, ic)) return false;
        return true;
    }
}
