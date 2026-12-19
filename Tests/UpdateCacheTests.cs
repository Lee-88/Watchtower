using Watchtower;

public static class UpdateCacheTests
{
    public sealed record Update(string? Title);
    public sealed record SearchResult(int ResultCode, List<Update> Updates);
    public sealed class Session
    {
        public bool AcceptOffline { get; init; } = true;
        bool online = true;
        public bool Online { get => online; set { if (AcceptOffline) online = value; } }
        public bool CanAutomaticallyUpgradeService { get; set; } = true;
        public int Code { get; init; } = 2;
        public string? Filter { get; private set; }
        public List<Update> Updates { get; init; } = [];
        public Session CreateUpdateSearcher() => this;
        public SearchResult Search(string filter)
        {
            Filter = filter;
            if (Online || CanAutomaticallyUpgradeService) throw new InvalidOperationException();
            return new(Code, Updates);
        }
    }

    static void Require(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    public static void Run()
    {
        var empty = new Session();
        var report = UpdateCache.ReadWith(() => empty, null);
        Require(empty.Filter == "IsInstalled=0 and IsHidden=0 and Type='Software'" &&
            report is { State: "ok", Titles.Count: 0 } && report.Detail.Contains("out of date") &&
            !report.Detail.Contains("Last successful"), "Offline criteria or cache caveat missing");
        var declined = new Session { AcceptOffline = false };
        Require(UpdateCache.ReadWith(() => declined, null).State == "unknown" && declined.Filter == null,
            "Search attempted without verified offline mode");
        var partial = new Session { Code = 3, Updates = [new("Partial result")] };
        Require(UpdateCache.ReadWith(() => partial, null) is { State: "unknown", Titles.Count: 0 },
            "Partial search reported as complete");
        var error = UpdateCache.ReadWith(() => throw new UnauthorizedAccessException("private"), null);
        Require(error.State == "unknown" && !error.Detail.Contains("private"), "Windows Update failure");
        var pending = new Session { Updates = [new("A\nB\u202EC"), new(null), new(new string('X', 300))] };
        report = UpdateCache.ReadWith(() => pending, new DateTime(2020, 2, 3, 4, 5, 0, DateTimeKind.Utc));
        Require(report is { State: "review", Titles.Count: 3 } && report.Titles[0] == "A B C" &&
            report.Titles[1].Length > 0 && report.Titles[2].Length <= 257 &&
            report.Detail.Contains("2020-02-03 04:05 UTC"), "Update titles or timestamp");
        var many = new Session { Updates = Enumerable.Repeat(new Update("Test"), 1000).ToList() };
        report = UpdateCache.ReadWith(() => many, DateTime.MaxValue);
        Require(report.Titles.Count == 50 && report.Detail.Contains("1000") && !report.Detail.Contains("UTC"),
            "Report limit, full count or invalid time");

        if (Environment.GetEnvironmentVariable("WATCHTOWER_CHECK_UPDATE_CACHE") == "1")
        {
            var actual = UpdateCache.Read();
            Console.WriteLine($"Offline Windows Update cache ({actual.State}) {actual.Detail}");
            Require(actual.State is "ok" or "review", "Local Windows Update cache unavailable");
        }
    }
}
