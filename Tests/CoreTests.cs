using System.Net;
using Microsoft.Data.Sqlite;
using Watchtower;

public static class CoreTests
{
    const long Minute = 60_000, Day = 86_400_000;
    static readonly long Now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / Minute * Minute;
    static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    static void Isolated(Action<string> test)
    {
        var dir = Directory.CreateTempSubdirectory("WatchtowerTest-");
        try { test(dir.FullName); }
        finally
        {
            foreach (string file in new[] { "settings.json", "settings.json.tmp", "activity.sqlite",
                "activity.sqlite-wal", "activity.sqlite-shm", "activity.sqlite-journal" })
                File.Delete(Path.Combine(dir.FullName, file));
            dir.Delete();
        }
    }

    static Sample Point(long at) => new(at, 2, 30, 10, 4, 2, null, null, null);
    static DateTimeOffset At(long ms) => DateTimeOffset.FromUnixTimeMilliseconds(ms);
    static TransferRow Flow(long ms) => new(At(ms), "TCP", "outbound", 7500, "firefox",
        "192.168.1.2", 50000, "203.0.113.42", 443, 824, 2);
    static List<Entry> Events(History db, Query query, int limit = 151) => (List<Entry>)db.Read(query, limit);
    static List<FlowEntry> Flows(History db, string text = "") =>
        (List<FlowEntry>)db.Read(new("transfers", Text: text));

    static void RecordingGaps(string dir)
    {
        using var history=new History(dir);
        foreach(long at in new long[]{Now-3601000,Now-220000,Now-205000,Now-27737,Now-25737,Now-2000})
            history.Append(Point(at),[],[],30);
        using var reader=History.Observe(dir);
        var gaps=reader.RecentGaps(Now)!;
        Require(gaps.Count==2 && gaps.Latest[1].After-gaps.Latest[1].Before==177263 &&
            gaps.Latest[0].After==Now-2000 && gaps.First==Now-220000,"Only completed sampling gaps longer than 15 seconds in the last hour");
        Require(reader.RecentGaps(Now+3600000)!.First==null,"An empty history must not imply continuous monitoring");
    }

    public static void Run()
    {
        Isolated(RecordingGaps);
        Isolated(Configuration);
        Isolated(Lifecycle);
        Isolated(Retention);
        Isolated(Backfill);
        Isolated(Pressure);
        Isolated(AlertPressure);
        Isolated(Burst);
        var pattern = new InboundPattern();
        for (int i=0;i<10;i++)
            Require(!pattern.Observe("192.168.1.5",443,At(Now+i*1000)), "Repeated access to one service");
        for (int i=0;i<5;i++)
            Require(!pattern.Observe("192.168.1.5",3000+i,At(Now+90000+i)), "Expired observations must not contribute");
        Require(!pattern.Observe("192.168.1.6",3010,At(Now+90010)), "Peer state must be independent");
        Require(pattern.Observe("192.168.1.5",3010,At(Now+90011)), "Distinct inbound ports should alert");
        for (int i=0;i<10;i++)
            Require(!pattern.Observe("192.168.1.5",3020+i,At(Now+90012+i)), "Cooldown for repeated reports");
    }

    static void Configuration(string directory)
    {
        Require(AddressPolicy.Normalize(IPAddress.Parse("::ffff:192.168.1.2")) == "192.168.1.2",
            "IPv4-mapped normalization");
        foreach (string value in new[] { "127.0.0.1", "10.2.3.4", "192.168.1.2", "100.64.0.1",
            "169.254.1.1", "172.31.255.254", "192.0.2.1", "203.0.113.1", "198.18.0.1", "224.0.0.1",
            "255.255.255.255", "::1", "::ffff:10.0.4.5", "fe80::abcd%4", "fd00::1", "2001:db8::1",
            "ff02::1", "invalid", "localhost" })
            Require(!AddressPolicy.IsPublic(value), "Public lookup permitted for " + value);
        foreach (string value in new[] { "1.1.1.1", "::ffff:8.8.8.8", "2606:4700:4700::1111" })
            Require(AddressPolicy.IsPublic(value), "Public IP rejected: " + value);

        var cfg = new Settings(7, true, false, true, ["192.168.1.2", "2001:DB8::1", "2001:db8::1"],
            [directory, Path.Combine(directory, ".")]).Validate();
        Require(cfg.Trusted.SequenceEqual(["192.168.1.2", "2001:db8::1"]) && cfg.Folders.Length == 1,
            "Deduplicating canonical IPs and folders");
        var context = new SensorContext(_ => { }) { Trusted = cfg.Trusted };
        Require(context.IsTrusted("::ffff:192.168.1.2") && !context.IsTrusted("192.168.1.3"),
            "Trust must apply only to the exact normalized IP");
        cfg.Store(directory);
        var loaded = Settings.Load(directory);
        Require(loaded.Days == 7 && loaded.Transfers && !loaded.Keyboard && loaded.Popups &&
            loaded.Trusted.SequenceEqual(cfg.Trusted) && loaded.Folders.SequenceEqual(cfg.Folders),
            "Settings round trip");
        foreach (var invalid in new[] { cfg with { Days = 0 }, cfg with { Days = 31 },
            cfg with { Trusted = ["127.1"] }, cfg with { Trusted = ["192.168.1.0/24"] },
            cfg with { Trusted = ["host.example"] }, cfg with { Folders = ["relative"] },
            cfg with { Folders = [@"\\server\share"] } })
        {
            bool rejected = false;
            try { invalid.Validate(); }
            catch (ArgumentException) { rejected = true; }
            Require(rejected, "Invalid setting accepted");
        }
    }

    static void Lifecycle(string directory)
    {
        long t = Now - 10 * Minute;
        long critical;
        using (var db = new History(directory))
        {
            var first = db.Append(Point(t),
            [
                new("Network", "info", "Session", "Connected", "203.0.113.1", "chrome"),
                new("Remote", "high", "Unexpected source", "Review the peer", "192.168.1.9"),
                new("Defender", "critical", "Detection", "Test incident"),
                new("Files", "notice", "Changed", "Document changed", Path: @"C:\Example\report.txt")
            ], [], 30);
            critical = first.Entries.Single(x => x.Severity == "critical").Id;
            Require(first.Stats is { Alerts: 2, Critical: 1, SizeBytes: > 0, FirstTransfer: null } &&
                first.Stats.Oldest == t, "Initial history stats");
            var unavailable = db.Series(86400, t + 10_000).Single();
            Require(unavailable is { WebRx: null, WebTx: null, Keys: null }, "Unavailable metrics became zero");
            var sample = Point(t + 2000) with { Connections = 8, Browsers = 4, WebRx = 17, WebTx = 0, Keys = 3, PacketsIn=5, PacketsOut=3 };
            var next = db.Append(sample, [], [Flow(t + 500)], 30);
            db.Append(sample, [], [], 30);
            Require(next.Stats.FirstTransfer == t + 500, "Earliest transfer timestamp");
            var summary = db.Series(86400, t + 10_000).Single();
            Require(summary is { Seconds: 4, Rx: 60, Tx: 20, Connections: 6, Browsers: 3,
                WebRx: 17, WebTx: 0, Keys: 3, PacketsIn: 5, PacketsOut: 3 }, "Wrong rollup or duplicate sample counted twice");
            var raw = db.Series(300, t + 10_000);
            Require(raw.Count == 2 && raw[0].Keys == null && raw[1] == sample,
                "Raw samples should retain nulls, timestamps and counts");
            Require(Events(db, new("files", Text: "REPORT.TXT")).Single().Path!.EndsWith("report.txt") &&
                Events(db, new("journal", Text: "CHROME")).Single().Source == "Network" &&
                Events(db, new("remote", Level: "high")).Single().Ip == "192.168.1.9" &&
                Events(db, new("security")).Count == 3 && Events(db, new("network")).Count == 1 &&
                Events(db, new("journal", Start: t + 1)).Count == 0 &&
                Events(db, new("journal", End: t - 1)).Count == 0 &&
                Events(db, new("journal", Offset: 1), 1).Single().Id == critical,
                "Source, severity, case-insensitive text, time or pagination filters");
            Require(Events(db, new("journal", Text: "' OR 1=1 --")).Count == 0, "Search treated as SQL");
            Require(Flows(db, "203.0.113.42:443").Single() is { Bytes: 824, Count: 2, Pid: 7500 } &&
                Flows(db, "FIREFOX").Count == 1 && Flows(db, "7500").Count == 1 &&
                Flows(db, "udp").Count == 0, "Transfer search or packet metadata");
            db.Review(critical);
            db.Review(critical);
            db.Review(first.Entries[0].Id);
            Require(Events(db, new("alerts", Level: "open")).Single().Severity == "high" &&
                Events(db, new("journal", Level: "reviewed")).Single().Id == critical &&
                db.Append(Point(t + 4000), [], [], 30).Stats is { Alerts: 1, Critical: 0 },
                "Incident review must be idempotent and restricted to alerts");
        }
        using var reopened = new History(directory);
        reopened.Shorten(30);
        Require(Events(reopened, new("alerts", Level: "critical")).Single() is { Reviewed: true } reviewed &&
            reviewed.Id == critical && Flows(reopened).Count == 1 && reopened.Series(300, t + 5000).Count == 3,
            "Review, transfer and samples did not survive reopen");
    }

    static void Retention(string directory)
    {
        using var db = new History(directory);
        var old = Now - 31 * Day;
        var middle = Now - 2 * Day;
        var boundary = Now - 60 * Minute;
        foreach (long t in new[] { old, middle, boundary - 20_000, boundary + 2000, Now })
            db.Append(Point(t), [new("Network", "info", "Session", t.ToString())], [Flow(t)], 90);
        Require(Events(db, new("journal")).Count == 4 && Flows(db).Count == 4 &&
            db.Series(300, old + Minute).Count == 0, "30-day cap ignored");
        Require(db.Series(300, middle + Minute).Single().Rx == 30 &&
            db.Series(3600, middle + Minute).Single().Rx == 30,
            "Older short windows must use minute totals");
        var joined = db.Series(300, boundary + 10_000);
        Require(joined.Count == 2 && joined[0].At == boundary - Minute &&
            joined[1].At == boundary + 2000 && joined.Sum(x => x.Rx) == 60,
            "Gap or duplicate at raw-to-minute boundary");
        db.Shorten(1);
        Require(db.Series(300, middle + Minute).Count == 0 &&
            Events(db, new("journal")).Count == 3 && Flows(db).Count == 3, "Shortened retention");
        var late = db.Append(Point(Now + 2000), [new("Remote", "high", "Old", "Expired", At: At(middle))],
            [Flow(middle)], 1);
        Require(late.Entries.Count == 0 && Flows(db).Count == 3, "Expired backfill was reinserted");
    }

    static void Backfill(string directory)
    {
        var audit = new Finding("Remote", "high", "Logon", "Test event",
            At: At(Now - 2 * Day), Key: "win/Security/23/12345");
        var warning = new Finding("Network", "notice", "Changed", "Test notification", Key: "gateway/A");
        using (var db = new History(directory))
            Require(db.Append(Point(Now), [audit, audit, warning], [], 30).Entries.Count == 2,
                "Duplicate audit in same transaction");
        using var restored = new History(directory);
        Require(restored.Append(Point(Now + 4 * Minute), [audit, warning], [], 30).Entries.Count == 0,
            "Backfill deduplication across restart");
        Require(restored.Append(Point(Now + 6 * Minute), [warning], [], 30).Entries.Count == 1,
            "Network notice suppressed beyond cooldown");
    }

    static void Pressure(string directory)
    {
        // Use a 1 MiB database to exercise repeated reclamation with realistic
        // record lengths. The logical budget excludes temporary WAL overhead.
        using var db = new History(directory, maxPages: 256);
        var incident = new Finding("Remote", "critical", "Important", "Keep this alert");
        var ordinary = new Finding("Files", "info", "Edit", new string('a', 1400), Path: new string('b', 1024));
        db.Append(Point(Now), [incident], [], 30);
        for (int i = 1; i <= 60; i++)
        {
            long t = Now + i * 2000;
            db.Append(Point(t), Enumerable.Repeat(ordinary, 12).ToList(),
                Enumerable.Repeat(Flow(t), 12).ToList(), 30);
        }
        var events = Events(db, new("files"), 1000);
        Require(events.Count is > 0 and < 720 && events[0].At == Now + 120_000 &&
            Events(db, new("alerts", Level: "open")).Single().Title == incident.Title &&
            Flows(db).First().At == Now + 120_000, "Size reclamation failed or lost priority incidents");
    }

    static void Burst(string directory)
    {
        using var db = new History(directory);
        var urgent = new Finding("Remote", "critical", "Keep", "Investigate");
        var high = new Finding("Remote", "high", "High", "Review peer");
        var file = new Finding("Files", "info", "Change", new string('界', 1400), Path: new string('界', 1024));
        var burst = db.Append(Point(Now), [urgent, .. Enumerable.Repeat(file, 699)],
            Enumerable.Repeat(Flow(Now), 512).ToList(), 30);
        Require(burst.Entries.Count == 700 && ((List<FlowEntry>)db.Read(new("transfers", Offset: 511))).Count == 1,
            "Full monitoring batch lost data");
        var search = Task.Run(() =>
        {
            for (int i = 0; i < 20; i++)
                Require(Flows(db, "no such process").Count == 0, "Concurrent flow search");
        });
        Batch last = burst;
        for (int i = 1; i <= 40; i++)
            last = db.Append(Point(Now + i * 3000), Enumerable.Repeat(high, 300).ToList(), [], 30);
        search.GetAwaiter().GetResult();
        Require(last.Stats is { Alerts: 10000, Critical: 1 } &&
            Events(db, new("alerts", Level: "critical")).Single().Title == urgent.Title,
            "Critical incident displaced by a high-alert burst");
    }

    static void AlertPressure(string directory)
    {
        using (var db = new History(directory, maxPages: 256))
        {
            var incident = new Finding("Remote", "critical", "Keep", "Open");
            var records = db.Append(Point(Now), [incident, incident with { Title = "Reviewed" }], [], 30);
            db.Review(records.Entries.Last().Id);
            var high = new Finding("Remote", "high", "High", new string('c', 1400), Path: new string('d', 1024));
            for (int i = 1; i <= 30; i++)
                db.Append(Point(Now + 2000 * i), Enumerable.Repeat(high, 12).ToList(), [], 30);
            Require(Events(db, new("alerts", Level: "critical")).Single().Title == "Keep" &&
                Events(db, new("alerts", Level: "high"), 500).Count is > 0 and < 360,
                "Reclamation must favor unreviewed critical alerts when only alerts remain");
        }
        using var check = new SqliteConnection(new SqliteConnectionStringBuilder {
            DataSource = Path.Combine(directory, "activity.sqlite"),
            Mode = SqliteOpenMode.ReadOnly, Pooling = false
        }.ToString());
        check.Open();
        using var command = check.CreateCommand();
        command.CommandText = "PRAGMA page_count";
        Require((long)command.ExecuteScalar()! <= 256, "Database exceeded page budget");
        command.CommandText = "PRAGMA quick_check";
        Require((string)command.ExecuteScalar()! == "ok", "SQLite integrity check failed");
    }
}
