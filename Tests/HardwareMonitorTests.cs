using Watchtower;

public static class HardwareMonitorTests
{
    const long Minute = 60_000, Hour = 60 * Minute, Day = 24 * Hour;
    const long Now = 1_800_000_000_000;

    static void Check(bool ok, string reason)
    {
        if (!ok) throw new InvalidOperationException("Hardware monitor: " + reason);
    }

    static HardwareRecord Disk(long id, long at = Now, int code = 153, int number = 5) =>
        new(id, at, "disk", code, number, null);

    static HardwareSnapshot Snapshot(HardwareHistory history, long now = Now)
    {
        var (groups, partial) = history.Summary(now);
        DriveRow drive = new(5, "Test device", "USB", 1000, ["X:"], "Test");
        return new(now, now, [drive], groups, partial, false, false, history.Days);
    }

    public static void Run()
    {
        CursorAndReset();
        WindowsAndExpiry();
        BoundedHistory();
        AlertThresholds();
        SeparateIncidents();
    }

    static void CursorAndReset()
    {
        var history = new HardwareHistory();
        history.Add(new([Disk(12), Disk(10)], false), 11, Now, 7);
        Check(history.Cursor == 12 && !history.Reload(12, 7), "lost an arrival during the read");
        history.Add(new([Disk(15, Now - 2 * Hour), Disk(12)], false), 20, Now, 7);
        var window = history.Summary(Now).Groups.Single().Windows[^1];
        Check(window.Count == 3 && window.First == Now - 2 * Hour && window.Last == Now,
            "late timestamp or replay handling");
        history.Add(new([], false), 25, Now, 7);
        Check(history.Cursor == 25, "empty batch did not advance to the watermark");
        Check(history.Reload(2, 7) && history.Reload(25, 1), "missed log reset or retention change");
        history.Add(new([Disk(2, code: 154)], true), 2, Now, 7);
        var reset = Snapshot(history);
        Check(reset.Groups.Single().Code == 154 && reset.Partial && history.Cursor == 2,
            "log reset retained stale rows or skipped new ones");
        history.Add(new([Disk(2)], false), 2, Now, 1);
        var changed = Snapshot(history);
        Check(changed.Groups.Single().Code == 153 && changed.Groups.Single().Windows.Length == 2 &&
              !changed.Partial, "changed retention did not replace the previous history");
    }

    static void WindowsAndExpiry()
    {
        var history = new HardwareHistory();
        long[] ages = [0, 2 * Minute, 15 * Minute, 15 * Minute + 1, Hour, Day, 7 * Day, 7 * Day + 1, -30_000];
        history.Add(new(ages.Select((age, i) => Disk(ages.Length - i, Now - age)).ToList(), true), 9, Now, 7);
        var snapshot = Snapshot(history);
        var group = snapshot.Groups.Single();
        Check(group.Recent == 3 && snapshot.Partial && snapshot.Status.State == "limited",
            "15-minute boundary or truncation indicator");
        var windows = group.Windows;
        Check(windows.Select(w => w.Hours).SequenceEqual([1, 24, 168]) &&
              windows.Select(w => w.Count).SequenceEqual([5, 6, 7]), "hour, day or week boundary");
        Check(windows.All(w => w.First == Now - w.Hours * Hour && w.Last == Now &&
              w.Bins.Sum() == w.Count && w.Bins[0] == 1 && w.Bins[^1] > 0), "chart bins or timestamps");
        Check(Snapshot(history, Now + 30_000).Groups.Single().Windows[0].Last == Now + 30_000,
            "slightly future event was lost");
        long later = Now + 2 * Hour;
        var empty = Snapshot(history, later).Groups.Single().Windows[0];
        Check(empty.Count == 0 && empty.First == 0 && empty.Last == 0 && empty.Bins.Sum() == 0,
            "empty time range retained a count or timestamp");
        later = Now + 7 * Day + Minute;
        history.Add(new([], false), 9, later, 7);
        var expired = Snapshot(history, later);
        Check(expired.Groups.Count == 0 && !expired.Partial, "stale rows or truncation marker survived expiry");
    }

    static void BoundedHistory()
    {
        var history = new HardwareHistory();
        const int cap = 32_768;
        history.Add(new(Enumerable.Range(1, cap).Reverse().Select(i => Disk(i, Now - cap + i)).ToList(),
            false), cap, Now, 7);
        Check(!Snapshot(history).Partial, "exactly full history was marked truncated");
        history.Add(new([Disk(cap + 1)], false), cap + 1, Now, 7);
        var full = Snapshot(history);
        var window = full.Groups.Single().Windows[^1];
        Check(full.Partial && window.Count == cap && window.First == Now - cap + 2,
            "history failed to evict the oldest event at the cap");

        var many = new HardwareHistory();
        var rows = Enumerable.Range(1, 193).Select(i => Disk(i, Now - i, i == 193 ? 154 : 153, i)).ToList();
        many.Add(new(rows, false), 193, Now, 7);
        var crowded = Snapshot(many);
        Check(crowded.Partial && crowded.Groups.Count == 192 && crowded.Groups.First().Disk == 193,
            "group cap dropped a recent serious event or omitted the coverage warning");
    }

    static void AlertThresholds()
    {
        var history = new HardwareHistory();
        var alerts = new HardwareAlerts();
        history.Add(new([Disk(2), Disk(1)], false), 2, Now, 7);
        var quiet = Snapshot(history);
        Check(quiet.Warning == null && alerts.Update(quiet).Count == 0, "two retries triggered an alert");
        history.Add(new([Disk(3)], false), 3, Now, 7);
        var repeated = Snapshot(history);
        var high = alerts.Update(repeated).Single();
        Check(repeated.Warning != null && high.Severity == "high" && alerts.Update(repeated).Count == 0,
            "repeated warnings did not produce exactly one alert");

        history.Add(new([new(4, Now, "ntfs", 140, null, "X:")], false), 4, Now, 7);
        var serious = Snapshot(history);
        var critical = alerts.Update(serious).Single();
        Check(serious.Warning != null && critical.Severity == "critical" && critical.Key != high.Key &&
              critical.At?.ToUnixTimeMilliseconds() == Now, "critical escalation was lost or mistimed");
        history.Add(new([Disk(5, code: 154)], false), 5, Now, 7);
        var sameDisk = Snapshot(history);
        string report=sameDisk.Report();
        Check(report.Contains("Disk 5 X:") && report.Contains("ntfs 140") && report.Contains("disk 154")
            && report.Contains("Test device") && !report.Contains(@"\Device\"), "support report mapping or privacy");
        var lateInventory=new HardwareAlerts();
        Check(lateInventory.Update(repeated with { Drives=[] }).Count==1 && lateInventory.Update(repeated).Count==0,
            "newly available details duplicated a physical disk alert");
        Check(sameDisk.Groups.Count == 3 && alerts.Update(sameDisk).Count == 0 &&
              new HardwareAlerts().Update(sameDisk).Single().Severity == "critical",
            "one physical disk produced duplicate volume and disk alerts");
        Check(Snapshot(history, Now + 15 * Minute + 1).Warning == null, "expired warning remained active");
        history.Add(new([Disk(6, Now + Hour, 154)], false), 6, Now + Hour, 7);
        Check(alerts.Update(Snapshot(history, Now + Hour)).Single().Severity == "critical",
            "new failure after the quiet period was suppressed");
    }

    static void SeparateIncidents()
    {
        var history = new HardwareHistory();
        var alerts = new HardwareAlerts();
        var power = Enumerable.Range(1, 4).Select(i =>
            new HardwareRecord(i, Now, "Kernel-Power", 41, null, null)).ToList();
        power.Add(Disk(5, Now - 16 * Minute, 154));
        history.Add(new(power, false), 5, Now, 7);
        var quiet = Snapshot(history);
        Check(quiet.Warning == null && alerts.Update(quiet).Count == 0,
            "unexpected shutdowns or an old failure produced a current hardware alarm");
        history.Add(new([new(8, Now, "WHEA", 18, null, null), Disk(7, Now, 154, 6),
            Disk(6, Now, 154, 5)], false), 8, Now, 7);
        var updated = Snapshot(history);
        var incidents = alerts.Update(updated);
        Check(incidents.Count == 3 && incidents.All(x => x.Severity == "critical") &&
              incidents.Select(x => x.Key).Distinct().Count() == 3, "separate devices or WHEA were conflated");
        Check((updated with { Unavailable = true }).Status.State == "error" &&
              (updated with { InventoryFailed = true }).Status.State == "limited" &&
              updated.Status.State == "ok", "sensor access and incident severity were conflated");
    }
}
