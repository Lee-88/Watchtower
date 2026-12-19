using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;

namespace Watchtower;

internal sealed record AuditChange(string Key, long At, string Detail);
internal sealed record AuditObservation(int EventId, long At);
internal sealed record AuditEvidenceReport(string State, string Detail, long CheckedAt,
    List<AuditChange> Changes, List<AuditObservation> Observations);

/// Read-only history from the local Security log. A recorded change is not a policy
/// snapshot. Observations include local sign-ins and objects outside watched folders.
internal static class AuditEvidence
{
    private static readonly Dictionary<Guid, string> Categories = new()
    {
        [new("0cce9215-69ae-11d9-bed3-505054503030")] = "logon",
        [new("0cce9224-69ae-11d9-bed3-505054503030")] = "share",
        [new("0cce9244-69ae-11d9-bed3-505054503030")] = "detailedShare",
        [new("0cce921d-69ae-11d9-bed3-505054503030")] = "file"
    };
    private static readonly int[] ObservedIds = [4624, 4625, 5140, 5145, 4663];
    private const int PolicyLimit = 128;

    internal static Finding? PolicyEvent(Guid category, string codes, DateTimeOffset time, string recordKey)
    {
        if (!Categories.TryGetValue(category, out var key)) return null;
        string label=key switch { "logon"=>"Sign-ins", "share"=>"Network shares",
            "detailedShare"=>"Individual share checks", _=>"File system" };
        var detail=Describe(codes);
        var parts=codes.Split(',',StringSplitOptions.TrimEntries);
        bool reduced=!detail.StartsWith("Policy changed",StringComparison.Ordinal) &&
            ((key!="detailedShare" && parts.Contains("%%8448")) ||
             (key!="file" && parts.Contains("%%8450")));
        return new("System",reduced?"high":"info",reduced?"Windows audit coverage reduced":"Windows audit settings changed",
            $"Event 4719 · {label} · {detail}. Review current settings in Check coverage.",At:time,Key:recordKey);
    }

    // Event 4719 records additions and removals independently. Do not interpolate
    // provider text or guess the other flag when only one change was reported.
    internal static string Describe(string? codes)
    {
        const string unknown = "Policy changed. Change details unavailable.";
        if (codes is not { Length: > 0 and <= 64 }) return unknown;
        int bits = 0;
        foreach (string code in codes.Split(',', StringSplitOptions.TrimEntries))
        {
            int flag = code switch { "%%8448" => 1, "%%8449" => 2, "%%8450" => 4, "%%8451" => 8, _ => 0 };
            if (flag == 0 || (bits & flag) != 0) return unknown;
            bits |= flag;
        }
        return bits switch
        {
            1 => "Success auditing removed", 2 => "Success auditing added",
            4 => "Failure auditing removed", 8 => "Failure auditing added",
            5 => "Success and failure auditing removed",
            10 => "Success and failure auditing added",
            6 => "Success auditing added, failure auditing removed",
            9 => "Failure auditing added, success auditing removed",
            _ => unknown
        };
    }

    internal static void Record(List<AuditChange> changes, Guid category, long at, string? codes)
    {
        if (!Categories.TryGetValue(category, out var key)) return;
        int index = changes.FindIndex(x => x.Key == key);
        if (index < 0) changes.Add(new(key, at, Describe(codes)));
        else if (changes[index].At < at) changes[index] = new(key, at, Describe(codes));
    }

    private static EventLogReader Reader(int id, int hours, int batch)
    {
        string filter = FormattableString.Invariant($"*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID={id} and TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= {hours * 3600000}]]]");
        var query = new EventLogQuery("Security", PathType.LogName, filter) { ReverseDirection = true };
        return new EventLogReader(query) { BatchSize = batch };
    }

    public static AuditEvidenceReport Read()
    {
        var timer = Stopwatch.StartNew();
        List<AuditChange> changes = [];
        List<AuditObservation> observed = [];
        AuditEvidenceReport Result(string state, string detail) =>
            new(state, detail, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), changes, observed);
        EventRecord? Next(EventLogReader reader)
        {
            long remaining = 2000 - timer.ElapsedMilliseconds;
            if (remaining <= 0) throw new TimeoutException();
            return reader.ReadEvent(TimeSpan.FromMilliseconds(remaining));
        }
        bool incomplete = false;
        try
        {
            // Only select two non-identifying fields. Do not materialize the
            // account name, source address, file name or entire event XML.
            using (var fields = new EventLogPropertySelector([
                "Event/EventData/Data[@Name='SubcategoryGuid']",
                "Event/EventData/Data[@Name='AuditPolicyChanges']"]))
            using (var reader = Reader(4719, 24, 8))
            {
                for (int i = 0; changes.Count < Categories.Count; i++)
                {
                    using var row = Next(reader);
                    if (row == null) break;
                    if (i == PolicyLimit) { incomplete = true; break; }
                    if (row is not EventLogRecord record || row.TimeCreated is not DateTime when)
                    { incomplete = true; continue; }
                    var data = record.GetPropertyValues(fields);
                    if (data.Count != 2 || !Guid.TryParse(data[0]?.ToString(), out var category))
                    { incomplete = true; continue; }
                    Record(changes, category, new DateTimeOffset(when).ToUnixTimeMilliseconds(), data[1] as string);
                }
            }

            // Independent reverse lookups avoid a flood of one event type
            // crowding out the others. Only event IDs and times leave this loop.
            foreach (int id in ObservedIds)
            {
                using var reader = Reader(id, 6, 1);
                using var row = Next(reader);
                if (row == null) continue;
                if (row.TimeCreated is DateTime when)
                    observed.Add(new(id, new DateTimeOffset(when).ToUnixTimeMilliseconds()));
                else incomplete = true;
            }
            return incomplete
                ? Result("limited", "Only part of the recent Security log could be checked.")
                : Result("ok", "Policy changes in the last 24 hours and event samples in the last 6 hours.");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            return Result("error", "Windows denied access to the Security log.");
        }
        catch (Exception ex) when (ex is EventLogException or TimeoutException or InvalidOperationException
            or System.ComponentModel.Win32Exception)
        {
            return Result(changes.Count + observed.Count > 0 ? "limited" : "error",
                "Windows could not finish checking the Security log. Try again later.");
        }
    }
}
