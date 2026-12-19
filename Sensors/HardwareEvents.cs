using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Watchtower;

internal sealed record HardwareRecord(long Id, long At, string Source, int Code, int? Disk, string? Volume);
internal sealed record HardwareBatch(List<HardwareRecord> Records, bool Truncated);

internal static class HardwareEvents
{
    private const int Maximum = 32_768;
    private static readonly Regex Device = new(
        @"\A\\Device\\Harddisk([0-9]{1,6})\\(?:DR[0-9]{1,6}|Partition[0-9]{1,6})\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly HashSet<string> Controllers = new(StringComparer.OrdinalIgnoreCase)
    {
        "UASPStor", "storahci", "stornvme", "storport", "Microsoft-Windows-StorPort",
        "iaStor", "iaStorA", "iaStorAC", "iaStorAV", "iaStorAVC", "iaStorVD", "iaStorV",
        "iaStorE", "iaStorS", "iaStorAfs", "amd_sata", "rcraid", "megasas", "pvscsi", "vioscsi"
    };

    private static EventLogReader Open(string query, int batch) =>
        new(new EventLogQuery("System", PathType.LogName, query) { ReverseDirection = true }) { BatchSize = batch };

    internal static long LatestRecordId()
    {
        using var reader = Open("*", 1);
        using var latest = reader.ReadEvent();
        return latest?.RecordId ?? 0;
    }

    internal static HardwareBatch Read(long afterId, int hours, int limit)
    {
        limit = Math.Clamp(limit, 1, Maximum);
        long age = Math.Clamp(hours, 1, 24 * 30) * 3_600_000L;
        // For incremental checks stop at the cursor, even if no matching events have
        // occurred. A filtered query can otherwise scan the entire log on each poll.
        string query = afterId > 0 ? "*" : FormattableString.Invariant($"""
            <QueryList><Query Id="0" Path="System">
              <Select Path="System">*[System[TimeCreated[timediff(@SystemTime) &lt;= {age}] and
                (EventID=7 or EventID=11 or EventID=15 or EventID=51 or EventID=153 or EventID=154 or EventID=157)
                and (Provider[@Name='disk'] or Provider[@Name='Disk'])]]</Select>
              <Select Path="System">*[System[TimeCreated[timediff(@SystemTime) &lt;= {age}] and
                (EventID=55 or EventID=98 or EventID=140) and
                (Provider[@Name='Microsoft-Windows-Ntfs'] or Provider[@Name='Ntfs'])]]</Select>
              <Select Path="System">*[System[TimeCreated[timediff(@SystemTime) &lt;= {age}] and
                (EventID=17 or EventID=18 or EventID=19 or EventID=20 or EventID=46 or EventID=47)
                and Provider[@Name='Microsoft-Windows-WHEA-Logger']]]</Select>
              <Select Path="System">*[System[TimeCreated[timediff(@SystemTime) &lt;= {age}] and
                (EventID=129 or (EventID=41 and Provider[@Name='Microsoft-Windows-Kernel-Power']))]]</Select>
            </Query></QueryList>
            """);
        using var reader = Open(query, afterId > 0 ? 16 : 128);
        using var ntfs = new EventLogPropertySelector([
            "Event/EventData/Data[@Name='VolumeId']",
            "Event/EventData/Data[@Name='DriveName']",
            "Event/EventData/Data[@Name='CorruptionActionState']"
        ]);
        var records = new List<HardwareRecord>(Math.Min(limit, 256));
        long previous = long.MaxValue;
        for (int scanned = 0; ; scanned++)
        {
            using var row = (EventLogRecord?)reader.ReadEvent();
            if (row is null || row.RecordId is long cursor && cursor <= afterId)
                return new(records, false);
            if (scanned >= Maximum) return new(records, true);
            if (row.RecordId is not long id || id >= previous || row.TimeCreated is not DateTime when)
                continue;
            previous = id;
            string? source = Classify(row.ProviderName, row.Id);
            if (source is null) continue;
            int? disk = null;
            string? volume = null;
            if (source == "disk")
            {
                // Classic disk events use unnamed insertion strings. The device name,
                // not the trailing DR number or a controller port, identifies the disk.
                var fields = row.Properties;
                if (fields.Count != 0) disk = DiskNumber(fields[0].Value as string);
            }
            else if (source == "ntfs")
            {
                var fields = row.GetPropertyValues(ntfs);
                if (row.Id == 98 && !RequiresAttention(fields[2], row.Level)) continue;
                volume = Drive(fields[0] as string) ?? Drive(fields[1] as string);
            }
            if (records.Count == limit) return new(records, true);
            records.Add(new(id, new DateTimeOffset(when.ToUniversalTime()).ToUnixTimeMilliseconds(),
                source, row.Id, disk, volume));
        }
    }

    internal static string? Classify(string? provider, int code)
    {
        if (provider is null) return null;
        if (code == 129) return Controllers.TryGetValue(provider, out var controller) ? controller : null;
        if (code is 7 or 11 or 15 or 51 or 153 or 154 or 157 && provider.Equals("disk", StringComparison.OrdinalIgnoreCase))
            return "disk";
        if (code is 55 or 98 or 140 && (provider.Equals("Ntfs", StringComparison.OrdinalIgnoreCase) ||
            provider.Equals("Microsoft-Windows-Ntfs", StringComparison.OrdinalIgnoreCase))) return "ntfs";
        if (code is 17 or 18 or 19 or 20 or 46 or 47 &&
            provider.Equals("Microsoft-Windows-WHEA-Logger", StringComparison.OrdinalIgnoreCase)) return "WHEA";
        if (code == 41 && provider.Equals("Microsoft-Windows-Kernel-Power", StringComparison.OrdinalIgnoreCase))
            return "Kernel-Power";
        return null;
    }

    internal static bool RequiresAttention(object? state, byte? level) =>
        uint.TryParse(Convert.ToString(state, CultureInfo.InvariantCulture), NumberStyles.None,
            CultureInfo.InvariantCulture, out uint action) ? action != 0 : level is >= 1 and <= 3;

    internal static int? DiskNumber(string? device)
    {
        if (device is null || device.Length > 64) return null;
        Match match = Device.Match(device);
        return match.Success ? int.Parse(match.Groups[1].ValueSpan, CultureInfo.InvariantCulture) : null;
    }

    internal static string? Drive(string? value) =>
        value is { Length: 2 } && char.IsAsciiLetter(value[0]) && value[1] == ':' ? value.ToUpperInvariant() : null;
}