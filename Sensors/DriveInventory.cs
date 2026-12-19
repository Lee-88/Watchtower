using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Watchtower;

internal sealed record DriveRow(int Number, string Model, string Connection, long Bytes, string[] Letters, string Status);

/// Query only the Windows object namespace and the Partition event log.
/// Never open a physical disk, mount a volume, read files or rescan the bus.
/// A disk number can be reused. Descriptors are labelled as last reported.
internal static class DriveInventory
{
    private const string Diagnostic = "Microsoft-Windows-Partition/Diagnostic";
    internal sealed record Report(string Model, string Bus, long Bytes, long At);

    internal static List<DriveRow> Read()
    {
        var timer = Stopwatch.StartNew();
        var diskLinks = PhysicalLinks();
        var letters = LetterLinks();
        var reports = Reports(diskLinks.Keys.ToHashSet(), timer);
        var result = new List<DriveRow>();
        foreach (var (number, device) in diskLinks.OrderBy(pair => pair.Key))
        {
            if (timer.ElapsedMilliseconds > 3000) throw new TimeoutException("Drive inventory exceeded the time limit.");
            var mapped = new List<string>();
            try
            {
                string prefix = FormattableString.Invariant($@"\Device\Harddisk{number}\Partition");
                // Confirm that the partition namespace and the DOS physical
                // device point to the same disk before joining simple volumes.
                if (Link(prefix + "0") == device)
                {
                    for (int i = 1; i <= 128; ++i)
                    {
                        string? target = Link(prefix + i.ToString(CultureInfo.InvariantCulture));
                        if (target == null || !IsVolume(target)) continue;
                        foreach (var letter in letters)
                            if (letter.Value == target && DosLink(letter.Key) == target)
                                mapped.Add(letter.Key);
                    }
                }
            }
            catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException)
            {
                // Native partition links are optional. Leave uncertain letters blank.
                mapped.Clear();
            }
            if (DosLink("PhysicalDrive" + number.ToString(CultureInfo.InvariantCulture)) != device) continue;
            reports.TryGetValue(number, out var report);
            result.Add(MakeRow(number, mapped, report));
        }
        return result;
    }

    internal static DriveRow MakeRow(int number, IEnumerable<string> letters, Report? report)
    {
        string[] names = letters.Where(x => x.Length == 2 && x[1] == ':' && x[0] is >= 'A' and <= 'Z')
            .Distinct().OrderBy(s => s).ToArray();
        if (report is not { Bytes: > 0 })
            return new(number, $"Disk {number}", "Unknown", 0, names, "Details unavailable");
        string label = report.Model.Length == 0 ? $"Disk {number}" : report.Model;
        var date = DateTimeOffset.FromUnixTimeMilliseconds(report.At).LocalDateTime;
        return new(number, label, report.Bus, report.Bytes, names, $"Last reported {date:dd MMM HH:mm}");
    }

    // The newest report wins even when it has zero capacity (removal).
    // Never fall back to an older occupant of the same disk number.
    private static Dictionary<int, Report> Reports(HashSet<int> needed, Stopwatch timer)
    {
        Dictionary<int, Report> found = [];
        if (needed.Count == 0) return found;
        try
        {
            // Native uptime includes sleep. Environment.TickCount64 on newer
            // .NET versions can exclude sleep and discard a valid attachment.
            long boot = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - (long)GetTickCount64();
            var query = new EventLogQuery(Diagnostic, PathType.LogName,
                "*[System[Provider[@Name='Microsoft-Windows-Partition'] and EventID=1006]]") { ReverseDirection = true };
            using var reader = new EventLogReader(query) { BatchSize = 8 };
            using var fields = new EventLogPropertySelector(new[] { "DiskNumber", "Capacity", "BusType", "Manufacturer", "Model" }
                .Select(k => $"Event/EventData/Data[@Name='{k}']"));
            for (int i = 0; i < 128 && needed.Count > 0; i++)
            {
                long remaining = 1500 - timer.ElapsedMilliseconds;
                if (remaining <= 0) break;
                using var row = reader.ReadEvent(TimeSpan.FromMilliseconds(remaining));
                if (row == null) break;
                if (row is not EventLogRecord source || row.TimeCreated is not DateTime created) continue;
                long at = new DateTimeOffset(created).ToUnixTimeMilliseconds();
                if (at < boot) break;
                var data = source.GetPropertyValues(fields);
                if (data.Count != 5 || !int.TryParse(data[0]?.ToString(), out int number) || !needed.Remove(number)) continue;
                if (at > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 1000) continue;
                if (!long.TryParse(data[1]?.ToString(), out long bytes) || bytes <= 0) continue;
                found[number] = new Report(Model(data[3]?.ToString(), data[4]?.ToString()), Bus(data[2]?.ToString()), bytes, at);
            }
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException or System.Security.SecurityException
            or InvalidOperationException or Win32Exception or TimeoutException)
        {
            // Standard accounts, log rollover and disabled diagnostics can
            // leave only the verified disk numbers and letters available.
        }
        return found;
    }

    internal static string Model(string? manufacturer, string? model)
    {
        static string Clean(string? s)
        {
            if (string.IsNullOrWhiteSpace(s)) return "";
            var clean = new string(s.Take(96).Where(c => !char.IsControl(c) && !char.IsSurrogate(c)
                && char.GetUnicodeCategory(c) != UnicodeCategory.Format).ToArray()).Trim();
            return clean.Equals("NULL", StringComparison.OrdinalIgnoreCase) ? "" : clean;
        }
        string vendor = Clean(manufacturer), name = Clean(model);
        return vendor.Length == 0 || name.StartsWith(vendor, StringComparison.OrdinalIgnoreCase)
            ? name : (vendor + " " + name).Trim();
    }

    internal static string Bus(string? code) => code switch
    {
        "3" => "ATA", "4" => "FireWire", "6" => "Fibre Channel", "7" => "USB", "8" => "RAID",
        "9" => "iSCSI", "10" => "SAS", "11" => "SATA", "12" => "SD", "13" => "MMC",
        "14" or "15" => "Virtual", "16" => "Storage Spaces", "17" => "NVMe", "19" => "UFS",
        _ => "Unknown" // A generic SCSI layer is not enough to identify the connection.
    };

    internal static bool IsVolume(string name)
    {
        const string prefix = @"\Device\HarddiskVolume";
        return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            name.Length > prefix.Length && name[prefix.Length..].All(char.IsAsciiDigit);
    }

    private static Dictionary<string, string> LetterLinks()
    {
        Dictionary<string, string> result = [];
        for (char c = 'A'; c <= 'Z'; c++)
        {
            string name = c + ":";
            if (DosLink(name) is string target && IsVolume(target)) result[name] = target;
        }
        return result;
    }

    private static Dictionary<int, string> PhysicalLinks()
    {
        Dictionary<int, string> result = [];
        char[] names = new char[4096];
        uint used;
        while ((used = QueryDosDeviceW(null, names, names.Length)) == 0)
        {
            int error = Marshal.GetLastWin32Error();
            if (error != 122 || names.Length >= 65536) throw new Win32Exception(error);
            names = new char[names.Length * 2]; // ERROR_INSUFFICIENT_BUFFER
        }
        const string prefix = "PhysicalDrive";
        foreach (string key in new string(names, 0, (int)used).Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
                !int.TryParse(key.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out int number)) continue;
            var path = DosLink(key);
            if (path != null && path.StartsWith(FormattableString.Invariant($@"\Device\Harddisk{number}\DR"), StringComparison.OrdinalIgnoreCase))
                result[number] = path;
        }
        return result;
    }

    private static string? DosLink(string key)
    {
        char[] buffer = new char[512];
        if (QueryDosDeviceW(key, buffer, buffer.Length) == 0) return null;
        int end = Array.IndexOf(buffer, '\0');
        return end > 0 ? new string(buffer, 0, end) : null;
    }

    // Request SYMBOLIC_LINK_QUERY on the object-manager link itself. This
    // cannot open the target device. Complex or unresolvable volumes are omitted.
    private static string? Link(string name)
    {
        IntPtr input = Marshal.StringToHGlobalUni(name);
        IntPtr native = IntPtr.Zero;
        IntPtr buffer = IntPtr.Zero;
        try
        {
            native = Marshal.AllocHGlobal(Marshal.SizeOf<UnicodeName>());
            var value = new UnicodeName { Length = (ushort)(name.Length * 2), MaxLength = (ushort)(name.Length * 2 + 2), Buffer = input };
            Marshal.StructureToPtr(value, native, false);
            var attr = new Attributes { Size = Marshal.SizeOf<Attributes>(), Name = native, Flags = 64 };
            int status = NtOpenSymbolicLinkObject(out var link, 1, ref attr);
            using (link)
            {
                if (status != 0) return null;
                buffer = Marshal.AllocHGlobal(1024);
                var target = new UnicodeName { MaxLength = 1024, Buffer = buffer };
                if (NtQuerySymbolicLinkObject(link, ref target, IntPtr.Zero) != 0 ||
                    target.Length > 1024 || target.Length % 2 != 0) return null;
                return Marshal.PtrToStringUni(buffer, target.Length / 2);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
            Marshal.FreeHGlobal(native);
            Marshal.FreeHGlobal(input);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Attributes
    {
        internal int Size;
        internal IntPtr Root, Name;
        internal int Flags;
        internal IntPtr Security, QualityOfService;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeName
    {
        internal ushort Length, MaxLength;
        internal IntPtr Buffer;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint QueryDosDeviceW(string? name, [Out] char[] paths, int capacity);
    [DllImport("kernel32.dll")]
    private static extern ulong GetTickCount64();
    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern int NtOpenSymbolicLinkObject(out SafeFileHandle handle, int access, ref Attributes attributes);
    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern int NtQuerySymbolicLinkObject(SafeFileHandle handle, ref UnicodeName target, IntPtr returned);
}