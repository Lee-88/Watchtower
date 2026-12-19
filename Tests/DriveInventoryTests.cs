using System;
using System.Diagnostics;
using System.Linq;
using Watchtower;

public static class DriveInventoryTests
{
    public static void Run()
    {
        static void Check(bool value)
        {
            if (!value) throw new InvalidOperationException("Passive drive inventory test failed.");
        }
        Check(DriveInventory.Model("SanDisk", "G-DRIVE") == "SanDisk G-DRIVE");
        Check(DriveInventory.Model("SanDisk", "sanDisk G-DRIVE") == "sanDisk G-DRIVE");
        Check(DriveInventory.Model("NULL", "\r\nS\u202eSD") == "SSD");
        Check(DriveInventory.Model(null, " ") == "");
        Check(DriveInventory.Bus("7") == "USB");
        Check(DriveInventory.Bus("11") == "SATA");
        Check(DriveInventory.Bus("17") == "NVMe");
        Check(DriveInventory.Bus("1") == "Unknown");
        Check(DriveInventory.Bus(null) == "Unknown");
        Check(DriveInventory.IsVolume(@"\Device\HarddiskVolume12"));
        Check(!DriveInventory.IsVolume(@"\Device\Harddisk12\DR5"));
        Check(!DriveInventory.IsVolume(@"\Device\HarddiskVolume12\data"));
        Check(!DriveInventory.IsVolume(@"\Device\HarddiskVolume"));
        var item = new DriveInventory.Report("Test disk", "USB", 18_000_207_937_536, 1_767_227_040_000);
        var row = DriveInventory.MakeRow(5, ["D:", "C:", "D:", "9:", @"C:\private"], item);
        Check(row.Number == 5 && row.Bytes == item.Bytes && row.Model == item.Model &&
            row.Connection == "USB" && row.Status.StartsWith("Last reported ", StringComparison.Ordinal) &&
            row.Letters.SequenceEqual(["C:", "D:"]));
        var missing = DriveInventory.MakeRow(5, [], null);
        Check(missing.Letters.Length == 0 && missing.Bytes == 0 && missing.Model == "Disk 5");
        var gone = DriveInventory.MakeRow(5, ["D:"], item with { Bytes = 0 });
        Check(gone.Model == "Disk 5" && gone.Connection == "Unknown" && gone.Status == "Details unavailable");

        if (!OperatingSystem.IsWindows()) return;
        var timer = Stopwatch.StartNew();
        var disks = DriveInventory.Read();
        Check(disks.Select(d => d.Number).Distinct().Count() == disks.Count);
        Check(disks.All(d => d.Number >= 0 && d.Bytes >= 0));
        Console.WriteLine($"Passive inventory of {disks.Count} disk(s) took {timer.ElapsedMilliseconds} ms.");
    }
}
