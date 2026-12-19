using Watchtower;

public static class HardwareEventTests
{
    public static void Run()
    {
        static void Check(bool ok) { if (!ok) throw new InvalidOperationException("Hardware event filter failed."); }
        Check(HardwareEvents.DiskNumber(@"\Device\Harddisk5\DR12") == 5);
        Check(HardwareEvents.DiskNumber(@"\Device\Harddisk0\Partition3") == 0);
        Check(HardwareEvents.DiskNumber(@"\Device\RaidPort5") == null);
        Check(HardwareEvents.DiskNumber(@"\Device\HarddiskVolume5") == null);
        Check(HardwareEvents.DiskNumber(@"\Device\Harddisk5\DR12\private") == null);
        Check(HardwareEvents.Drive("d:") == "D:");
        Check(HardwareEvents.Drive(@"D:\private") == null);
        Check(HardwareEvents.Drive("5:") == null);
        Check(!HardwareEvents.RequiresAttention((uint)0, 4));
        Check(!HardwareEvents.RequiresAttention(null, 4));
        Check(HardwareEvents.RequiresAttention(1, 4));
        Check(HardwareEvents.RequiresAttention(null, 2));
        Check(HardwareEvents.Classify("disk", 154) == "disk");
        Check(HardwareEvents.Classify("ntfs", 98) == "ntfs");
        Check(HardwareEvents.Classify("Microsoft-Windows-Ntfs", 140) == "ntfs");
        Check(HardwareEvents.Classify("UASPStor", 129) == "UASPStor");
        Check(HardwareEvents.Classify("Microsoft-Windows-WHEA-Logger", 18) == "WHEA");
        Check(HardwareEvents.Classify("Microsoft-Windows-Kernel-Power", 41) == "Kernel-Power");
        Check(HardwareEvents.Classify("Other", 129) is null);
        Check(HardwareEvents.Classify("Other", 41) is null);
        Check(HardwareEvents.Classify("disk", 140) is null);
    }
}