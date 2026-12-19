using System.Text.Json;
using Microsoft.Win32;

namespace Watchtower;

public record Settings(int Days, bool Transfers, bool Keyboard, bool Popups, string[] Trusted, string[] Folders)
{
    public bool CriticalOnly { get; init; } = true;
    public bool Economy { get; init; } = true;
    public static Settings Load(string dir)
    {
        string path = Path.Combine(dir,"settings.json");
        if (File.Exists(path))
        {
            var cfg = JsonSerializer.Deserialize<Settings>(LocalFile.Read(path,128*1024));
            return cfg?.Validate() ?? throw new InvalidDataException("Cannot read settings.json.");
        }
        string[] defaults = [Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"Downloads")];
        return new(30,false,false,true,[],defaults.Where(p=>Path.IsPathFullyQualified(p) && !p.StartsWith(@"\\") && Directory.Exists(p)).Distinct().ToArray());
    }
    public Settings Validate()
    {
        if (Days is < 1 or > 30 || Trusted.Length>128 || Folders.Length>32) throw new ArgumentException("Choose 1–30 days, up to 128 trusted IPs and up to 32 folders.");
        string[] ips = Trusted.Select(s => IPAddress.TryParse(s,out var ip) &&
            string.Equals(AddressPolicy.Normalize(ip),s,StringComparison.OrdinalIgnoreCase) ? AddressPolicy.Normalize(ip)
            : throw new ArgumentException($"Enter a single canonical IP address. Check {s}.")).Distinct().ToArray();
        if (Folders.Any(s => string.IsNullOrWhiteSpace(s) || !Path.IsPathFullyQualified(s) ||
            Path.GetFullPath(s).StartsWith(@"\\") || new DriveInfo(Path.GetPathRoot(s)!).DriveType == DriveType.Network))
            throw new ArgumentException("Choose a local folder.");
        return this with { Trusted=ips, Folders=Folders.Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray() };
    }

    const string Run = @"Software\Microsoft\Windows\CurrentVersion\Run";
    static string Launch => $"\"{Environment.ProcessPath}\"";
    public static bool AutoStart
    {
        get { using var key = Registry.CurrentUser.OpenSubKey(Run); return key?.GetValue("Watchtower") as string == Launch; }
        set
        {
            using var key = Registry.CurrentUser.CreateSubKey(Run);
            if (value) key.SetValue("Watchtower", Launch);
            else key.DeleteValue("Watchtower",false);
        }
    }
    public void Store(string directory)
    {
        var path = Path.Combine(directory,"settings.json");
        LocalFile.Write(path,JsonSerializer.Serialize(this));
    }
}
