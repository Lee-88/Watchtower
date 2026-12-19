global using System;
global using System.Collections.Generic;
global using System.IO;
global using System.Linq;
global using System.Net;
global using System.Net.Http;
global using System.Threading;
global using System.Threading.Tasks;
using System.Runtime.CompilerServices;
[assembly: InternalsVisibleTo("Tests")]

namespace Watchtower;

public record Finding(string Source, string Severity, string Title, string Detail, string? Ip = null, string? Process = null, string? Path = null, DateTimeOffset? At = null, string? Key = null);
public record Health(string Name, string State, string Detail);
public record NetworkSnapshot(long ReceivedBytes, long SentBytes, List<SocketRow> Sockets, List<AdapterRow> Adapters, List<NeighborRow> Neighbors, List<Health> Health)
{
    public long? ReceivedPackets { get; init; }
    public long? SentPackets { get; init; }
}
public record SocketRow(string Protocol, string LocalIp, int LocalPort, string RemoteIp, int RemotePort, string State, string Direction, int Pid, string Process, string? Path, bool Browser, DateTimeOffset Since, string Risk);
public record AdapterRow(string Name, string Addresses, string Gateways, string Dns, long SpeedMbps, long ReceivedBytes, long SentBytes);
public record NeighborRow(string Ip, string Mac, string State, string Adapter);
public record TransferSnapshot(List<TransferRow> Rows, Health Health);
public record TransferRow(DateTimeOffset At, string Protocol, string Direction, int Pid, string Process, string LocalIp, int LocalPort, string RemoteIp, int RemotePort, long Bytes, long Count);

public sealed class SensorContext(Action<Finding> report, string dataDirectory = "")
{
    public string DataDirectory { get; } = dataDirectory;
    public volatile string[] Folders = [];
    public volatile string[] Trusted = [];
    public bool IsTrusted(string ip) => IPAddress.TryParse(ip, out var parsed) &&
        Trusted.Contains(AddressPolicy.Normalize(parsed), StringComparer.OrdinalIgnoreCase);
    public void Report(Finding item) => report(item);
}

public static class AddressPolicy
{
    public static string Normalize(IPAddress ip) => (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
    static readonly System.Net.IPNetwork[] Reserved = new[] {
        "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16",
        "172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.88.99.0/24","192.168.0.0/16",
        "198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/3",
        "2001::/23","2001:db8::/32","2002::/16","3fff::/20"
    }.Select(System.Net.IPNetwork.Parse).ToArray();
    static readonly System.Net.IPNetwork GlobalV6 = System.Net.IPNetwork.Parse("2000::/3");

    public static bool IsPublic(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr)) return false;
        if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
        if (addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 &&
            (addr.ScopeId != 0 || !GlobalV6.Contains(addr))) return false;
        foreach (var prefix in Reserved) if (prefix.Contains(addr)) return false;
        return true;
    }
}
