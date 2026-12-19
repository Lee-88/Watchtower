using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Watchtower;

/// <summary>
/// Passive, single-reader sensor. A row records an observation time, not the
/// actual connection start time. A short-lived connection can escape polling.
/// </summary>
public sealed class NetworkSensor : IDisposable
{
    private readonly record struct SocketKey(bool Tcp, IPAddress Local, int LocalPort,
        IPAddress? Remote, int RemotePort, int Pid);
    private readonly record struct Observation(SocketRow Row, string? Handshake);
    private readonly record struct Image(string Name, string? Path);
    internal readonly record struct Link(string Id, string Name, string[] Gateways, string Dns);
    internal readonly record struct LinkDelta(
        long Received, long Sent, long? ReceivedPackets, long? SentPackets, bool Hardware)
    {
        public static LinkDelta Measure(InterfaceCounters current, InterfaceCounters? previous)
        {
            if (previous is not { } last) return new(0, 0, null, null, current.Hardware);
            static long? Count(long after, long before) => after >= before ? after - before : null;
            return new(Math.Max(0, current.Received - last.Received), Math.Max(0, current.Sent - last.Sent),
                Count(current.ReceivedPackets, last.ReceivedPackets), Count(current.SentPackets, last.SentPackets),
                current.Hardware);
        }

        public static LinkDelta Aggregate(List<LinkDelta> links)
        {
            bool hardware = links.Any(x => x.Hardware);
            long received = 0, sent = 0;
            // Preserve unknown counts on first poll, missing links and resets.
            long? receivedPackets = links.Count == 0 ? null : 0, sentPackets = receivedPackets;
            foreach (var link in links)
            {
                if (hardware && !link.Hardware) continue;
                received += link.Received;
                sent += link.Sent;
                receivedPackets += link.ReceivedPackets;
                sentPackets += link.SentPackets;
            }
            return new(received, sent, receivedPackets, sentPackets, hardware);
        }
    }

    private sealed class AdapterSnapshot
    {
        public readonly List<AdapterRow> Rows = [];
        public readonly Dictionary<int, string> Names = [];
        public readonly HashSet<string> Local = [];
        public readonly List<Link> Links = [];
        public LinkDelta Total;
    }
    private Dictionary<SocketKey, Observation> previous = [];
    private Dictionary<string, InterfaceCounters> counters = [];
    private Dictionary<(string Id, string Gateway), string> gatewayMacs = [];
    private Dictionary<(string Id, string Gateways), string> resolvers = [];
    private readonly char[] imagePath = new char[32768];
    private NetworkInterface[] interfaces = [];
    private long nextRefresh;
    private bool started;
    // PortActivity evaluates inbound patterns once across sockets and firewall events.

    // These categories provide context, never an exemption from a risk rule.
    private static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "arc", "librewolf",
        "waterfox", "floorp", "zen", "chromium"
    };

    public static bool IsBrowser(string process) => Browsers.Contains(process);

    private static readonly HashSet<string> SupportTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "anydesk", "teamviewer", "teamviewer_service", "rustdesk", "remoting_host",
        "quickassist", "screenconnect.clientservice", "supremo", "winvnc", "tvnserver",
        "vncserver", "splashtopremoteService"
    };

    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta"
    };

    private static string? Service(int port) => port switch
    {
        22 => "SSH", 23 => "Telnet", 135 => "RPC", 139 => "NetBIOS", 445 => "SMB",
        2375 => "Docker API", 3389 => "RDP", 5555 => "ADB", 5985 or 5986 => "WinRM",
        >= 5900 and <= 5909 => "VNC", 9222 => "remote debugging", _ => null
    };

    public NetworkSensor()
    {
        try { NetworkChange.NetworkAddressChanged += AddressChanged; }
        catch (NetworkInformationException) { /* Timed metadata refresh remains active. */ }
    }

    private void AddressChanged(object? sender, EventArgs args) => Interlocked.Exchange(ref nextRefresh, 0);

    // Read only executable names when a socket owner's full path is unavailable.
    // A Tool Help process snapshot avoids materializing every managed Process
    // and its thread information. Never reuse names across polls (PID reuse).
    [InlineArray(260)]
    private struct NameBuffer { private ushort first; }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessEntry
    {
        public uint Size, Usage;
        public int Pid;
        public nuint DefaultHeapId;
        public uint ModuleId, ThreadCount, ParentId;
        public int Priority;
        public uint Flags;
        public NameBuffer Name;
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags, uint pid);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool Process32FirstW(SafeFileHandle snapshot, ref ProcessEntry item);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool Process32NextW(SafeFileHandle snapshot, ref ProcessEntry item);

    internal static Dictionary<int, string> ReadProcessNames(HashSet<int> missing)
    {
        const uint ProcessesOnly = 0x00000002;
        Dictionary<int, string> result = [];
        using var snapshot = CreateToolhelp32Snapshot(ProcessesOnly, 0);
        var item = new ProcessEntry { Size = (uint)Marshal.SizeOf<ProcessEntry>() };
        if (snapshot.IsInvalid || !Process32FirstW(snapshot, ref item)) return result;
        do
        {
            if (!missing.Contains(item.Pid)) continue;
            ReadOnlySpan<ushort> buffer = item.Name;
            int length = buffer.IndexOf((ushort)0);
            if (length > 0)
                result[item.Pid] = Path.GetFileNameWithoutExtension(
                    MemoryMarshal.Cast<ushort,char>(buffer[..length])).ToString();
            if (result.Count == missing.Count) break;
        } while (Process32NextW(snapshot, ref item));
        return result;
    }

    private Dictionary<int,Image> ResolveImages(List<Endpoint> endpoints)
    {
        Dictionary<int,Image> images = new() { [0] = new("Unknown", null), [4] = new("System", null) };
        HashSet<int> missing = [];
        foreach (var socket in endpoints)
        {
            int pid = socket.Pid;
            if (images.ContainsKey(pid)) continue;
            string? path = NetworkNative.ImagePath(pid, imagePath);
            if (path == null) missing.Add(pid);
            images[pid] = new(path == null ? "Unknown" : Path.GetFileNameWithoutExtension(path), path);
        }
        if (missing.Count != 0)
            foreach (var (pid, name) in ReadProcessNames(missing)) images[pid] = new(name, null);
        return images;
    }

    public NetworkSnapshot Poll(SensorContext context)
    {
        List<Health> health = [];
        var adapters = GetAdapters(health);
        List<NeighborRow> neighbors = [];
        try
        {
            neighbors = NetworkNative.GetNeighbors(adapters.Names);
            health.Add(new("Neighbors", "ok",
                "Windows ARP and IPv6 neighbor cache. Entries can be stale and omit other LAN devices."));
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException)
        {
            health.Add(new("Neighbors", "error", e.Message));
        }
        ObserveLinks(context, adapters.Links, neighbors);

        List<Endpoint> endpoints = [];
        HashSet<(bool Tcp, bool V6)> failed = [];
        List<string> errors = [];
        foreach (bool tcp in new[] { true, false })
        foreach (bool v6 in new[] { false, true })
        {
            try { NetworkNative.ReadSockets(endpoints, tcp, v6); }
            catch (Exception e) when (e is Win32Exception or InvalidOperationException
                or ArgumentException or OverflowException)
            {
                failed.Add((tcp, v6));
                errors.Add($"{(tcp ? "TCP" : "UDP")}v{(v6 ? 6 : 4)}: {e.Message}");
            }
        }
        health.Add(new("Connections", failed.Count switch { 0 => "ok", 4 => "error", _ => "limited" },
            errors.Count == 0
                ? "IP Helper snapshot. Direction inferred from TCP state, listeners and ports. Browser labels use process names."
                : string.Join(" · ", errors)));
        var sockets = Observe(context, endpoints, adapters.Local, failed);
        return new(adapters.Total.Received, adapters.Total.Sent, sockets, adapters.Rows, neighbors, health)
        {
            ReceivedPackets = adapters.Total.ReceivedPackets,
            SentPackets = adapters.Total.SentPackets
        };
    }

    private AdapterSnapshot GetAdapters(List<Health> health)
    {
        Dictionary<string, InterfaceCounters> totals = [];
        AdapterSnapshot snapshot = new();
        var adapters = snapshot.Rows;
        List<string> errors = [];
        List<LinkDelta> deltas = [];
        try
        {
            // Refresh metadata on address changes and periodically for DNS,
            // gateway or speed changes. Always query live byte and packet counters.
            if (Environment.TickCount64 >= Interlocked.Read(ref nextRefresh))
            {
                Interlocked.Exchange(ref nextRefresh, Environment.TickCount64 + 30_000);
                interfaces = NetworkInterface.GetAllNetworkInterfaces().Where(nic =>
                    nic.OperationalStatus == OperationalStatus.Up &&
                    nic.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                    (nic.Supports(NetworkInterfaceComponent.IPv4) ||
                    nic.Supports(NetworkInterfaceComponent.IPv6))).ToArray();
            }
            foreach (var nic in interfaces)
            {
                try
                {
                    var info = nic.GetIPProperties();
                    string[] addresses = info.UnicastAddresses.Select(x => AddressPolicy.Normalize(x.Address)).ToArray();
                    snapshot.Local.UnionWith(addresses);
                    int index = nic.Supports(NetworkInterfaceComponent.IPv4)
                        ? info.GetIPv4Properties().Index : info.GetIPv6Properties().Index;
                    snapshot.Names[index] = nic.Name;
                    var current = NetworkNative.GetCounters(index);
                    var delta = LinkDelta.Measure(current, counters.TryGetValue(nic.Id, out var last) ? last : null);
                    var gateways = info.GatewayAddresses.Select(x => AddressPolicy.Normalize(x.Address))
                        .Distinct().Order(StringComparer.Ordinal).ToArray();
                    var dns = string.Join(", ", info.DnsAddresses);
                    adapters.Add(new(nic.Name, string.Join(", ", addresses), string.Join(", ", gateways),
                        dns, Math.Max(0, nic.Speed) / 1_000_000, delta.Received, delta.Sent));
                    snapshot.Links.Add(new(nic.Id, nic.Name, gateways, dns));
                    totals[nic.Id] = current;
                    deltas.Add(delta);
                }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException
                    or NotSupportedException)
                {
                    Interlocked.Exchange(ref nextRefresh, 0);
                    errors.Add($"{nic.Name}: {e.Message}");
                }
            }
        }
        catch (NetworkInformationException e)
        {
            Interlocked.Exchange(ref nextRefresh, 0);
            errors.Add(e.Message);
        }
        counters = totals;
        snapshot.Total = LinkDelta.Aggregate(deltas);
        var description = adapters.Count == 0 ? "No active network adapter counters."
            : snapshot.Total.Hardware ? "Byte and packet totals use hardware adapters to reduce double counting across VPN and virtual links."
            : "No hardware counters. Totals include all active non-loopback adapters, which may overlap.";
        if (errors.Count > 0) description += " " + string.Join(" · ", errors);
        health.Add(new("Link counters", errors.Count > 0 && adapters.Count == 0 ? "error"
            : errors.Count > 0 || adapters.Count == 0 ? "limited" : "ok", description));
        return snapshot;
    }

    // Compare only within the same gateway + interface. Drop the in-memory
    // baseline when a link disappears. All observations come from Windows.
    internal void ObserveLinks(SensorContext context, List<Link> links, List<NeighborRow> neighbors)
    {
        Dictionary<(string Id, string Gateway), string> currentMacs = [];
        Dictionary<(string Id, string Gateways), string> currentDns = [];
        foreach (var link in links)
        {
            if (link.Gateways.Length == 0) continue;
            var dnsKey = (link.Id, string.Join(", ", link.Gateways));
            currentDns[dnsKey] = link.Dns;
            if (resolvers.TryGetValue(dnsKey, out var oldDns) && oldDns != link.Dns)
            {
                static string Display(string dns) => dns.Length > 0 ? dns : "none listed";
                context.Report(new("Network", "notice", "DNS server list changed",
                    $"{link.Name} · {Display(oldDns)} → {Display(link.Dns)}. DHCP or a VPN may change these. " +
                    "Check the expected DNS settings.", Key: $"dns:{link.Id}:{link.Dns}"));
            }
            foreach (string ip in link.Gateways)
            {
                var key = (link.Id, ip);
                string? previousMac = gatewayMacs.GetValueOrDefault(key);
                string? mac = neighbors.FirstOrDefault(x => x.Adapter == link.Name &&
                    x.Ip == ip && x.State is "Reachable" or "Permanent")?.Mac;
                if (mac != null && previousMac != null && previousMac != mac)
                    context.Report(new("Network", "notice", "Gateway hardware address changed",
                        $"{link.Name} · {ip} · {previousMac} → {mac}. Roaming, failover or a replacement " +
                        "router can explain this. Verify the gateway with your router settings.",
                        ip, Key: $"gateway:{link.Id}:{ip}:{mac}"));
                if ((mac ?? previousMac) is string known) currentMacs[key] = known;
            }
        }
        gatewayMacs = currentMacs;
        resolvers = currentDns;
    }

    internal List<SocketRow> Observe(SensorContext context, List<Endpoint> endpoints,
        HashSet<string> local, HashSet<(bool Tcp, bool V6)> failed)
    {
        var at = DateTimeOffset.UtcNow;
        Dictionary<SocketKey, Observation> next = new(endpoints.Count);
        var images = ResolveImages(endpoints);
        var listeners = endpoints.Where(e => e.State == TcpState.Listen)
            .Select(e => (e.Local, e.LocalPort)).ToHashSet();
        foreach (var e in endpoints)
        {
            var key = new SocketKey(e.Tcp, e.Local, e.LocalPort, e.Remote, e.RemotePort, e.Pid);
            if (next.ContainsKey(key)) continue;
            previous.TryGetValue(key, out var prior);
            var old = prior.Row;
            var image = images[e.Pid];
            var peer = e.Remote == null ? "" : AddressPolicy.Normalize(e.Remote);
            bool self = e.Remote != null && (IPAddress.IsLoopback(e.Remote) ||
                e.Local.Equals(e.Remote) || local.Contains(peer));
            // Preserve an observed handshake separately from a guess based on port numbers.
            string? handshake = e.State switch
            {
                TcpState.SynReceived => "inbound",
                TcpState.SynSent => "outbound",
                _ => prior.Handshake
            };
            var direction = self && e.State == TcpState.Established
                ? "local" : handshake ?? InferDirection(e, old?.Direction, listeners);
            var row = new SocketRow(e.Tcp ? "TCP" : "UDP", AddressPolicy.Normalize(e.Local),
                e.LocalPort, peer, e.RemotePort, e.Tcp ? e.State.ToString() : "Bound",
                direction, e.Pid, image.Name, image.Path, IsBrowser(image.Name),
                old?.Since ?? at, "info");
            var trustedSource = direction == "inbound" && context.IsTrusted(peer);
            var (risk, reason) = Classify(row, trustedSource);
            row = row with { Risk = risk };
            next[key] = new(row, handshake);
            if (self || !e.Tcp) continue;
            if (e.State == TcpState.Established && (old?.State != row.State ||
                (old.Risk != risk && risk != "info")))
            {
                var title = reason ?? (started ? "TCP connection observed" : "Existing TCP connection");
                context.Report(Describe(row, risk, title, at));
            }
            else if (old == null && e.State == TcpState.Listen && reason != null)
                context.Report(Describe(row, risk, reason, at));
        }

        List<SocketRow> visible = new(next.Count);
        foreach (var item in next.Values) visible.Add(item.Row);
        foreach (var (key, item) in previous)
        {
            if (next.ContainsKey(key)) continue;
            if (failed.Contains((key.Tcp, key.Local.AddressFamily == AddressFamily.InterNetworkV6)))
            {
                // Never turn a failed query into a wave of false close/open events.
                next[key] = item;
                continue;
            }
            var row = item.Row;
            if (row.State == "Established" && row.Direction != "local")
                context.Report(Describe(row, "info", "TCP connection ended", at));
        }
        previous = next;
        started = true;
        return visible;
    }

    private static string InferDirection(Endpoint socket, string? previousDirection,
        HashSet<(IPAddress, int)> listeners)
    {
        if (!socket.Tcp) return "bound";
        if (socket.State == TcpState.Listen) return "listen";
        // A listener can close after accepting a session. A later listener match
        // outweighs a port-only outbound guess, never an actual SYN observation.
        if (previousDirection == "inbound") return "inbound";
        // Socket ownership can transfer to a worker process after accept().
        var wildcard = socket.Local.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any : IPAddress.IPv6Any;
        if (listeners.Contains((socket.Local, socket.LocalPort)) ||
            listeners.Contains((wildcard, socket.LocalPort))) return "inbound";
        if (socket.LocalPort >= 49152 && socket.RemotePort is > 0 and < 49152) return "outbound";
        // Windows can be configured with a dynamic range starting below 49152.
        // Only infer a client role here for a well-known remote service port.
        if (socket.LocalPort >= 1024 && Service(socket.LocalPort) == null &&
            socket.RemotePort is > 0 and < 1024) return "outbound";
        return "unknown";
    }

    internal static (string Risk, string? Reason) Classify(SocketRow row, bool trusted)
    {
        if (row.Protocol != "TCP") return ("info", null);
        var localService = Service(row.LocalPort);
        if (row.State == "Listen")
        {
            if (localService == null || row.LocalPort is 135 or 139 or 445 ||
                IPAddress.IsLoopback(IPAddress.Parse(row.LocalIp))) return ("info", null);
            return ("notice", $"Listener on common {localService} port");
        }
        if (row.Direction == "local" || row.State != "Established") return ("info", null);
        // Trust describes the incoming source only. It cannot vouch for a
        // process, permit outbound file sharing or establish service identity.
        bool unlistedInbound = row.Direction == "inbound" && !trusted;
        if (unlistedInbound && localService != null)
            return ("high", $"Unlisted peer on local {localService} port");
        if (row.Direction == "outbound" && row.RemotePort is 139 or 445 &&
            AddressPolicy.IsPublic(row.RemoteIp))
            return ("high", "Public peer on a Windows file-sharing port");
        if (SupportTools.Contains(row.Process))
            return ("notice", "Remote support process connected");
        if (Shells.Contains(row.Process) && AddressPolicy.IsPublic(row.RemoteIp))
            return ("notice", "Script host or shell connected to a public peer");
        if (unlistedInbound) return ("notice", "Inbound TCP from an unlisted peer");
        if (row.Direction == "unknown" && localService != null)
            return ("notice", $"Connection on local {localService} port");
        return ("info", null);
    }

    private static Finding Describe(SocketRow row, string severity, string title, DateTimeOffset at)
    {
        static string Format(string ip, int port) => ip.Contains(':') ? $"[{ip}]:{port}" : $"{ip}:{port}";
        var detail = $"{row.Process} (PID {row.Pid}) · TCP local {Format(row.LocalIp, row.LocalPort)}";
        if (row.State == "Listen")
            detail += " · Listening only. Check the owning application and inbound firewall rules.";
        else
        {
            detail += $" · remote {Format(row.RemoteIp, row.RemotePort)} · " +
                (row.Direction == "unknown" ? "direction unknown" : $"likely {row.Direction}");
            if (severity != "info")
                detail += ". Verify the process and peer. A connection alone does not establish a login or remote control.";
        }
        return new(severity == "info" ? "Network" : "Remote", severity, title, detail,
            row.RemoteIp.Length == 0 ? null : row.RemoteIp, row.Process, row.Path, at);
    }

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= AddressChanged;
        previous.Clear();
        counters.Clear();
        resolvers.Clear();
        gatewayMacs.Clear();
        Array.Clear(imagePath);
    }
}
