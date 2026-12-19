using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Watchtower;

public static class NetworkTests
{
    static void Require(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    public static void Run()
    {
        CheckCounters();
        ParseIPv6();
        CheckRisk();
        CheckGatewayChanges();
        CheckTransitions();
        CheckDirectionEvidence();
        CheckChangingEvidence();
        CheckLocalSockets();
    }

    static void CheckCounters()
    {
        static long Received(IPInterfaceStatistics s) => s.UnicastPacketsReceived + s.NonUnicastPacketsReceived;
        static long Sent(IPInterfaceStatistics s) => s.UnicastPacketsSent + s.NonUnicastPacketsSent;
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                !nic.Supports(NetworkInterfaceComponent.IPv4)) continue;
            int index = nic.GetIPProperties().GetIPv4Properties().Index;
            var before = nic.GetIPStatistics();
            var raw = NetworkNative.GetCounters(index);
            var after = nic.GetIPStatistics();
            Require(raw.Received >= before.BytesReceived && raw.Received <= after.BytesReceived &&
                raw.Sent >= before.BytesSent && raw.Sent <= after.BytesSent,
                "Interface counter layout mismatch");
            Require(raw.ReceivedPackets >= Received(before) && raw.ReceivedPackets <= Received(after) &&
                raw.SentPackets >= Sent(before) && raw.SentPackets <= Sent(after),
                "Interface packet counters differ from Windows unicast plus non-unicast totals");
        }
        var previous = new InterfaceCounters(1000, 2000, 10, 20, true);
        var current = new InterfaceCounters(1200, 2300, 14, 25, true);
        var delta = NetworkSensor.LinkDelta.Measure(current, previous);
        Require(delta is { Received: 200, Sent: 300, ReceivedPackets: 4, SentPackets: 5 },
            "Cumulative packet values leaked into an interval");
        var tunnel = new NetworkSensor.LinkDelta(400, 500, 12, 13, false);
        var total = NetworkSensor.LinkDelta.Aggregate([delta, delta, tunnel]);
        Require(total is { Received: 400, Sent: 600, ReceivedPackets: 8, SentPackets: 10 },
            "Physical adapter selection must match for bytes and packets");
        Require(NetworkSensor.LinkDelta.Aggregate([tunnel]) == tunnel, "Virtual-only fallback");
        Require(NetworkSensor.LinkDelta.Measure(current, current).ReceivedPackets == 0 &&
            NetworkSensor.LinkDelta.Measure(previous, current).ReceivedPackets == null &&
            NetworkSensor.LinkDelta.Measure(current, null).SentPackets == null &&
            NetworkSensor.LinkDelta.Aggregate([]).ReceivedPackets == null,
            "Counter baseline, rollover or unavailable packet totals");
    }

    static void ParseIPv6()
    {
        byte[] table = new byte[60];
        table[0] = 1;
        IPAddress.Parse("fe80::12").GetAddressBytes().CopyTo(table, 4);
        BinaryPrimitives.WriteUInt32BigEndian(table.AsSpan(20), 12);
        BinaryPrimitives.WriteUInt16BigEndian(table.AsSpan(24), 5986);
        IPAddress.Parse("fe80::3").GetAddressBytes().CopyTo(table, 28);
        BinaryPrimitives.WriteUInt32BigEndian(table.AsSpan(44), 12);
        BinaryPrimitives.WriteUInt16BigEndian(table.AsSpan(48), 54321);
        table[52] = 5;
        BinaryPrimitives.WriteInt32LittleEndian(table.AsSpan(56), 1234);
        List<Endpoint> rows = [];
        NetworkNative.ParseTable(table, true, true, rows);
        var item = rows.Single();
        Require(item.Local.ToString() == "fe80::12%12" && item.Remote?.ToString() == "fe80::3%12",
            "IPv6 scope mismatch");
        Require(item.Pid == 1234 && item.State == TcpState.Established &&
                item.LocalPort == 5986 && item.RemotePort == 54321, "TCP6 port or PID mismatch");
        bool rejected = false;
        try { NetworkNative.ParseTable(table.AsSpan(0, 59), true, true, rows); }
        catch (InvalidOperationException) { rejected = true; }
        Require(rejected, "Truncated table accepted");
    }

    static void CheckRisk()
    {
        var web = new SocketRow("TCP", "192.168.1.5", 62000, "8.8.8.8", 443,
            "Established", "outbound", 1234, "chrome", null, true, DateTimeOffset.UtcNow, "info");
        string Risk(SocketRow socket) => NetworkSensor.Classify(socket, false).Risk;
        Require(Risk(web) == "info", "Routine traffic should not alert");
        Require(Risk(web with { RemotePort = 445 }) == "high", "Public SMB masked by browser label");
        Require(Risk(web with { RemotePort = 445, RemoteIp = "192.168.1.7" }) == "info",
            "LAN file-sharing flagged as public SMB");
        Require(Risk(web with { Process = "rustdesk", Browser = false }) == "notice",
            "Remote tool connection should be visible for review");
        var rdp = web with { LocalPort = 3389, RemotePort = 55000, Direction = "inbound" };
        Require(Risk(rdp) == "high", "Untrusted RDP was missed");
        string TrustedRisk(SocketRow socket) => NetworkSensor.Classify(socket,true).Risk;
        Require(TrustedRisk(rdp) == "info", "Trusted inbound source incorrectly flagged");
        Require(TrustedRisk(web with { RemotePort = 445 }) == "high" &&
                TrustedRisk(web with { RemotePort = 139 }) == "high",
            "An incoming trust exception masked outbound public file sharing");
        Require(TrustedRisk(rdp with { Process = "rustdesk" }) == "notice" &&
                TrustedRisk(web with { Process = "rustdesk" }) == "notice" &&
                TrustedRisk(web with { Process = "powershell" }) == "notice",
            "An address exception masked a process notice");
        Require(Risk(rdp with { Process = "rustdesk" }) == "high",
            "A process notice replaced the more serious inbound warning");
        Require(Risk(web with { Process = "pwsh", Direction = "local", RemotePort = 445 }) == "info",
            "Same-machine traffic incorrectly flagged");
        Require(Risk(rdp with { State = "SynReceived" }) == "info", "Handshake raised a session alert");
        Require(Risk(rdp with { State = "Listen" }) == "notice", "Listener severity must be limited");
        Require(Risk(rdp with { State = "Listen", LocalIp = "::1" }) == "info", "Loopback listener alarm");
        Require(Risk(rdp with { Protocol = "UDP", State = "Bound" }) == "info", "UDP bind alarm");
    }

    static void CheckGatewayChanges()
    {
        using var sensor = new NetworkSensor();
        List<Finding> findings = [];
        var context = new SensorContext(findings.Add);
        const string ip = "192.168.1.1";
        var link = new NetworkSensor.Link("A", "Ethernet", [ip], ip);
        var gateway = new NeighborRow(ip, "02-00-00-00-00-01", "Reachable", link.Name);
        sensor.ObserveLinks(context, [link], [gateway]);
        var changed = gateway with { Mac = "02-00-00-00-00-02" };
        sensor.ObserveLinks(context, [link], [changed with { State = "Stale" }]);
        sensor.ObserveLinks(context, [link], [changed with { Adapter = "Wi-Fi" }]);
        Require(findings.Count == 0, "Stale or unrelated neighbor should not change baseline");
        var newDns = link with { Dns = "192.168.1.10" };
        sensor.ObserveLinks(context, [newDns], [changed]);
        sensor.ObserveLinks(context, [newDns], [changed]);
        Require(findings.Count == 2 && findings.All(x => x.Severity == "notice") &&
            findings.Single(x => x.Ip == ip).Detail.Contains(gateway.Mac),
            "Missing or repeated gateway/DNS notice");
        sensor.ObserveLinks(context, [], []);
        sensor.ObserveLinks(context, [link], [gateway]);
        Require(findings.Count == 2, "Gateway baseline survived disconnected interface");
    }

    static void CheckTransitions()
    {
        using var sensor = new NetworkSensor();
        List<Finding> findings = [];
        var context = new SensorContext(findings.Add);
        const string remote = "192.168.1.20";
        var listener = new Endpoint(IPAddress.Any, 3389, null, 0, TcpState.Listen, 4);
        var connection = new Endpoint(IPAddress.Parse("192.168.1.5"), 3389,
            IPAddress.Parse(remote), 55000, TcpState.Established, Environment.ProcessId);
        List<Endpoint> endpoints = [listener, connection];
        var data = sensor.Observe(context, endpoints, [], []);
        var session = data.Single(x => x.RemoteIp == remote);
        Require(session.Risk == "high" && session.Direction == "inbound", "Listener match failed");
        Require(findings.Count(x => x.Severity == "high") == 1, "Alert not reported exactly once");
        findings.Clear();
        var missing = sensor.Observe(context, [], [], [(true, false)]);
        Require(missing.Count == 0 && findings.Count == 0, "Failed queries must not cause closures");
        var second = sensor.Observe(context, endpoints, [], []).Single(x => x.RemoteIp == remote);
        Require(second.Since == session.Since && findings.Count == 0, "Duplicate alerts after failed query");
        context.Trusted = [remote];
        var trusted = sensor.Observe(context, endpoints, [], []).Single(x => x.RemoteIp == remote);
        Require(trusted.Risk == "info" && findings.Count == 0, "New trust list was ignored");
        context.Trusted = [];
        sensor.Observe(context, endpoints, [], []);
        Require(findings.Single().Severity == "high", "Trust revocation failed to trigger risk review");
        findings.Clear();
        sensor.Observe(context, [], [], []);
        Require(findings.Single().Severity == "info" && findings.Single().Ip == remote,
            "Missing or duplicate closure");
        findings.Clear();
        sensor.Observe(context, [connection with { Remote = IPAddress.Loopback }], [], []);
        Require(findings.Count == 0, "Loopback activity should not trigger remote findings");
    }

    static void CheckLocalSockets()
    {
        // Use only our own loopback endpoints. No network contact or admin rights.
        foreach (var ip in Socket.OSSupportsIPv6
            ? new[] { IPAddress.Loopback, IPAddress.IPv6Loopback }
            : new[] { IPAddress.Loopback })
        {
            using var server = new TcpListener(ip, 0);
            server.Start();
            int port = ((IPEndPoint)server.LocalEndpoint).Port;
            using var client = new TcpClient(ip.AddressFamily);
            client.Connect(ip, port);
            using var accepted = server.AcceptTcpClient();
            using var udp = new UdpClient(new IPEndPoint(ip, 0));
            int udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
            using var sensor = new NetworkSensor();
            var context = new SensorContext(_ => { });
            var snapshot = sensor.Poll(context);
            Require(snapshot.Health.All(x => x.State != "error"), "Network sensor health failed");
            Require(snapshot.SentBytes == 0 && snapshot.ReceivedBytes == 0, "First poll included historical usage");
            Require(snapshot.SentPackets == null && snapshot.ReceivedPackets == null,
                "No packet delta before a baseline exists");
            var sockets = snapshot.Sockets.Where(x => x.Pid == Environment.ProcessId &&
                x.LocalIp == ip.ToString()).ToArray();
            Require(sockets.Any(x => x.LocalPort == port && x.Direction == "listen"), "Missing TCP listener");
            using var self = Process.GetCurrentProcess();
            var names = NetworkSensor.ReadProcessNames([self.Id]);
            Require(names.Count == 1 && names.GetValueOrDefault(self.Id) == self.ProcessName,
                "Fallback socket owner name or process snapshot layout mismatch");
            Require(sockets.Any(x => x.LocalPort == port && x.Direction == "local" &&
                x.Process == self.ProcessName && x.Path == Environment.ProcessPath && x.Risk == "info"),
                "Missing accepted socket or incorrectly elevated local risk");
            Require(sockets.Any(x => x.RemotePort == port && x.State == "Established" &&
                x.Direction == "local"), "Missing local TCP peer");
            Require(sockets.Any(x => x.LocalPort == udpPort && x.Direction == "bound" &&
                x.RemoteIp == "" && x.Protocol == "UDP"), "Missing UDP bind");
            var watch = Stopwatch.StartNew();
            var beforeBytes = GC.GetAllocatedBytesForCurrentThread();
            var sample = sensor.Poll(context);
            long managed = GC.GetAllocatedBytesForCurrentThread() - beforeBytes;
            watch.Stop();
            Require(sample.ReceivedBytes >= 0 && sample.SentBytes >= 0, "Negative network sample");
            if (sample.Adapters.Count > 0 && snapshot.Adapters.Select(x => x.Name)
                .SequenceEqual(sample.Adapters.Select(x => x.Name)))
                Require(sample is { ReceivedPackets: >= 0, SentPackets: >= 0 }, "Missing packet sample");
            Console.WriteLine($"Network poll: {sample.Sockets.Count} sockets, {sample.Adapters.Count} adapters, " +
                $"{sample.Neighbors.Count} neighbors in {watch.Elapsed.TotalMilliseconds:F1} ms, " +
                $"{managed / 1024:N0} KiB managed allocations on calling thread");
        }
    }

    static void CheckDirectionEvidence()
    {
        using var sensor = new NetworkSensor();
        var context = new SensorContext(_ => { });
        var connection = new Endpoint(IPAddress.Parse("192.168.1.5"), 1024,
            IPAddress.Parse("203.0.113.10"), 443, TcpState.Established, 4);
        var listener = new Endpoint(IPAddress.Any, 11000, null, 0, TcpState.Listen, 4);
        var rows = sensor.Observe(context,
        [
            connection,
            connection with { LocalPort = 32000, RemotePort = 80 },
            connection with { LocalPort = 33000, RemotePort = 8443 },
            connection with { LocalPort = 3389 },
            listener, connection with { LocalPort = 11000 },
            connection with { LocalPort = 12000, State = TcpState.SynReceived },
            connection with { LocalPort = 13000, State = TcpState.SynSent, RemotePort = 5678 },
            connection with { LocalPort = 14000, Remote = IPAddress.Parse("192.168.1.9") }
        ], ["192.168.1.9"], []);
        string Direction(int port) => rows.Single(x => x.LocalPort == port && x.RemoteIp != "").Direction;
        Require(Direction(1024) == "outbound" && Direction(32000) == "outbound",
            "Dynamic client ports below 49152 were missed");
        Require(Direction(33000) == "unknown" && Direction(3389) == "unknown",
            "Ambiguous non-standard ports must not force a direction");
        Require(Direction(11000) == "inbound" && Direction(12000) == "inbound" &&
            Direction(13000) == "outbound", "Listener or handshake evidence was ignored");
        Require(Direction(14000) == "local", "Same-computer adapter connection misclassified");
        rows = sensor.Observe(context, [connection with { LocalPort = 12000 },
            connection with { LocalPort = 13000, RemotePort = 5678 }], [], []);
        Require(Direction(12000) == "inbound" && Direction(13000) == "outbound",
            "Handshake evidence lost on TCP establishment");
    }

    static void CheckChangingEvidence()
    {
        using var sensor = new NetworkSensor();
        List<Finding> findings = [];
        var context = new SensorContext(findings.Add);
        var client = new Endpoint(IPAddress.Parse("192.168.1.5"), 32100,
            IPAddress.Parse("203.0.113.6"), 443, TcpState.Established, 4);
        var listener = new Endpoint(IPAddress.Any, 32100, null, 0, TcpState.Listen, 4);
        string Session(params Endpoint[] sockets) =>
            sensor.Observe(context, [.. sockets], [], []).Single(r => r.RemoteIp != "").Direction;

        Require(Session(client) == "outbound", "Initial client heuristic");
        Require(Session(listener, client) == "inbound" && findings.Last().Severity == "notice",
            "A late listener should outweigh port-only evidence");
        Require(Session(client) == "inbound", "Listener evidence lost after accept");
        sensor.Observe(context, [], [], []);
        Require(Session(client with { State = TcpState.SynSent }) == "outbound", "Outbound SYN missed");
        Require(Session(listener,client) == "outbound", "Listener overrode SYN during establishment");
        sensor.Observe(context, [], [], [(true,false)]);
        Require(Session(listener,client) == "outbound", "SYN evidence lost after a failed poll");
        sensor.Observe(context, [], [], []);
        Require(Session(client with { State = TcpState.SynReceived }) == "inbound" &&
                Session(client) == "inbound", "Previous outbound SYN masked a new inbound handshake");

        var publicPeer = IPAddress.Parse("1.1.1.1");
        context.Trusted = [publicPeer.ToString()];
        findings.Clear();
        Session(client with { LocalPort = 60001, Remote = publicPeer, RemotePort = 445 });
        Require(findings.Single(e => e.Severity == "high").Ip == publicPeer.ToString(),
            "Trusted outbound public SMB failed to reach the incident queue");
    }
}
