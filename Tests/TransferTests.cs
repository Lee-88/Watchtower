using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using Watchtower;

public static class TransferTests
{
    public static void Run()
    {
        using (var disabled = new TransferSensor())
        {
            var snapshot = disabled.Poll(false);
            Check(snapshot.Rows.Count == 0 && snapshot.Health.State == "off", "Must remain off by default");
        }

        // These tests deliberately do not enable ETW, even under an elevated test runner.
        var id = Guid.NewGuid();
        var options = TransferSession.Options(id, true);
        var query = TransferSession.Options(id, false);
        Check(options.Guid == id && options.LogFileNameOffset == 0, "Do not create an ETL file");
        Check(options.LogFileMode == 0x02000100 && options.EnableFlags == 0x10010000,
            "Real-time system logger with only network events and no system rundown");
        Check(Marshal.OffsetOf<TransferSession.Properties>("EnableFlags").ToInt32() == 72 &&
              Marshal.OffsetOf<TransferSession.Properties>("LoggerNameOffset").ToInt32() == 116 &&
              options.LoggerNameOffset >= 120 && query.LogFileNameOffset >= query.LoggerNameOffset + 2048 &&
              query.Size >= query.LogFileNameOffset + 2048, "x64 ETW ABI and string offsets");

        var when = DateTime.UtcNow;
        var remote = IPAddress.Parse("203.0.113.5");
        var local = IPAddress.Loopback;
        var events = new TransferBuffer(3);
        events.Add(when, "TCP", false, 4, local, 45000, remote, 443, int.MaxValue);
        events.Add(when, "TCP", true, 4, local, 45000, remote, 443, 51);
        events.Add(when, "UDP", true, 0, IPAddress.Parse("2001:db8::10"), 53, IPAddress.IPv6Loopback, 1234, 0);
        events.Add(when, "TCP", true, 5, local, 45000, remote, 443, 39);
        events.Add(when.AddSeconds(-1), "TCP", false, 4, local, 45000, remote, 443, 1);
        var rows = events.Drain(out var skipped);
        Check(rows.Count == 3 && skipped == 1, "Flow limit must count overflow while preserving existing flows");
        var tcp = rows.Single(x => x.Direction == "outbound");
        Check(tcp.Count == 2 && tcp.Bytes == (long)int.MaxValue + 1 && tcp.At == when,
            "Wide byte totals and out-of-order events");
        Check(rows.Single(x => x.Protocol == "TCP" && x.Direction == "inbound").RemotePort == 443,
            "TCP receive local-first schema");
        var udp = rows.Single(x => x.Protocol == "UDP");
        Check(udp.RemoteIp == "2001:db8::10" && udp.RemotePort == 53 && udp.LocalPort == 1234 &&
              udp.Bytes == 0 && udp.Process == "Unknown", "IPv6 UDP inbound, unknown PID, zero-length datagram");
        Check(events.Drain(out skipped).Count == 0 && skipped == 1, "Nonduplicating drain with persistent loss count");
        Check(TransferBuffer.DestinationIsLocal("TCP", true, false, true) &&
             !TransferBuffer.DestinationIsLocal("UDP", true, true, false), "Correct ambiguous ETW fields using actual host addresses");

        using var self = Process.GetCurrentProcess();
        events.Add(self.StartTime.ToUniversalTime().AddSeconds(-5), "TCP", false, self.Id, local, 32100, remote, 443, 17);
        Check(events.Drain(out _).Single().Process == "Unknown", "Previous owner must not inherit a reused PID's current name");
        events.Add(DateTime.UtcNow, "TCP", false, self.Id, local, 32100, remote, 443, 17);
        Check(events.Drain(out _).Single().Process == self.ProcessName, "Current process attribution");

        // The ETW reader can deliver many events between successive UI polls.
        var stress = new TransferBuffer();
        var writer = Task.Run(() =>
        {
            for (int i = 0; i < 100_000; i++)
                stress.Add(when, "TCP", false, 4, local, 45000, remote, 443, 52_000);
        });
        long total = 0;
        while (!writer.IsCompleted)
        {
            total += stress.Drain(out _).Sum(x => x.Bytes);
            Thread.Sleep(1);
        }
        writer.GetAwaiter().GetResult();
        total += stress.Drain(out skipped).Sum(x => x.Bytes);
        Check(total == 5_200_000_000L && skipped == 0, "Concurrent drains must conserve bytes");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
