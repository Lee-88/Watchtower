using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace Watchtower;

// The ETW reader only copies event metadata. Resolve PIDs, format addresses and
// allocate UI records on the polling worker, outside the reader's critical section.
internal sealed class TransferBuffer(int capacity = 512)
{
    private readonly record struct Flow(string Protocol, bool Received, int Pid,
        IPAddress Source, int SourcePort, IPAddress Destination, int DestinationPort);

    private struct Total
    {
        public DateTime First, Last;
        public long Bytes, Count;
    }

    private readonly object gate = new();
    private Dictionary<Flow, Total> pending = [];
    private long omitted;
    private HashSet<string> localAddresses = [];
    private long nextRefresh;

    internal void Add(DateTime at, string protocol, bool received, int pid,
        IPAddress source, int sourcePort, IPAddress destination, int destinationPort, int size)
    {
        var flow = new Flow(protocol, received, pid, source, sourcePort, destination, destinationPort);
        lock (gate)
        {
            if (size < 0 || (pending.Count >= capacity && !pending.ContainsKey(flow)))
            {
                omitted++;
                return;
            }
            ref var total = ref CollectionsMarshal.GetValueRefOrAddDefault(pending, flow, out var exists);
            if (!exists || at < total.First) total.First = at;
            if (!exists || at > total.Last) total.Last = at;
            total.Bytes += size;
            total.Count++;
        }
    }

    internal List<TransferRow> Drain(out long skipped)
    {
        Dictionary<Flow, Total> batch;
        lock (gate)
        {
            // Cumulative omissions remain visible for the life of this session.
            skipped = omitted;
            if (pending.Count == 0) return [];
            batch = pending;
            pending = [];
        }

        RefreshAddresses();
        var processes = new Dictionary<int, (DateTime Start, string Name)>();
        var rows = new List<TransferRow>(batch.Count);
        foreach (var (flow, total) in batch)
        {
            if (!processes.TryGetValue(flow.Pid, out var owner))
                processes[flow.Pid] = owner = Owner(flow.Pid);

            // PID reuse between the event and our poll must not identify the
            // new process as the owner of a previous process's traffic.
            string process = owner.Start <= total.First.ToUniversalTime() ? owner.Name : "Unknown";
            string src = AddressPolicy.Normalize(flow.Source);
            string dst = AddressPolicy.Normalize(flow.Destination);
            bool swap = DestinationIsLocal(flow.Protocol, flow.Received,
                localAddresses.Contains(src), localAddresses.Contains(dst));

            rows.Add(new TransferRow(new DateTimeOffset(total.Last).ToUniversalTime(),
                flow.Protocol, flow.Received ? "inbound" : "outbound", flow.Pid, process,
                swap ? dst : src, swap ? flow.DestinationPort : flow.SourcePort,
                swap ? src : dst, swap ? flow.SourcePort : flow.DestinationPort,
                total.Bytes, total.Count));
        }
        rows.Sort((a, b) => b.At.CompareTo(a.At));
        return rows;
    }

    internal static bool DestinationIsLocal(string protocol, bool received, bool localSource, bool localDestination)
    {
        // The TCP receive schema may report the local socket first, unlike
        // UDP receive. Prefer actual adapter ownership where unambiguous.
        if (localSource != localDestination) return localDestination;
        return received && protocol == "UDP";
    }

    private void RefreshAddresses()
    {
        if (Environment.TickCount64 < nextRefresh) return;
        nextRefresh = Environment.TickCount64 + 15_000;
        try
        {
            // Kernel network events omit IPv6 scope identifiers.
            localAddresses = NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Select(u => AddressPolicy.Normalize(new IPAddress(u.Address.GetAddressBytes())))
                .ToHashSet(StringComparer.Ordinal);
        }
        catch (NetworkInformationException) { /* Keep the last usable snapshot during adapter changes. */ }
    }

    private static (DateTime, string) Owner(int pid)
    {
        if (pid == 4) return (DateTime.MinValue, "System");
        if (pid > 0)
        {
            try
            {
                using var process = Process.GetProcessById(pid);
                return (process.StartTime.ToUniversalTime(), process.ProcessName);
            }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // Short-lived and protected processes may be unavailable.
            }
        }
        return (DateTime.MinValue, "Unknown");
    }
}
