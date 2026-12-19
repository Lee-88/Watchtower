using System.Buffers;
using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Watchtower;

// A UDP bind has no remote endpoint. Windows does not indicate whether it is
// being used for sending, receiving, or both in the owner-PID table.
internal readonly record struct Endpoint(
    IPAddress Local, int LocalPort, IPAddress? Remote, int RemotePort, TcpState State, int Pid)
{
    public bool Tcp => State != TcpState.Unknown;
}

internal readonly record struct InterfaceCounters(
    long Received, long Sent, long ReceivedPackets, long SentPackets, bool Hardware);

internal static class NetworkNative
{
    private const ushort IPv4 = 2, IPv6 = 23;
    private const uint InsufficientBuffer = 122, NotFound = 1168;
    private const uint TcpOwnerPidAll = 5, UdpOwnerPid = 1;

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedTcpTable(
        [Out] byte[] table, ref uint size, bool sorted, uint family, uint tableClass, uint reserved);

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedUdpTable(
        [Out] byte[] table, ref uint size, bool sorted, uint family, uint tableClass, uint reserved);

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetIpNetTable2(ushort family, out nint table);

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void FreeMibTable(nint table);

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetIfEntry2(ref InterfaceRow row);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,
        uint flags, [Out] char[] path, ref int size);

    internal static string? ImagePath(int pid, char[] buffer)
    {
        const uint queryLimitedInformation = 0x1000;
        using var process = OpenProcess(queryLimitedInformation, false, pid);
        int size = buffer.Length;
        return !process.IsInvalid && QueryFullProcessImageNameW(process, 0, buffer, ref size)
            ? new string(buffer, 0, size) : null;
    }

    private static void Verify(uint error)
    {
        if (error != 0) throw new Win32Exception((int)error);
    }

    internal static void ReadSockets(List<Endpoint> rows, bool tcp, bool v6)
    {
        uint size = 16 * 1024;
        uint family = v6 ? IPv6 : IPv4;
        // A connection can be added between the size check and the data call.
        for (int attempt = 0; attempt < 4 && size <= 16 * 1024 * 1024; attempt++)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent((int)size);
            try
            {
                size = (uint)buffer.Length;
                uint error = tcp
                    ? GetExtendedTcpTable(buffer, ref size, false, family, TcpOwnerPidAll, 0)
                    : GetExtendedUdpTable(buffer, ref size, false, family, UdpOwnerPid, 0);
                if (error == InsufficientBuffer) continue;
                Verify(error);
                ParseTable(buffer.AsSpan(0, checked((int)size)), tcp, v6, rows);
                return;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }
        throw new Win32Exception((int)InsufficientBuffer);
    }

    // Windows MIB_TCP[6]ROW_OWNER_PID and MIB_UDP[6]ROW_OWNER_PID layouts.
    // IPv4 TCP places the state first. IPv6 TCP places it next to the PID.
    internal static void ParseTable(ReadOnlySpan<byte> buffer, bool tcp, bool v6, List<Endpoint> rows)
    {
        int stride = tcp ? (v6 ? 56 : 24) : (v6 ? 28 : 12);
        int count = BinaryPrimitives.ReadInt32LittleEndian(buffer);
        if (count < 0 || count > (buffer.Length - 4) / stride)
            throw new InvalidOperationException("Unexpected IP Helper table length.");
        for (int i = 0; i < count; i++)
        {
            var row = buffer.Slice(4 + i * stride, stride);
            var state = tcp
                ? (TcpState)BinaryPrimitives.ReadInt32LittleEndian(row[(v6 ? 48 : 0)..])
                : TcpState.Unknown;
            // Closing states no longer represent live sessions.
            if (tcp && state is not (TcpState.Listen or TcpState.Established
                or TcpState.SynSent or TcpState.SynReceived)) continue;
            int pid = BinaryPrimitives.ReadInt32LittleEndian(row[^4..]);
            var local = row[(tcp && !v6 ? 4 : 0)..];
            var remote = local[(v6 ? 24 : 8)..];
            bool hasPeer = tcp && state != TcpState.Listen;
            rows.Add(new Endpoint(
                Address(local, v6), Port(local, v6),
                hasPeer ? Address(remote, v6) : null, hasPeer ? Port(remote, v6) : 0,
                state, pid));
        }
    }

    private static IPAddress Address(ReadOnlySpan<byte> value, bool v6) =>
        v6 ? new IPAddress(value[..16], BinaryPrimitives.ReadUInt32BigEndian(value[16..]))
           : new IPAddress(value[..4]);

    private static int Port(ReadOnlySpan<byte> value, bool v6) =>
        BinaryPrimitives.ReadUInt16BigEndian(value[(v6 ? 20 : 4)..]);

    // Match the SDK layouts without allocating a managed array per native field.
    [InlineArray(28)] private struct SockaddrInet { private byte first; }
    [InlineArray(32)] private struct MacAddress { private byte first; }
    [InlineArray(257)] private struct InterfaceName { private ushort first; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Neighbor
    {
        public SockaddrInet Address;
        public int Index;
        public ulong Luid;
        public MacAddress Mac;
        public int Length, State;
        public byte Flags;
        public uint ReachabilityTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NeighborTable
    {
        public uint Count;
        public Neighbor First;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct InterfaceRow
    {
        public ulong Luid;
        public int Index;
        public Guid Guid;
        public InterfaceName Alias, Description;
        public uint MacLength;
        public MacAddress Mac, PermanentMac;
        public uint Mtu, Type, TunnelType, MediaType, PhysicalMedium, AccessType, Direction;
        public byte Flags;
        public uint OperStatus, AdminStatus, ConnectState;
        public Guid NetworkGuid;
        public uint ConnectionType;
        public ulong TransmitSpeed, ReceiveSpeed;
        public long InBytes, InUnicastPackets, InNonUnicastPackets, InDiscards, InErrors, InUnknown;
        public long InUnicastBytes, InMulticastBytes, InBroadcastBytes;
        public long OutBytes, OutUnicastPackets, OutNonUnicastPackets, OutDiscards, OutErrors;
        public long OutUnicastBytes, OutMulticastBytes, OutBroadcastBytes, OutQueue;
    }

    internal static InterfaceCounters GetCounters(int index)
    {
        var row = new InterfaceRow { Index = index };
        Verify(GetIfEntry2(ref row));
        // HardwareInterface flag excludes tunnel/virtual layers that may count
        // the same traffic as the physical NIC.
        return new(row.InBytes, row.OutBytes, row.InUnicastPackets + row.InNonUnicastPackets,
            row.OutUnicastPackets + row.OutNonUnicastPackets, (row.Flags & 1) != 0);
    }

    internal static List<NeighborRow> GetNeighbors(Dictionary<int, string> adapters)
    {
        var result = new List<NeighborRow>();
        uint status = GetIpNetTable2(0, out nint table);
        if (status == NotFound) return result;
        Verify(status);
        try
        {
            int count = Marshal.ReadInt32(table);
            int stride = Marshal.SizeOf<Neighbor>();
            nint first = table + (int)Marshal.OffsetOf<NeighborTable>(nameof(NeighborTable.First));
            for (int i = 0; i < count; i++)
            {
                var entry = Marshal.PtrToStructure<Neighbor>(first + checked(i * stride));
                if (!adapters.TryGetValue(entry.Index, out var adapter)) continue;
                // Omit unresolved addresses, broadcast and multicast groups.
                if (entry.Length is <= 0 or > 32 || (entry.Mac[0] & 1) != 0) continue;
                ReadOnlySpan<byte> bytes = entry.Address;
                // SOCKADDR_IN6 scope is host order, unlike the owner-PID tables.
                IPAddress? ip = BinaryPrimitives.ReadUInt16LittleEndian(bytes) switch
                {
                    IPv4 => new IPAddress(bytes[4..8]),
                    IPv6 => new IPAddress(bytes[8..24], BinaryPrimitives.ReadUInt32LittleEndian(bytes[24..])),
                    _ => null
                };
                if (ip is null || IPAddress.IsLoopback(ip)) continue;
                ReadOnlySpan<byte> mac = entry.Mac[..entry.Length];
                if (!mac.ContainsAnyExcept((byte)0)) continue;
                var state = entry.State switch
                {
                    0 => "Unreachable", 1 => "Incomplete", 2 => "Probe", 3 => "Delay",
                    4 => "Stale", 5 => "Reachable", 6 => "Permanent", _ => "Unknown"
                };
                result.Add(new(ip.ToString(), BitConverter.ToString(mac.ToArray()), state, adapter));
            }
            return result;
        }
        finally
        {
            FreeMibTable(table);
        }
    }
}
