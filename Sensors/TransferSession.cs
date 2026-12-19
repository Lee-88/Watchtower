using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;

namespace Watchtower;

// A single real-time, network-only ETW system logger. Use StartTrace directly
// to avoid enabling process/thread providers or resetting global profiling
// settings. Never attach to, reconfigure, or stop a pre-existing session.
internal sealed class TransferSession : IDisposable
{
    internal const string Name = "Watchtower.Network.Transfers";
    private const uint Network = 0x00010000, NoSysConfig = 0x10000000;
    private const uint RealTime = 0x100, SystemLogger = 0x02000000;
    private const uint Query = 0, Stop = 1;
    private readonly Guid sessionId = Guid.NewGuid();
    private readonly ulong handle;
    private readonly Task reader;
    private readonly ETWTraceEventSource source;
    private bool closed;
    internal readonly TransferBuffer Buffer = new();

    internal TransferSession()
    {
        var options = Options(sessionId, true);
        int result = StartTraceW(out handle, Name, ref options);
        if (result != 0) throw new Win32Exception(result);

        try
        {
            source = new ETWTraceEventSource(Name, TraceEventSourceType.Session);
            var parser = new KernelTraceEventParser(source, KernelTraceEventParser.ParserTrackingOptions.None);
            // TraceEvent extracts the provider's payload PID. Never infer the
            // network owner from the kernel thread that dispatched the event.
            parser.TcpIpSend += e => Buffer.Add(e.TimeStamp, "TCP", false, e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, e.size);
            parser.TcpIpRecv += e => Buffer.Add(e.TimeStamp, "TCP", true, e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, e.size);
            parser.TcpIpSendIPV6 += e => Buffer.Add(e.TimeStamp, "TCP", false, e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, e.size);
            parser.TcpIpRecvIPV6 += e => Buffer.Add(e.TimeStamp, "TCP", true, e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, e.size);
            parser.UdpIpSend += e => Buffer.Add(e.TimeStamp, "UDP", false, e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, e.size);
            parser.UdpIpRecv += e => Buffer.Add(e.TimeStamp, "UDP", true, e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, e.size);
            parser.UdpIpSendIPV6 += e => Buffer.Add(e.TimeStamp, "UDP", false, e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, e.size);
            parser.UdpIpRecvIPV6 += e => Buffer.Add(e.TimeStamp, "UDP", true, e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, e.size);
            reader = Task.Factory.StartNew(() =>
            {
                using (source) source.Process();
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }
        catch
        {
            StopLogger();
            source?.Dispose();
            throw;
        }
    }

    internal (uint LostEvents, uint LostBuffers) Statistics()
    {
        if (reader.IsCompleted)
            throw new InvalidOperationException("The network event reader ended.", reader.Exception);

        var options = Options(sessionId, false);
        int result = ControlTraceW(handle, IntPtr.Zero, ref options, Query);
        if (result != 0) throw new Win32Exception(result);
        if (options.Guid != sessionId || (options.EnableFlags & Network) == 0)
            throw new InvalidOperationException("The network logger changed.");
        return (options.EventsLost, options.RealTimeBuffersLost);
    }

    private void StopLogger()
    {
        var options = Options(sessionId, false);
        int result = ControlTraceW(handle, IntPtr.Zero, ref options, Query);
        if (result is 4201 or 6 || (result == 0 && options.Guid != sessionId)) return;
        if (result != 0) throw new Win32Exception(result);
        options = Options(sessionId, false);
        result = ControlTraceW(handle, IntPtr.Zero, ref options, Stop);
        // ERROR_WMI_INSTANCE_NOT_FOUND, ERROR_MORE_DATA and ERROR_ACTIVE_CONNECTIONS
        // indicate a logger that is already gone or in the process of stopping.
        if (result is not (0 or 4201 or 234 or 2402)) throw new Win32Exception(result);
    }

    public void Dispose()
    {
        if (closed) return;
        try
        {
            StopLogger();
            closed = true;
        }
        finally
        {
            if (!reader.IsCompleted) source.StopProcessing();
            try { reader.Wait(1500); }
            catch (AggregateException) { /* Reader failure is reported by Statistics. */ }
        }
    }

    // evntrace.h EVENT_TRACE_PROPERTIES including WNODE_HEADER and storage
    // for two UTF-16 strings. A zero file name offset requests no ETL file.
    private const int HeaderBytes = 128, NameBytes = 2056;
    [StructLayout(LayoutKind.Sequential, Size = HeaderBytes + 2 * NameBytes)]
    internal struct Properties
    {
        public uint Size, ProviderId;
        public ulong HistoricalContext, Timestamp;
        public Guid Guid;
        public uint ClientContext, WnodeFlags;
        public uint BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize;
        public uint LogFileMode, FlushTimer, EnableFlags, AgeLimit;
        public uint NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset, LoggerNameOffset;
    }

    internal static Properties Options(Guid guid, bool start) => new()
    {
        Size = (uint)Marshal.SizeOf<Properties>(),
        Guid = guid,
        ClientContext = 1, // QPC clock
        WnodeFlags = 0x00020000, // WNODE_FLAG_TRACED_GUID
        BufferSize = 64, // KiB
        MinimumBuffers = 8,
        MaximumBuffers = 256,
        LogFileMode = SystemLogger | RealTime,
        FlushTimer = 1,
        EnableFlags = Network | NoSysConfig,
        LoggerNameOffset = HeaderBytes,
        LogFileNameOffset = start ? 0u : HeaderBytes + NameBytes
    };

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int StartTraceW(out ulong handle, string name, ref Properties options);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ControlTraceW(ulong handle, IntPtr name, ref Properties options, uint control);
}
