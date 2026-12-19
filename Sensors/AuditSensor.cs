using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;

namespace Watchtower;

/// <summary>Independent channels keep reporting when the Security log requires more privileges.</summary>
public sealed class AuditSensor : IDisposable
{
    private readonly AuditFolders _folders;
    private readonly AuditStream[] _streams;
    private readonly AuditPolicy _policy;
    private readonly bool _observer;
    private readonly SensorContext _context;

    public AuditSensor(SensorContext context) : this(context,new AuditPolicy(),false) {}
    internal AuditSensor(SensorContext context, AuditPolicy policy, bool observer)
    {
        _policy = policy;
        _observer = observer;
        var rules = new AuditRules(context);
        _context = context;
        _folders = new(context);
        _streams =
        [
            new(context, rules, "Windows Security", "Security", null,
                [1101, 1102, 1104, 4624, 4625, 4698, 4702, 4732, 4778, 4779, 5140], [4663, 5145, 4719])
                { Observer = observer, PolicyChanged = policy.Invalidate },
            new(context, rules, "Remote sessions", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                "Microsoft-Windows-TerminalServices-LocalSessionManager", [21, 24, 25]) { Observer = observer },
            new(context, rules, "Defender log", "Microsoft-Windows-Windows Defender/Operational",
                "Microsoft-Windows-Windows Defender", [1116, 1117, 1118, 1119, 5000, 5001, 5013]),
            new(context, rules, "System log", "System", "Service Control Manager", [7045])
        ];
    }

    public List<Health> Poll()
    {
        List<Health> health = [];
        // The companion independently checks the two remote channels without
        // duplicating the recorder's folder watchers, history or notifications.
        for (int i=0; i<(_observer ? 2 : _streams.Length); i++) health.Add(_streams[i].Poll());
        _policy.Refresh();
        if (_observer) return health;
        health.Add(_policy.FileHealth(_streams[0].IsLive, _context.Folders.Length != 0));
        health.Add(_folders.Poll());
        return health;
    }

    public void Dispose()
    {
        foreach (var stream in _streams) stream.Dispose();
        _folders.Dispose();
    }
}

internal sealed class AuditStream(SensorContext context, AuditRules rules, string name,
    string channel, string? provider, int[] history, int[]? liveOnly = null) : IDisposable
{
    private EventLogWatcher? _watcher;
    private readonly object _gate = new();
    private readonly HashSet<string> _seen = [];
    private readonly Queue<string> _order = new();
    private long _retry;
    private string? _fault;
    private volatile string? _gap;
    private Health _health = new(name, "off", "Waiting for the first event log check.");
    internal bool Observer { get; init; }
    internal Action<EventRecord>? Live {get;init;}
    internal Action? PolicyChanged { get; init; }
    public bool IsLive => _watcher?.Enabled == true;

    private EventLogQuery Query(bool recent)
    {
        var ids = recent ? history : history.Concat(liveOnly ?? []);
        string selection = "(" + string.Join(" or ", ids.Select(id => $"EventID={id}")) + ")";
        if (provider != null) selection += $" and Provider[@Name='{provider}']";
        if (recent) selection += " and TimeCreated[timediff(@SystemTime) <= 21600000]";
        return new(channel, PathType.LogName, $"*[System[{selection}]]") { ReverseDirection = recent };
    }

    public Health Poll()
    {
        string? fault = Interlocked.Exchange(ref _fault, null);
        if (fault != null && _watcher != null)
        {
            PolicyChanged?.Invoke();
            Dispose();
            _gap = $"Subscription interrupted ({fault}). Some records may be missing.";
            if (!Observer) context.Report(new("System", "notice", $"{name} monitoring gap", _gap));
            _retry = Environment.TickCount64 + 5000;
            _health = new(name, "limited", _gap);
        }
        if (IsLive) return _gap == null ? _health : new(name, "limited", _gap);
        if (Environment.TickCount64 < _retry) return _health;
        _retry = Environment.TickCount64 + 60000;
        try
        {
            Dispose();
            using var config = new EventLogConfiguration(channel);
            if (!config.IsEnabled) return _health = new(name, "off", "Windows has disabled this event channel. Retrying in 1 minute.");
            // On some builds EventLogWatcher.Enabled can be true briefly even on access
            // denial, followed by an asynchronous invalid-handle error. Check the query
            // directly first, so this never appears to be a successful subscription.
            using (var probe = new EventLogReader(Query(false))) { }
            lock (_gate)
            {
                _gap = null;
                // Subscribe before backfill. The gate orders arrivals across this boundary and
                // record keys avoid double-counting a failure observed by both readers.
                _watcher = new EventLogWatcher(Query(false));
                _watcher.EventRecordWritten += Received;
                _watcher.Enabled = true;
                if (Observer) return _health = new(name, "ok",
                    "This window can listen to the log. The earlier version records events.");
                string detail = channel == "Security"
                    ? "Listening for sign-ins, share activity, tasks and group changes reported by Windows."
                    : "Live · events since launch and recent history.";
                try
                {
                    if (ReadRecent()) detail += " History capped at 128 records in 6 hours.";
                }
                catch (Exception ex)
                {
                    _gap = "Live · recent history unavailable (" + ex.GetType().Name + ").";
                }
                return _health = _gap == null ? new(name, "ok", detail) : new(name, "limited", _gap);
            }
        }
        catch (Exception ex)
        {
            Dispose();
            string detail = ex is UnauthorizedAccessException or System.Security.SecurityException
                ? "Access denied. Windows requires permission to read this log."
                : AuditRules.Clean(ex.Message, 180);
            return _health = new(name, "limited", detail + " Retrying in 1 minute.");
        }
    }

    private bool ReadRecent()
    {
        using var reader = new EventLogReader(Query(true));
        var records = new Stack<EventRecord>();
        try
        {
            while (records.Count < 128 && reader.ReadEvent() is { } record)
                records.Push(record);
            var capped = records.Count == 128;
            while (records.TryPop(out var entry))
            {
                using (entry)
                {
                    try { Handle(entry); }
                    catch (Exception ex)
                    {
                        _gap = $"Live · a historical record could not be decoded ({ex.GetType().Name}).";
                    }
                }
            }
            return capped;
        }
        finally
        {
            foreach (var entry in records) entry.Dispose();
        }
    }

    private void Received(object? sender, EventRecordWrittenEventArgs args)
    {
        try
        {
            using var record = args.EventRecord;
            if (args.EventException != null || record == null)
            {
                _fault = args.EventException?.GetType().Name ?? "missing record";
                return;
            }
            if (record.Id is 4719 or 1102) PolicyChanged?.Invoke();
            Live?.Invoke(record);
            if (Observer) return;
            lock (_gate) Handle(record);
        }
        catch (Exception ex)
        {
            _gap = $"Live · a record could not be decoded ({ex.GetType().Name}).";
        }
    }

    private void Handle(EventRecord record)
    {
        if (channel == "Security" && record.ProviderName is not
            ("Microsoft-Windows-Security-Auditing" or "Microsoft-Windows-Eventlog")) return;
        var time = record.TimeCreated is DateTime stamp ? new DateTimeOffset(stamp).ToUniversalTime() : DateTimeOffset.UtcNow;
        string key = $"win/{name}/{record.RecordId}/{time.UtcTicks}";
        if (!_seen.Add(key)) return;
        _order.Enqueue(key);
        if (_order.Count > 256) _seen.Remove(_order.Dequeue());
        bool failed = ((record.Keywords ?? 0) & (long)StandardEventKeywords.AuditFailure) != 0;
        var finding = rules.Decode(record.Id, record.ToXml(), time, key, failed);
        if (finding != null) context.Report(finding);
    }

    public void Dispose()
    {
        if (_watcher is not { } watcher) return;
        _watcher = null;
        watcher.EventRecordWritten -= Received;
        watcher.Dispose();
    }
}

/// <summary>Read the system policy, without attempting to enable auditing or inspect privileged SACLs.</summary>
internal sealed class AuditPolicy
{
    [StructLayout(LayoutKind.Sequential)]
    private struct PolicyInfo
    {
        public Guid Subcategory;
        public uint Flags;
        public Guid Category;
    }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool AuditQuerySystemPolicy(in Guid category, uint count, out IntPtr policy);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern void AuditFree(IntPtr buffer);

    private readonly object _gate = new();
    private long _retry, _revision, _snapshotUntil;
    private PolicyReading _direct = PolicyReading.Pending;
    private PolicyReading? _snapshot;
    internal long Revision { get { lock(_gate) return _revision; } }
    internal PolicyReading Current
    {
        get
        {
            lock(_gate)
            {
                if (_snapshot != null && Environment.TickCount64 >= _snapshotUntil) _snapshot = null;
                return _snapshot ?? _direct;
            }
        }
    }

    internal void Invalidate()
    {
        lock(_gate)
        {
            _revision++;
            _retry=0;
            _snapshot=null;
            _direct=PolicyReading.Pending;
        }
    }

    internal bool AcceptSnapshot(uint[] flags, long revision, long now)
    {
        lock(_gate)
        {
            if (revision != _revision || flags.Length != 4 || flags.Any(f=>f>3)) return false;
            _snapshot = new("snapshot",now,flags[0],flags[1],flags[2],flags[3]);
            _snapshotUntil=Environment.TickCount64+900000;
            return true;
        }
    }

    public void Refresh(bool force=false)
    {
        lock(_gate)
        {
            if (!force && Environment.TickCount64 < _retry) return;
            _retry = Environment.TickCount64 + 60000;
            string source="direct";
            var logon=Read("0cce9215-69ae-11d9-bed3-505054503030",ref source);
            var share=Read("0cce9224-69ae-11d9-bed3-505054503030",ref source);
            var detailed=Read("0cce9244-69ae-11d9-bed3-505054503030",ref source);
            var file=Read("0cce921d-69ae-11d9-bed3-505054503030",ref source);
            _direct=new(source,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),logon,share,detailed,file);
            if (source=="direct") _snapshot=null;
        }
    }

    internal static string Describe(uint? policy) => (policy & 3) switch
    {
        3 => "success + failure",
        2 => "failure only",
        1 => "success only",
        0 => "off",
        _ => "unverified"
    };

    public Health FileHealth(bool securityReadable, bool selected)
    {
        const string name = "File access audit";
        if (!selected) return new(name, "off", "No folders selected.");
        if (!securityReadable)
            return new(name, "off", "Security log unavailable. File reads and audited share access cannot be observed.");
        var file=Current.File;
        if (file == null)
            return new(name, "info", "Listening for event 4663. Test a read in a selected folder to check what Windows records.");
        return (file & 1) == 0
            ? new(name, "limited", "Successful File System auditing is off. File reads may be missing.")
            : new(name, "info", "File System auditing is enabled. Each folder still needs a matching audit entry. Test a read and check for event 4663.");
    }

    private static uint? Read(string guid, ref string source)
    {
        var category = Guid.Parse(guid);
        if (!AuditQuerySystemPolicy(in category, 1, out var buffer))
        {
            if (source!="error") source=Marshal.GetLastWin32Error() is 5 or 1314 ? "restricted" : "error";
            return null;
        }
        if (buffer==IntPtr.Zero) { source="error";return null; }
        try
        {
            var policy = Marshal.PtrToStructure<PolicyInfo>(buffer);
            if (policy.Subcategory==category && policy.Flags is >=1 and <=4) return policy.Flags & 3u;
            source="error";
            return null;
        }
        finally { AuditFree(buffer); }
    }
}

internal sealed record PolicyReading(string Source,long CheckedAt,uint? Logon,uint? Share,uint? DetailedShare,uint? File)
{
    internal static readonly PolicyReading Pending=new("pending",0,null,null,null,null);
    // A failed permission check is not evidence that Windows stopped sending events.
    public string? RemoteGap => Logon is not null and not 3 ? "Windows is not auditing both successful and failed sign-ins." :
        Share is not null and not 3 ? "Windows is not auditing both successful and failed share access." :
        DetailedShare is 0 or 1 ? "Windows is not auditing failed access checks on individual shared files." : null;
}
