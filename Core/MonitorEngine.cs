using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Principal;

namespace Watchtower;

internal record Frame(long At, long Started, string Host, bool Admin, Sample Sample, List<SocketRow> Sockets,
    List<AdapterRow> Adapters, List<NeighborRow> Neighbors, List<Health> Health, Stats Stats);

internal sealed class MonitorEngine : IDisposable
{
    readonly CancellationTokenSource shutdown = new();
    readonly SensorContext context;
    readonly ActivitySensor activity;
    readonly ConcurrentQueue<Finding> queue = new(), urgent = new(), critical = new();
    readonly long started = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    readonly bool admin;
    long omitted;
    volatile Settings config;
    volatile List<Health> protection = [new("Protection","off","Reading Windows security status…")];
    volatile List<Health> auditHealth = [new("Event channels","off","Connecting to Windows event channels…")];
    public volatile Frame? Current;
    public volatile string? Fault;
    public Settings Options => config;
    readonly CollectorSlot slot;
    public History History => slot.Current;
    public bool Companion => slot.Companion;
    public Intelligence Intel {get;private set;}
    public readonly PortWatch Ports;
    public readonly Advisories Catalog;
    internal readonly AuditPolicy Audit = new();
    internal readonly HardwareMonitor Hardware = new();
    internal readonly PortActivity Pulse = new();
    internal readonly InboundHeaders Headers = new();
    internal readonly IdsFeed Ids=new();
    readonly TaskCompletionSource promoted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public volatile List<PostureCheck> Posture=[];
    public long CheckedAt;
    public event Action<bool>? KeyboardRequested;
    public event Action<Entry>? Alarm;
    Task worker=Task.CompletedTask,audits=Task.CompletedTask,hardware=Task.CompletedTask,headers=Task.CompletedTask,ids=Task.CompletedTask;
    readonly SemaphoreSlim check = new(0,1);

    public MonitorEngine(string dir, Settings options, ActivitySensor activity)
    {
        this.activity=activity;
        config=options;
        context = new(Enqueue,dir) { Trusted=options.Trusted, Folders=options.Folders };
        using var identity=WindowsIdentity.GetCurrent();
        admin=new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        slot=new(dir);
        Intel=new(dir);
        Ports=new(dir);
        Catalog=new(dir);
    }
    public void Start()
    {
        var token=shutdown.Token;
        if(!Companion)StartCollection(false);
        audits=Task.Run(()=>AuditLoop(token));
        ids=Task.Run(()=>Ids.Run(context.DataDirectory,Pulse,token));
        headers=Task.Run(()=>Headers.Run(Pulse,token));
        hardware=Task.Run(()=>Hardware.Run(()=>config.Days,OnLiveFinding,token));
        worker=Task.Run(()=>Run(token));
        _=Task.Run(()=>CheckLoop(token));
    }
    long lastPortPopup;
    void OnLiveFinding(Finding finding,bool initial)
    {
        if(!Companion){Enqueue(finding);return;}
        // A companion has no journal writer. Its dashboard already shows the
        // startup reports. Only interrupt for new incidents after launch.
        if(initial || !config.Popups || (config.CriticalOnly && finding.Severity!="critical"))return;
        if(finding.Source=="Port activity"&&finding.Severity!="critical")
        {
            if(lastPortPopup!=0&&Environment.TickCount64-lastPortPopup<60000)return;
            lastPortPopup=Environment.TickCount64;
        }
        Alarm?.Invoke(new Entry(0,finding.At!.Value.ToUnixTimeMilliseconds(),finding.Source,
            finding.Severity,finding.Title,finding.Detail,null,null,null,false));
    }
    void StartCollection(bool handover)
    {
        if(handover)
        {
            try { config=Settings.Load(context.DataDirectory); }
            catch { Enqueue(new("System","notice","Preferences unavailable","Continuing with the last settings read successfully.")); }
            context.Trusted=config.Trusted;
            context.Folders=config.Folders;
            Intel=new(context.DataDirectory);
            Audit.Invalidate();
            promoted.TrySetResult();
        }
        KeyboardRequested?.Invoke(config.Keyboard);
        Enqueue(new("System","info",handover?"Monitoring handed over":"Monitoring started",
            admin?"Elevated Windows session.":"Standard Windows session. Check sensor health for access limits."));
    }
    public void RequireOwner()
    {
        if(Companion)throw new InvalidOperationException("The earlier release still owns recording. Make this change there or wait for handover.");
    }
    public void Apply(Settings next)
    {
        RequireOwner();
        next=next.Validate();
        next.Store(context.DataDirectory);
        context.Trusted=next.Trusted;
        context.Folders=next.Folders;
        activity.Configure(next.Keyboard);
        var old=config;
        config=next;
        if (old.Days>next.Days) History.Shorten(next.Days);
        if(old.Days!=next.Days) Hardware.Refresh();
        Enqueue(new("System","info","Monitoring preferences saved",
            $"Retention {next.Days} days · {next.Trusted.Length} trusted IPs · {next.Folders.Length} folders · transfers {(next.Transfers?"on":"off")} · keyboard activity {(next.Keyboard?"on":"off")}"));
    }
    public void Enqueue(Finding item)
    {
        if(Companion)return;
        var important=item.Severity is "high" or "critical";
        var dest=item.Severity=="critical"?critical:important ? urgent:queue;
        if (dest.Count >= (important ? 1000:4000)) { Interlocked.Increment(ref omitted); return; }
        dest.Enqueue(item);
    }
    public void RefreshProtection() { try { check.Release(); } catch(SemaphoreFullException){} }

    async Task CheckLoop(CancellationToken stop)
    {
        while(!stop.IsCancellationRequested)
        {
            try { protection=ProtectionSensor.Check(); }
            catch(Exception e) { protection=[new("Protection","error",e.GetBaseException().Message)]; }
            try
            {
                var results=PostureSensor.Check();
                foreach(var result in results.Where(x=>x.State is "attention" or "review"))
                {
                    var previous=Posture.FirstOrDefault(x=>x.Id==result.Id);
                    if(previous?.State=="ok" && result.Id!="restart")
                        Enqueue(new("System",result.State=="attention"?"high":"notice",
                            result.Title+" changed",result.Summary+" "+result.Action));
                }
                Posture=results;
            }
            catch { Posture=[new("unavailable","Security settings","unknown","Windows did not return security settings.","Local check failed.","Try again or check Windows Security.","security")]; }
            Interlocked.Exchange(ref CheckedAt,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            await check.WaitAsync(TimeSpan.FromMinutes(5),stop);
        }
    }
    async Task AuditLoop(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                bool observer=Companion;
                using var audit=new AuditSensor(context,Audit,observer);
                using var portFeed=new AuditStream(context,new AuditRules(context),"Port events","Security",
                    "Microsoft-Windows-Security-Auditing",[5152,5157,4625,4624]){Observer=true,Live=Pulse.Receive};
                while (!stop.IsCancellationRequested && observer==Companion)
                {
                    var next=audit.Poll();
                    var feed=portFeed.Poll();
                    Pulse.Feed=feed.State=="ok"?feed with {Detail="Listening for reported blocks and failed sign-ins. Audit settings determine what Windows supplies."}:feed;
                    next.Add(Pulse.Feed);
                    if(observer!=Companion)break;
                    auditHealth=next;
                    var delay=Task.Delay(5000,stop);
                    if(observer)await Task.WhenAny(delay,promoted.Task);
                    else await delay;
                }
            }
            catch (OperationCanceledException) when(stop.IsCancellationRequested) { return; }
            catch(Exception e)
            {
                auditHealth=[new("Windows events","error",e.GetBaseException().Message)];
                await Task.Delay(15000,stop);
            }
        }
    }
    async Task Run(CancellationToken stop)
    {
        using var network=new NetworkSensor();
        using var trace=new TransferSensor();
        using var timer=new PeriodicTimer(TimeSpan.FromSeconds(2));
        var last=Stopwatch.GetTimestamp();
        Stats stats=new(0,0,0,null,null);
        long due=0;
        var handoff=false;
        do
        {
            try
            {
                if(Companion)
                {
                    if(slot.TryPromote())
                    {
                        handoff=true;
                        StartCollection(true);
                    }
                    else if(Environment.TickCount64<due)continue;
                    due=Environment.TickCount64+3500;
                }
                NetworkSnapshot net;
                try { net=network.Poll(context); }
                catch(Exception e) { net=new(0,0,[],[],[],[new("Network","error",e.GetBaseException().Message)]); }
                var now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                double seconds=Math.Max(0.01,Stopwatch.GetElapsedTime(last).TotalSeconds);
                last=Stopwatch.GetTimestamp();
                Ports.Observe(net,Enqueue);
                try
                {
                    Pulse.Poll(net.Sockets,now,item=>OnLiveFinding(item,false),
                        net.Health.Any(h=>h.Name=="Connections"&&h.State=="ok"));
                }
                catch(Exception){net.Health.Add(new("Port activity","error","Could not group port activity. Retrying next sample."));}
                if(Companion)
                {
                    var (snapshot,write)=History.ObserveStats();
                    var stale=!write.HasValue || Math.Abs(now-write.Value)>15000;
                    List<Health> shared=[..net.Health,..protection,..auditHealth,Headers.Status,Ids.Status,Hardware.Current.Status,
                        new("Earlier recorder",stale?"error":"ok",stale?"History has stopped advancing. The earlier app still holds the recording lock.":"The earlier release is writing the shared history."),
                        new("Other sensors","info","The earlier release handles the journal, notifications, folders and optional sensors. Check its Sensor health for those sources.")];
                    var overview=new Sample(now,seconds,net.ReceivedBytes,net.SentBytes,net.Sockets.Count(x=>x.State=="Established"),
                        net.Sockets.Count(x=>x.Browser&&x.State=="Established"),null,null,null,net.ReceivedPackets,net.SentPackets);
                    Current=new(now,started,Environment.MachineName,admin,overview,net.Sockets,net.Adapters,net.Neighbors,shared,snapshot);
                    Fault=null;
                    continue;
                }
                var traceData=trace.Poll(config.Transfers);
                List<Health> health=[..net.Health,..auditHealth,..protection,Headers.Status,Ids.Status,Hardware.Current.Status,traceData.Health,activity.Status,Intel.Status()];
                Intel.Inspect(context,net.Sockets,traceData.Rows);
                bool capturing=traceData.Health.State=="ok" || traceData.Rows.Count>0;
                long rx=0,tx=0;
                foreach (var row in traceData.Rows)
                    if (NetworkSensor.IsBrowser(row.Process))
                    {
                        if (row.Direction=="inbound") rx+=row.Bytes;
                        else tx+=row.Bytes;
                    }
                var sample=new Sample(now,seconds,net.ReceivedBytes,net.SentBytes,
                    net.Sockets.Count(x=>x.State=="Established"),net.Sockets.Count(x=>x.Browser && x.State=="Established"),
                    capturing?rx:null,capturing?tx:null,activity.Drain(),net.ReceivedPackets,net.SentPackets);
                List<Finding> pending=[];
                while (pending.Count<300 && critical.TryDequeue(out var severeItem)) pending.Add(severeItem);
                while (pending.Count<300 && urgent.TryDequeue(out var urgentItem)) pending.Add(urgentItem);
                while (pending.Count<700 && queue.TryDequeue(out var normal)) pending.Add(normal);
                var dropped=Interlocked.Read(ref omitted);
                health.Add(new("Event queue",dropped==0?"ok":"limited",dropped==0?
                    "Network and audit records are buffered locally.":$"{dropped:N0} records omitted since launch. High priority events have a separate queue."));
                List<Entry> added;
                try
                {
                    // The first reading spans the old recorder's last sample.
                    // Never count those overlapping interface bytes twice.
                    var stored=handoff ? sample with { Rx=0,Tx=0,PacketsIn=null,PacketsOut=null,Seconds=0.01 } : sample;
                    handoff=false;
                    var batch=History.Append(stored,pending,traceData.Rows,config.Days);
                    stats=batch.Stats;
                    added=batch.Entries;
                    health.Add(new("Local history","ok","SQLite · 1 hour of detailed samples, then minute totals. Size limits can shorten history."));
                }
                catch(Exception e)
                {
                    health.Add(new("Local history","error","Write failed. Records may be missing. "+e.GetBaseException().Message));
                    Interlocked.Add(ref omitted,pending.Count+traceData.Rows.Count);
                    added=pending.Where(x=>x.Severity is "critical" or "high")
                        .Select(x=>new Entry(0,now,x.Source,x.Severity,x.Title,x.Detail,x.Ip,x.Process,x.Path,false)).ToList();
                }
                Current=new(now,started,Environment.MachineName,admin,sample,net.Sockets,net.Adapters,net.Neighbors,health,stats);
                Fault=null;
                var alert=added.Where(x=>x.Severity is "critical" or "high")
                    .OrderByDescending(x=>x.Severity=="critical").ThenByDescending(x=>x.At).FirstOrDefault();
                if (alert!=null && config.Popups && (!config.CriticalOnly||alert.Severity=="critical")) Alarm?.Invoke(alert);
            }
            catch(Exception e) { Fault=e.GetBaseException().Message; }
        } while (await timer.WaitForNextTickAsync(stop));
    }

    public void Dispose()
    {
        shutdown.Cancel();
        try { Task.WaitAll([worker,audits,hardware,headers,ids],TimeSpan.FromSeconds(6)); }
        catch(AggregateException e) when (e.InnerExceptions.All(x=>x is OperationCanceledException)) {}
        if (worker.IsCompleted) slot.Dispose();
    }
}
