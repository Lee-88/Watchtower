namespace Watchtower;

internal sealed record HardwareWindow(int Hours,long First,long Last,int Count,int[] Bins);
internal sealed record HardwareGroup(string Source,int Code,int? Disk,string? Volume,bool Severe,int Recent,HardwareWindow[] Windows)
{
    public string Target => Disk is int n ? $"Disk {n}" : Volume ?? (Code==129?"Storage controller":Source=="disk" || Source=="ntfs"?"Unknown drive":"Computer");
    public bool Storage => Source is "disk" or "ntfs" || Code==129;
}
internal sealed record HardwareSnapshot(long CheckedAt,long InventoryAt,List<DriveRow> Drives,List<HardwareGroup> Groups,
    bool Partial,bool Unavailable,bool InventoryFailed,int Days)
{
    public string? Warning
    {
        get
        {
            var urgent=Groups.FirstOrDefault(x=>x.Severe && x.Recent>0);
            if(urgent!=null)return urgent.Storage ?
                $"Storage error · {urgent.Target} · Save new work elsewhere and check your backup." :
                "Windows reported a serious hardware error. Save open work and review the event.";
            if(Groups.Any(x=>x.Recent>=3 && x.Storage))return "Repeated storage warnings. Check your backup and review Hardware health.";
            return null;
        }
    }
    internal Health Status => new("Hardware events",Unavailable?"error":CheckedAt==0?"off":Partial||InventoryFailed?"limited":"ok",
        Unavailable?"Windows System log unavailable. Retrying automatically.":CheckedAt==0?"Reading Windows reports…":
        "Reading the System log every 12 seconds. See Hardware health for problems."+
        (Partial?" Some older reports omitted.":"")+(InventoryFailed?" Device details unavailable.":""));

    internal string Report()
    {
        if(CheckedAt==0)throw new InvalidOperationException("No Windows reports available yet.");
        static string Stamp(long ms)=>DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz");
        var report=new System.Text.StringBuilder($"Watchtower hardware summary · up to {Days} days · checked {Stamp(CheckedAt)}");
        report.AppendLine().AppendLine("Windows events can repeat. Counts cannot establish file loss or the faulty component.");
        if(Unavailable)report.AppendLine("The latest check failed. These results may be stale.");
        if(Partial)report.AppendLine("Some reports omitted due to the collection limit.");
        report.AppendLine("Current disk numbers and letters can be reused. Device names are last reported by Windows.");
        if(InventoryFailed)report.AppendLine("Device list unavailable.");
        foreach(var d in Drives)
            report.AppendLine($"Disk {d.Number} {string.Join(", ",d.Letters)} · {d.Model} · {d.Connection} · {d.Bytes} bytes · {d.Status}");
        if(Groups.Count==0)report.AppendLine("No selected events in available records. No drive test was run.");
        foreach(var g in Groups)
        {
            var p=g.Windows[^1];
            report.AppendLine($"{g.Target} · {g.Source} {g.Code} · {p.Count} reports · {Stamp(p.First)} to {Stamp(p.Last)}");
        }
        return report.ToString();
    }
}

// Keep a bounded rolling window, independent of the journal writer. A noisy disk
// can produce thousands of failures for one operation. Never log one row per retry.
internal sealed class HardwareHistory
{
    const int Limit=32768;
    const long Hour=3600000;
    readonly List<HardwareRecord> rows=[];
    long omittedAt;
    public long Cursor {get;private set;}
    internal int Days {get;private set;}
    internal bool Reload(long newest,int days)=>newest<Cursor || days!=Days;
    internal void Add(HardwareBatch batch,long watermark,long now,int days)
    {
        days=Math.Clamp(days,1,7);
        if(Reload(watermark,days)){rows.Clear();omittedAt=Cursor=0;}
        Days=days;
        long floor=now-days*24*Hour;
        long next=Math.Max(Cursor,watermark);
        foreach(var r in batch.Records)
        {
            if(r.Id<=Cursor)continue;
            next=Math.Max(next,r.Id);
            if(r.At>=floor && r.At<=now+60000)rows.Add(r);
        }
        Cursor=next;
        rows.RemoveAll(x=>x.At<floor || x.At>now+60000);
        if(batch.Truncated) omittedAt=now;
        if(rows.Count>Limit)
        {
            rows.Sort((a,b)=>b.Id.CompareTo(a.Id));
            omittedAt=Math.Max(omittedAt,rows[Limit].At);
            rows.RemoveRange(Limit,rows.Count-Limit);
        }
    }
    static HardwareWindow Period(int hours,long now,List<HardwareRecord> events)
    {
        int[] bins=new int[hours==1?30:hours==24?24:hours/6];
        long span=hours*Hour;
        long first=long.MaxValue,last=0;
        int count=0;
        foreach(var row in events)
        {
            long offset=row.At-(now-span);
            if(offset<0 || offset>span)continue;
            bins[Math.Min(bins.Length-1,(int)(offset*bins.Length/span))]++;
            count++;
            first=Math.Min(first,row.At);
            last=Math.Max(last,row.At);
        }
        return new(hours,count==0?0:first,last,count,bins);
    }
    internal (List<HardwareGroup> Groups,bool Partial) Summary(long now)
    {
        const int maxGroups=192;
        int[] hours=Days>1?[1,24,24*Days]:[1,24];
        var groups=rows.Where(r=>r.At<=now && r.At>=now-Days*24*Hour)
            .GroupBy(x=>(x.Source,x.Code,x.Disk,x.Volume))
            .Select(group=>{
                var k=group.Key;
                var events=group.ToList();
                return new HardwareGroup(k.Source,k.Code,k.Disk,k.Volume,
                    k.Code is 7 or 55 or 140 or 154 or 18 or 20 or 46,
                    events.Count(x=>now-x.At<=15*60000),
                    hours.Select(h=>Period(h,now,events)).ToArray());
            }).OrderByDescending(x=>x.Severe && x.Recent>0).ThenByDescending(x=>x.Recent>=3 && x.Storage)
              .ThenByDescending(x=>x.Severe).ThenByDescending(x=>x.Windows[^1].Last).ToList();
        return (groups.Take(maxGroups).ToList(), groups.Count>maxGroups || (omittedAt!=0 && omittedAt>=now-Days*24*Hour));
    }
}

internal sealed class HardwareAlerts
{
    readonly Dictionary<string,long> seen=new();
    internal List<Finding> Update(HardwareSnapshot snapshot)
    {
        long now=snapshot.CheckedAt;
        foreach(var k in seen.Where(p=>now-p.Value>=3600000 || p.Value>now).Select(p=>p.Key).ToList())seen.Remove(k);
        List<Finding> result=[];
        foreach(var g in snapshot.Groups)
        {
            if(g.Recent==0 || (!g.Severe && (!g.Storage || g.Recent<3)))continue;
            var drive=snapshot.Drives.FirstOrDefault(d=>d.Number==g.Disk ||
                (g.Volume!=null && d.Letters.Contains(g.Volume)));
            string target=drive==null?g.Target:$"Disk {drive.Number}"+(drive.Letters.Length>0?" ("+string.Join(", ",drive.Letters)+")":"");
            string key=g.Storage?"storage-"+(drive?.Number.ToString()??g.Disk?.ToString()??g.Target):"hardware";
            bool quiet=!seen.ContainsKey(key) && (!g.Severe || !seen.ContainsKey("critical-"+key));
            bool escalate=g.Severe && !seen.ContainsKey("critical-"+key);
            long last=g.Windows[^1].Last;
            seen[key]=Math.Max(seen.GetValueOrDefault(key),last);
            if(g.Severe) seen["critical-"+key]=Math.Max(seen.GetValueOrDefault("critical-"+key),last);
            if(!quiet && !escalate)continue;
            string title=g.Severe?(g.Storage?"Storage failure reported":"Serious hardware error reported"):"Repeated storage warnings";
            string next=g.Storage?"Save new work on another physical drive. Verify a backup before troubleshooting.":"Save your work and seek hardware support.";
            result.Add(new("Hardware",g.Severe?"critical":"high",title,
                $"{target} · {g.Source} event {g.Code} · {g.Recent:N0} reports in 15 minutes. {next} Open Hardware health for details.",
                At:DateTimeOffset.FromUnixTimeMilliseconds(last),Key:$"hardware-{key}-{g.Severe}-{last}"));
        }
        return result;
    }
}

internal sealed class HardwareMonitor
{
    readonly HardwareHistory history=new();
    readonly HardwareAlerts alerts=new();
    readonly SemaphoreSlim wake=new(0,1);
    volatile HardwareSnapshot current=new(0,0,[],[],false,false,false,7);
    internal HardwareSnapshot Current
    {
        get
        {
            var s=current;
            long age=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()-s.CheckedAt;
            return s.CheckedAt>0 && (age>60000 || age< -60000) ? s with {Unavailable=true} : s;
        }
    }
    internal void Refresh(){try { wake.Release(); } catch(SemaphoreFullException){}}
    internal async Task Run(Func<int> days,Action<Finding,bool> publish,CancellationToken stop)
    {
        bool initial=true;
        long nextInventory=0;
        while(!stop.IsCancellationRequested)
        {
            var previous=Current;
            var drives=previous.Drives;
            long inventoryAt=previous.InventoryAt;
            bool failed=previous.InventoryFailed;
            if(Environment.TickCount64>=nextInventory)
            {
                try { drives=DriveInventory.Read(); inventoryAt=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(); failed=drives.Count==0; }
                catch { drives=[]; failed=true; inventoryAt=0; }
                nextInventory=Environment.TickCount64+(failed?60000:300000);
            }
            try
            {
                int keep=Math.Clamp(days(),1,7);
                // Mark the head BEFORE the read. Arrivals during the read are either
                // returned in this batch or remain beyond the cursor for next time.
                long head=HardwareEvents.LatestRecordId();
                long cursor=history.Reload(head,keep)?0:history.Cursor;
                HardwareBatch batch=cursor!=0 && cursor==head?new([],false):
                    HardwareEvents.Read(cursor,24*keep,cursor==0?32768:4096);
                long now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                history.Add(batch,head,now,keep);
                var (groups,partial)=history.Summary(now);
                var snapshot=new HardwareSnapshot(now,inventoryAt,drives,groups,partial,false,failed,keep);
                current=snapshot;
                if(!stop.IsCancellationRequested)
                    foreach(var finding in alerts.Update(snapshot))publish(finding,initial);
                initial=false;
            }
            catch
            {
                current=previous with { Unavailable=true,Drives=drives,InventoryAt=inventoryAt,InventoryFailed=failed };
            }
            if(await wake.WaitAsync(TimeSpan.FromSeconds(12),stop))nextInventory=0;
        }
    }
}
