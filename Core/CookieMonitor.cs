using System.Text.Json;

namespace Watchtower;
internal sealed partial class CookieMonitor : IDisposable
{
    sealed class Source(string label)
    {
        public string Label=label,State="Waiting",Reason="";
        public CookieBridge.Link? Link;
        public Dictionary<string,CookieMeta> Rows=[];
        public long Checked;
        public (long,long,long,long) Stamp;
        public bool Ready;
    }
    internal sealed record Mark(long At,bool Present,bool Watch,long First,long Returned);
    internal sealed record Change(long At,string Kind,string Domain,string Name,string Source,string Label,bool Watch);
    readonly Dictionary<string,Source> sources=[];
    readonly List<Change> events=[];
    readonly List<Change> notices=[];
    internal bool Attention {get{lock(gate)return notices.Count!=0;}}
    public void Acknowledge(long through){lock(gate){notices.RemoveAll(x=>x.At<=through);revision++;}}
    void Notice(Change item){
        notices.Insert(0,item);
        if(notices.Count>50)notices.RemoveAt(50);
    }
    readonly object gate=new();
    readonly string dir;
    readonly bool test;
    Dictionary<string,Mark> seen=[];
    CookieRules rules=new();
    long catalog,revision=1,lastSave,lastDiscovery;
    bool dirty,saveError,discoveryError;
    string[] browsers=[];
    List<CookieStore> stores=[];
    CancellationTokenSource? server;
    readonly CancellationTokenSource stop=new();
    readonly SemaphoreSlim scanning=new(1);
    static long Now=>DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    string FileName=>Path.Combine(dir,"cookie-watch-v4.json");
    string Catalog=>Path.Combine(dir,"cookie-catalog.json");
    static string Prefix(string source)=>CookieDisk.Hash(source)[..24];
    static string Id(string source,string key)=>Prefix(source)+CookieDisk.Hash(key)[..40];
    public CookieMonitor(string directory,bool verify)
    {
        dir=directory;test=verify;
        if(test)return;
        try{
            var previous=Path.Combine(dir,"cookie-watch-v3.json");
            if(!File.Exists(previous))previous=Path.Combine(dir,"cookie-watch-v2.json");
            if(!File.Exists(previous))previous=Path.Combine(dir,"cookie-watch.json");
            if(!File.Exists(FileName) && File.Exists(previous))LocalFile.Write(FileName,LocalFile.Read(previous,16_000_000));
            if(File.Exists(FileName))seen=JsonSerializer.Deserialize<Dictionary<string,Mark>>(LocalFile.Read(FileName,16_000_000))!
                .Where(x=>x.Key.Length==64 && x.Value.At>Now-30L*86400000).ToDictionary();
        }catch(Exception){saveError=true;}
        try{if(CookieBridge.Enabled(dir))StartServer();}catch(Exception){discoveryError=true;}
        _=Task.Run(async()=>{
            try{if(File.Exists(Catalog)){
                var loaded=CookieRules.Parse(LocalFile.Read(Catalog,6_000_000));
                lock(gate){rules=loaded;catalog=new DateTimeOffset(File.GetLastWriteTimeUtc(Catalog)).ToUnixTimeMilliseconds();revision++;}
            }}catch(Exception){lock(gate)catalog=-1;}
            while(!stop.IsCancellationRequested){
                try{await Scan(false);await Task.Delay(5000,stop.Token);}
                catch(OperationCanceledException){break;}
                catch(Exception){lock(gate)discoveryError=true;await Task.Delay(5000);}
            }
        });
    }
    void StartServer(){
        var token=new CancellationTokenSource();server=token;
        _=Task.Run(()=>CookieBridge.Serve(this,token.Token));
    }
    public void Configure(bool enable){
        if(test)return;
        CookieBridge.Configure(dir,enable);
        lock(gate){
            server?.Cancel();server=null;
            if(enable)StartServer();
            revision++;
        }
    }
    internal async Task<string> RefreshCatalog()
    {
        var update=await CookieRules.Download();
        lock(gate){
            LocalFile.Write(Catalog,update.Json);
            rules=update.Rules;catalog=Now;revision++;
            return $"{rules.Count:N0} domain rules loaded. Classification refreshed.";
        }
    }
    void Record(string source,Source s,CookieMeta row,bool present,bool baseline,bool changed=false)
    {
        var id=Id(source,row.Key);
        long now=Now;
        seen.TryGetValue(id,out var prev);
        bool returning=present && prev is {Present:false};
        bool watch=prev?.Watch??false;
        string kind=present?(returning?"Returned":changed?"Changed":"New"):"Gone";
        if((prev!=null && (prev.Present!=present || changed)) || (!baseline && prev==null && present)){
            var change=new Change(now,kind,row.Domain,row.Name,source,s.Label,watch);
            events.Insert(0,change);
            if(watch || returning || (!present && CookieRules.IsChoice(row.Name)))Notice(change);
            if(events.Count>500)events.RemoveAt(500);
        }
        seen[id]=new(now,present,watch,prev?.First??now,returning?now:prev?.Returned??0);
        dirty=true;
    }
    internal void Replace(string id,string label,CookieMeta[] rows,CookieBridge.Link? link=null)
    {
        var map=rows.ToDictionary(x=>x.Key);
        lock(gate){
            if(!sources.TryGetValue(id,out var s))sources[id]=s=new(label);
            if(!s.Ready && s.Rows.Count==0){
                var prefix=Prefix(id);
                var active=map.Keys.Select(k=>Id(id,k)).ToHashSet();
                foreach(var (key,mark) in seen.Where(x=>x.Value.Present && x.Key.StartsWith(prefix,StringComparison.Ordinal) && !active.Contains(x.Key)).ToArray()){
                    seen[key]=mark with {Present=false,At=Now};dirty=true;
                    if(mark.Watch)Notice(new(Now,"Gone","Watched record","Absent since last session",id,label,true));
                }
            }
            foreach(var (key,row) in s.Rows)if(!map.ContainsKey(key))Record(id,s,row,false,false);
            foreach(var row in rows){
                bool existed=s.Rows.TryGetValue(row.Key,out var prev);
                if(!existed || prev!=row || !s.Ready || Now-(seen.GetValueOrDefault(Id(id,row.Key))?.At??0)>86400000)Record(id,s,row,true,!s.Ready,existed && prev!=row);
            }
            s.Reason="";s.Checked=Now;s.Link=link;s.Ready=true;s.Rows=map;s.State=link==null?"Disk":"Live";revision++;
        }
    }
    internal void Receive(CookieBridge.Link link,CookieBridge.Packet p)
    {
        if(!Guid.TryParseExact(p.Profile,"D",out _)||p.Browser is not ("Firefox" or "Chromium" or "Edge" or "Opera" or "Brave"))throw new InvalidDataException();
        var id="live-"+p.Profile;
        static bool Valid(CookieMeta row)=>row.Key.Length==64 && row.Domain.Length is >0 and <=256 && row.Name.Length<=4096 && row.Partition.Length<=2048 && row.SameSite.Length<=16;
        lock(gate){
            if(p.Rows!=null){
                if(p.Rows.Length>20000||!p.Rows.All(Valid))throw new InvalidDataException();
                Replace(id,p.Browser+" · "+p.Profile[..6],p.Rows,link);return;
            }
            if(!sources.TryGetValue(id,out var s)||s.Link!=link||p.Change is not {} row||!Valid(row))throw new InvalidDataException();
            bool existed=s.Rows.ContainsKey(row.Key);
            if(p.Removed){if(!s.Rows.Remove(row.Key))return;}
            else {if(!existed&&s.Rows.Count>=20000)throw new InvalidDataException();s.Rows[row.Key]=row;}
            Record(id,s,row,!p.Removed,false,existed&&!p.Removed);
            s.Checked=Now;revision++;
        }
    }
    internal void Drop(CookieBridge.Link link){
        lock(gate)foreach(var s in sources.Values.Where(x=>x.Link==link)){
            s.Link=null;s.Ready=false;s.State="Disconnected";s.Reason="The add-on connection ended. Open the browser and click the Watchtower add-on, or select a saved profile.";revision++;
        }
    }
    static (long,long) Stat(string name){
        var f=new FileInfo(name);return f.Exists?(f.LastWriteTimeUtc.Ticks,f.Length):(0,0);
    }
    public async Task Scan(bool force)
    {
        if(test)return;
        await scanning.WaitAsync();
        try{
            if(force||Now-lastDiscovery>=60000){
                var inventory=CookieDisk.Discover();
                lock(gate)stores=inventory.Stores;
                lastDiscovery=Now;
                lock(gate){
                    browsers=inventory.Browsers;discoveryError=false;
                    var active=stores.Select(x=>CookieDisk.Hash(x.File)).ToHashSet();
                    foreach(var key in sources.Keys.Where(k=>!k.StartsWith("live-")&&!active.Contains(k)).ToArray())sources.Remove(key);
                    revision++;
                }
            }
            foreach(var store in stores){
                if(stop.IsCancellationRequested)return;
                var id=CookieDisk.Hash(store.File);
                Source s;
                lock(gate){if(!sources.TryGetValue(id,out s!))sources[id]=s=new(store.Label);}
                try{
                    var a=Stat(store.File);var b=Stat(store.File+"-wal");var stamp=(a.Item1,a.Item2,b.Item1,b.Item2);
                    if(!force && Now-s.Checked < (s.Ready?120000:15000) && (!s.Ready||stamp==s.Stamp))continue;
                    var rows=CookieDisk.Read(store);
                    Replace(id,store.Label,rows);s.Stamp=stamp;
                }catch(Exception ex){
                    lock(gate){
                        s.Checked=Now;s.Ready=false;(s.State,s.Reason)=ExplainUnavailable(store,ex);revision++;
                    }
                }
            }
            lock(gate)if(Now-lastSave>=60000)Save();
        }finally{scanning.Release();}
    }
    void Save()
    {
        if(test)return;
        long now=Now;
        try {
            if(now-lastSave>0){
                events.RemoveAll(e=>now-e.At>30L*86400000);
                notices.RemoveAll(e=>now-e.At>30L*86400000);
                foreach(var id in seen.Where(p=>now-p.Value.At>30L*86400000).Select(p=>p.Key).ToArray()){seen.Remove(id);dirty=true;}
                if(seen.Count>60000){seen=seen.OrderByDescending(p=>p.Value.Watch).ThenByDescending(p=>p.Value.At).Take(60000).ToDictionary();dirty=true;}
            }
            lastSave=now;
            if(dirty){LocalFile.Write(FileName,JsonSerializer.Serialize(seen));dirty=false;saveError=false;}
        }catch(Exception){saveError=true;}
    }
    internal void Watch(string id,string key,string? disk=null,string? paired=null){
        lock(gate){
            var hash=Id(id,key);
            if(!sources.TryGetValue(id,out var s)||!s.Rows.ContainsKey(key)||!seen.TryGetValue(hash,out var m))throw new InvalidOperationException("Cookie changed. Refresh the view.");
            if(disk!=null && paired!=null && sources.TryGetValue(disk,out var saved) && saved.Rows.TryGetValue(paired,out var other)
               && s.Link!=null && (other.LiveKey==key||other.Alternate==key) && seen.TryGetValue(Id(disk,paired),out var prior)){
                bool next=!(prior.Watch||m.Watch);
                seen[Id(disk,paired)]=prior with{Watch=next,At=Now};
                seen[hash]=m with{Watch=next,At=Now};
            }else seen[hash]=m with{Watch=!m.Watch,At=Now};
            dirty=true;revision++;Save();
        }
    }
    internal record Candidate(string Store,string Key,string Label,long Expires);
    internal Candidate[] Candidates(string id,string key){
        lock(gate){
            if(!sources.TryGetValue(id,out var disk)||id.StartsWith("live-")||!disk.Rows.TryGetValue(key,out var row))return [];
            string family=disk.Label.Split(' ')[0] switch{
                "Chrome" or "Chromium"=>"Chromium","Brave"=>"Brave","Firefox"=>"Firefox","Edge"=>"Edge",_=>""};
            var matches=new List<Candidate>();
            foreach(var (store,s) in sources){
                if(s.Link==null || !s.Ready || !s.Label.StartsWith(family+" · ",StringComparison.Ordinal))continue;
                foreach(var liveKey in new[]{row.LiveKey,row.Alternate}){
                    if(liveKey!=null && s.Rows.TryGetValue(liveKey,out var live) && live.Domain==row.Domain && live.Name==row.Name)
                        matches.Add(new(store,liveKey,s.Label,live.Expires));
                }
            }
            return matches.ToArray();
        }
    }
    internal (CookieBridge.Link Link,CookieMeta Row,string Label) Target(string id,string key){
        lock(gate){
            if(!sources.TryGetValue(id,out var s)||s.Link==null||!s.Rows.TryGetValue(key,out var c))throw new InvalidOperationException("Select a connected live profile first.");
            return (s.Link,c,s.Label);
        }
    }
    internal sealed record DisplayRow(CookieMeta Meta,string Token,CookieRating Rating,bool Watch,long First,long Returned,string Store,string Label,bool Live,string? SavedKey,string? SavedRevision,string? SavedLabel);
    public object Snapshot(string id,long version){
        lock(gate){
            if(version==revision && (sources.ContainsKey(id)||sources.Count==0))return new{unchanged=true};
            var ff=sources.Where(x=>x.Value.Ready && x.Value.Label.StartsWith("Firefox · ",StringComparison.Ordinal)).ToArray();
            var disk=ff.Where(x=>x.Value.Link==null).ToArray();
            var live=ff.Where(x=>x.Value.Link!=null).ToArray();
            string? primary=null,overlay=null;
            var pairs=new Dictionary<string,CookieMeta>();
            if(disk.Length==1 && live.Length==1){
                var observed=live[0].Value.Rows;
                foreach(var row in disk[0].Value.Rows.Values){
                    if((row.LiveKey!=null && observed.TryGetValue(row.LiveKey,out var other) ||
                        row.Alternate!=null && observed.TryGetValue(row.Alternate,out other)) &&
                        row.Domain==other.Domain && row.Name==other.Name && row.Secure==other.Secure &&
                        row.HttpOnly==other.HttpOnly && Math.Abs((double)row.Expires-other.Expires)<1000)
                        pairs.TryAdd(other.Key,row);
                }
                // Only combine strongly overlapping inventories. Never infer a removal target by site alone.
                if(pairs.Count>=3 && pairs.Count*2>=Math.Min(observed.Count,disk[0].Value.Rows.Count)){
                    primary=disk[0].Key;overlay=live[0].Key;
                    if(id==overlay || id=="")id=primary;
                }
            }
            if(!sources.TryGetValue(id,out var s)){
                id=sources.OrderByDescending(p=>p.Value.Link!=null).ThenByDescending(p=>p.Value.Ready).ThenByDescending(p=>p.Value.Rows.Count).FirstOrDefault().Key??"";
                if(id==overlay)id=primary!;
                s=sources.GetValueOrDefault(id);
            }
            var now=Now;
            var missing=seen.Count(p=>p.Value.Watch&&!p.Value.Present);
            var rows=new List<DisplayRow>();
            bool combined=primary!=null && id==primary;
            void Add(string store,CookieMeta c,CookieMeta? onDisk=null){
                var src=sources[store];
                var m=seen.GetValueOrDefault(Id(store,c.Key));
                var saved=onDisk==null?null:seen.GetValueOrDefault(Id(id,onDisk.Key));
                rows.Add(new(onDisk==null?c:c with{Created=onDisk.Created},BatchToken(c),rules.Rate(c,now),m?.Watch==true||saved?.Watch==true,
                    Math.Min(m?.First??now,saved?.First??now),Math.Max(m?.Returned??0,saved?.Returned??0),
                    store,src.Label,src.Link!=null,onDisk?.Key,onDisk?.Revision,onDisk==null?null:s!.Label));
            }
            if(combined){
                var unique=pairs.Values.Select(x=>x.Key).ToHashSet();
                foreach(var row in s!.Rows.Values)if(!unique.Contains(row.Key))Add(id,row);
                foreach(var row in sources[overlay!].Rows.Values)Add(overlay!,row,pairs.GetValueOrDefault(row.Key));
            }else if(s?.Ready==true)foreach(var row in s.Rows.Values)Add(id,row);
            return new {id,revision,missing,browsers,discoveryError,saveError,catalog,count=rules.Count,bridge=server!=null,
                combined,overlay=combined?overlay:null,
                stores=sources.Where(x=>x.Key!=overlay).Select(x=>new{id=x.Key,label=x.Value.Label,reason=x.Value.Reason,
                    state=x.Key==primary?"Combined":x.Value.State=="Disk"?"Saved":x.Value.State,
                    at=x.Value.Checked,count=x.Value.Rows.Count+(x.Key==primary?sources[overlay!].Rows.Count-pairs.Count:0),
                    ready=x.Value.Ready}).ToArray(),
                rows,events=events.ToArray(),notices=notices.ToArray()};
        }
    }
    internal Change[] Changes=>events.ToArray();
    public void Dispose(){stop.Cancel();server?.Cancel();lock(gate)Save();}
}
