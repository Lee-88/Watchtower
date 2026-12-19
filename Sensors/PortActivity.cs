namespace Watchtower;

internal record PortHit(long At,string Peer,int Port,string Transport,string Kind,string App,bool Established=false);
internal record PortSignal(long At,string Peer,string Title,string Detail,string Severity,int[] Ports);
internal record ServiceActivity(int Port,string Transport,int Active,int Arrivals,int Inbound,int Outbound,int Unknown,int Blocks,long Last,string[] Apps,string[] Peers,int[] Trend);
internal record PeerActivity(string Peer,int Packets,int Blocks,int Connections,int Failures,int Logons,int Distinct,int[] Ports,long First,long Last,bool Public);
internal record PortPulse(long At,long Started,ServiceActivity[] Services,PortSignal[] Signals,int[] Inbound,int[] Outbound,int[] Unknown,int[] Blocks,int Active,int Failures,long Dropped,long LastBlock,int Hidden,int[] Arrivals,PeerActivity[] Sources);

// Live observations only. Never send packets or assume a service from a payload.
internal sealed class PortActivity
{
    internal volatile Health Feed=new("Port events","off","Waiting for Windows Security…");
    readonly Queue<PortHit> events=new();
    readonly Queue<PortSignal> signals=new();
    readonly Dictionary<(string,string),Window> peers=new();
    sealed class Window
    {
        internal long Last,Quiet,Scan,CriticalUntil;
        internal readonly Dictionary<int,long> Ports=new();
        internal readonly Queue<long> Repeats=new();
    }
    internal volatile PortPulse? Current;
    long started,dropped,lastBlock;
    readonly Dictionary<(string,int),long> signatureQuiet=new();
    bool ready;
    internal volatile HashSet<IPAddress> Local=[];
    HashSet<(string,int,string,int,int)> previous=[],established=[];
    readonly System.Collections.Concurrent.ConcurrentQueue<PortHit> pending=new();
    int buffered;
    internal static PortHit? Decode(int id,Func<string,string?> field,long at)
    {
        string? value=field(id is 4625 or 4624?"IpAddress":"SourceAddress");
        if(!IPAddress.TryParse(value,out var ip))return null;
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        if(IPAddress.IsLoopback(ip)||ip.Equals(IPAddress.Any)||ip.Equals(IPAddress.IPv6Any)||ip.IsIPv6Multicast)return null;
        string peer=AddressPolicy.Normalize(ip);
        if(id is 4625 or 4624)return field("LogonType") is "3" or "8" or "10"?new(at,peer,0,"",id==4625?"failure":"logon",""):null;
        if(id is not (5152 or 5157) || field("Direction") is not ("%%14592" or "Inbound") ||
           !int.TryParse(field("DestPort"),out int port)||port is <1 or >65535)return null;
        var proto=field("Protocol") switch {"6"=>"TCP","17"=>"UDP",_=>null};
        return proto==null?null:new(at,peer,port,proto,"blocked","");
    }
    internal void Receive(System.Diagnostics.Eventing.Reader.EventRecord record)
    {
        if(record.ProviderName!="Microsoft-Windows-Security-Auditing")return;
        if(Volatile.Read(ref buffered)>=4096){Interlocked.Increment(ref dropped);return;}
        // Select named fields only, with no credential, account or command line data.
        string[] fields=record.Id is 4624 or 4625?["LogonType","IpAddress"]:["SourceAddress","Direction","DestPort","Protocol"];
        using var selector=new System.Diagnostics.Eventing.Reader.EventLogPropertySelector(fields.Select(n=>$"Event/EventData/Data[@Name='{n}']"));
        var data=((System.Diagnostics.Eventing.Reader.EventLogRecord)record).GetPropertyValues(selector);
        var hit=Decode(record.Id,n=>data[Array.IndexOf(fields,n)]?.ToString(),new DateTimeOffset(record.TimeCreated??DateTime.Now).ToUnixTimeMilliseconds());
        if(hit!=null)Queue(hit);
    }
    internal void Queue(PortHit hit)
    {
        if(Interlocked.Increment(ref buffered)>4096){Interlocked.Decrement(ref buffered);Interlocked.Increment(ref dropped);return;}
        pending.Enqueue(hit);
    }
    void Track(PortHit hit,long now,Action<Finding> publish)
    {
        if(hit.At<now-900000||hit.At>now+5000)return;
        if(IPAddress.TryParse(hit.Peer,out var source)&&Local.Contains(InboundHeaders.Plain(source)))return;
        if(hit.Kind=="signature")
        {
            var target=(hit.Peer,hit.Port);
            if(signatureQuiet.GetValueOrDefault(target)>now)return;
            if(signatureQuiet.Count>=512){Interlocked.Increment(ref dropped);return;}
            signatureQuiet[target]=now+60000;
            const string idsTitle="Inbound IDS signature match";
            string idsReason=$"Suricata reported {hit.App} targeting {hit.Transport} port {hit.Port}. Check the original alert and related sign-ins. A match does not confirm exploitation.";
            if(signals.Count==48)signals.Dequeue();
            signals.Enqueue(new(hit.At,hit.Peer,idsTitle,idsReason,"high",[hit.Port]));
            publish(new("Port activity","high",idsTitle,hit.Peer+" · "+idsReason,hit.Peer,At:DateTimeOffset.FromUnixTimeMilliseconds(hit.At),Key:$"ids/{target}/{now/60000}"));
            return;
        }
        if(events.Count>=16384){events.Dequeue();Interlocked.Increment(ref dropped);}
        events.Enqueue(hit);
        if(hit.Kind=="blocked")lastBlock=hit.At;
        if(hit.Kind is "unknown" or "outbound" or "accepted")return;
        bool login=hit.Kind=="failure";
        var key=(hit.Peer,login?"login":"in");
        if(hit.Kind=="logon")
        {
            if(!peers.TryGetValue(key,out var prior)||prior.Scan==0||hit.At<prior.Scan||hit.At-prior.Scan>300000||now<prior.CriticalUntil)return;
            prior.CriticalUntil=now+300000;
            const string heading="Remote sign-in after a port sweep";
            const string info="Windows recorded a successful network or remote sign-in from this address within five minutes of a sweep. Check Remote access now. Shared addresses and routine file sharing can explain this.";
            if(signals.Count==48)signals.Dequeue();
            signals.Enqueue(new(hit.At,hit.Peer,heading,info,"critical",[]));
            publish(new("Port activity","critical",heading,hit.Peer+" · "+info,hit.Peer,At:DateTimeOffset.FromUnixTimeMilliseconds(hit.At),Key:$"arrival-login/{hit.Peer}/{now/300000}"));
            return;
        }
        if(!peers.TryGetValue(key,out var w))
        {
            if(peers.Count>=2048){Interlocked.Increment(ref dropped);return;}
            peers[key]=w=new();
        }
        w.Last=now;
        if(now<w.Quiet)return;
        long cutoff=now-(login?120000:60000);
        if(!login)
        {
            foreach(var p in w.Ports.Where(x=>x.Value<now-900000).Select(x=>x.Key).ToArray())w.Ports.Remove(p);
            w.Ports[hit.Port]=Math.Max(w.Ports.GetValueOrDefault(hit.Port),hit.At);
        }
        while(w.Repeats.TryPeek(out var time)&&time<cutoff)w.Repeats.Dequeue();
        if(hit.At>=cutoff&&(login||hit.Kind=="blocked"&&hit.Port is 21 or 22 or 23 or 445 or 3389 or 5985 or 5986))w.Repeats.Enqueue(hit.At);
        bool fast=w.Ports.Values.Count(t=>t>=cutoff)>=6;
        bool sweep=fast||w.Ports.Count>=12;
        if(!sweep && w.Repeats.Count<(login?5:20))return;
        var ports=w.Ports.Where(x=>!fast||x.Value>=cutoff).Select(x=>x.Key).Order().ToArray();
        if(sweep)w.Scan=hit.At;
        string title=login?"Repeated remote sign-in failures":sweep?(fast?"Possible inbound port scan":"Gradual inbound port sweep"):"Repeated blocks on access services";
        string reason=login?"5 failed network or remote sign-ins in two minutes. Check stored credentials and Remote access.":sweep?
            $"{ports.Length} different local ports in {(fast?"one minute":"15 minutes")}. Check for expected discovery, administration or sync software.":
            "20 blocks on file sharing or remote access ports in one minute. Retries may repeat.";
        var signal=new PortSignal(hit.At,hit.Peer,title,reason,"high",ports);
        if(signals.Count==48)signals.Dequeue();
        signals.Enqueue(signal);
        // AuditRules already publishes failed sign-ins to the recorder.
        if(!login)publish(new("Port activity","high",title,hit.Peer+" · "+reason+" Ports "+string.Join(", ",ports)+". This pattern alone cannot identify a tool or prove access.",hit.Peer,At:DateTimeOffset.FromUnixTimeMilliseconds(hit.At),Key:$"pulse/{key}/{now/300000}"));
        w.Quiet=now+300000;w.Ports.Clear();w.Repeats.Clear();
    }
    internal void Poll(List<SocketRow> sockets,long now,Action<Finding> publish,bool reliable=true)
    {
        if(started==0)started=now;
        foreach(var k in signatureQuiet.Where(x=>x.Value<=now).Select(x=>x.Key).ToArray())signatureQuiet.Remove(k);
        while(events.TryPeek(out var h)&&h.At<now-900000)events.Dequeue();
        while(signals.TryPeek(out var s)&&s.At<now-900000)signals.Dequeue();
        foreach(var k in peers.Where(x=>now-x.Value.Last>900000).Select(x=>x.Key).ToArray())peers.Remove(k);
        // Windows and the header reader can report the same burst in different order.
        var batch=new List<PortHit>();
        for(int i=0;i<4096&&pending.TryDequeue(out var hit);i++){Interlocked.Decrement(ref buffered);batch.Add(hit);}
        foreach(var record in batch.OrderBy(e=>e.At))Track(record,now,publish);

        var active=new List<PortHit>();
        HashSet<(string,int,string,int,int)> opened=[];
        HashSet<(string,int,string,int,int)> current=[];
        foreach(var row in sockets)
        {
            if(row.Protocol!="TCP"||row.Direction=="local"||row.State is not ("Established" or "SynReceived" or "SynSent")||
               !IPAddress.TryParse(row.RemoteIp,out var ip)||IPAddress.IsLoopback(ip))continue;
            var key=(row.LocalIp,row.LocalPort,row.RemoteIp,row.RemotePort,row.Pid);
            if(!current.Add(key))continue;
            var item=new PortHit(now,row.RemoteIp,row.Direction=="inbound"?row.LocalPort:row.RemotePort,"TCP",row.Direction,row.Process);
            if(row.State=="Established")
            {
                item=item with {Established=true};
                active.Add(item);
                opened.Add(key);
                if(ready&&reliable&&previous.Contains(key)&&!established.Contains(key)&&row.Direction=="inbound")
                    Track(item with {Kind="accepted"},now,publish);
            }
            if(ready&&reliable&&!previous.Contains(key))Track(item,now,publish);
        }
        previous=current;established=opened;ready=reliable;
        int[] arrivals=new int[30],inbound=new int[30],outbound=new int[30],unknown=new int[30],blocks=new int[30];
        int failures=0;
        var map=new Dictionary<(int,string),Bucket>();
        Bucket Get(PortHit h)
        {
            var key=(h.Port,h.Transport);
            if(!map.TryGetValue(key,out var b))map[key]=b=new();
            b.Last=Math.Max(b.Last,h.At);
            if(b.Peers.Count<6)b.Peers.Add(h.Peer);
            if(h.App.Length>0&&b.Apps.Count<5)b.Apps.Add(h.App);
            return b;
        }
        foreach(var a in active)Get(a).Active++;
        foreach(var e in events)
        {
            if(e.At<now-900000)continue;
            if(e.Kind=="failure"){failures++;continue;}
            if(e.Kind is "logon" or "accepted")continue;
            int index=Math.Clamp(29-(int)((now-e.At)/30000),0,29);
            var b=Get(e);b.Trend[index]++;
            switch(e.Kind){
                case "arrival":arrivals[index]++;b.Arrivals++;break;
                case "blocked":blocks[index]++;b.Blocks++;break;
                case "inbound":inbound[index]++;b.In++;break;
                case "outbound":outbound[index]++;b.Out++;break;
                default:unknown[index]++;b.Other++;break;
            }
        }
        var rows=map.OrderByDescending(x=>x.Value.Active+x.Value.Arrivals+x.Value.In+x.Value.Out+x.Value.Other+x.Value.Blocks)
            .ThenBy(x=>x.Key.Item1).Take(128).Select(x=>{
                var b=x.Value;
                return new ServiceActivity(x.Key.Item1,x.Key.Item2,b.Active,b.Arrivals,b.In,b.Out,b.Other,b.Blocks,b.Last,[..b.Apps],[..b.Peers],b.Trend);
            }).ToArray();
        var sources=events.Where(x=>x.At>=now-900000&&x.Kind is "arrival" or "inbound" or "blocked" or "failure" or "logon" or "accepted")
            .GroupBy(x=>x.Peer).Select(group=>{
                var ports=group.Where(e=>e.Port>0).Select(e=>e.Port).Distinct().Order().ToArray();
                return new PeerActivity(group.Key,group.Count(e=>e.Kind=="arrival"),group.Count(e=>e.Kind=="blocked"),
                    group.Count(e=>e.Established),group.Count(e=>e.Kind=="failure"),group.Count(e=>e.Kind=="logon"),
                    ports.Length,ports.Take(32).ToArray(),group.Min(e=>e.At),group.Max(e=>e.At),AddressPolicy.IsPublic(group.Key));
            }).OrderByDescending(x=>x.Distinct).ThenByDescending(x=>x.Last).Take(48).ToArray();
        Current=new(now,started,rows,signals.Reverse().ToArray(),inbound,outbound,unknown,blocks,active.Count,failures,
            Interlocked.Read(ref dropped),lastBlock,map.Count-rows.Length,arrivals,sources);
    }
    sealed class Bucket
    {
        internal int Active,Arrivals,In,Out,Other,Blocks;
        internal long Last;
        internal readonly HashSet<string> Apps=[],Peers=[];
        internal readonly int[] Trend=new int[30];
    }
}
