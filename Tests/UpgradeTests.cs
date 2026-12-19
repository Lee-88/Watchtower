using Watchtower;
using Microsoft.Data.Sqlite;
using System.Text.Json;

public static class UpgradeTests
{
    static void Assert(bool ok,string reason)
    {
        if(!ok)throw new InvalidOperationException(reason);
    }
    public static void Run()
    {
        var dir=Directory.CreateTempSubdirectory("Watchtower-UpgradeTests-");
        try
        {
            Handoff(dir.FullName);
            Listeners(dir.FullName);
            var cfg=JsonSerializer.Deserialize<Settings>("""{"Days":14,"Transfers":false,"Keyboard":false,"Popups":true,"Trusted":[],"Folders":[]}""")!;
            Assert(cfg.Economy && cfg.CriticalOnly && cfg.Days==14,"Upgrade should retain previous settings and quiet defaults.");
            (cfg with { CriticalOnly=false }).Store(dir.FullName);
            Assert(!Settings.Load(dir.FullName).CriticalOnly,"Quiet mode should respect saved choices.");
        }
        finally
        {
            foreach(var f in dir.GetFiles())f.Delete();
            dir.Delete();
        }
    }
    static void Handoff(string dir)
    {
        var now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        using var first=new CollectorSlot(dir);
        Assert(!first.Companion,"First release should acquire the recording lock");
        var stats=new Sample(now-2500,2,45,23,8,3,null,null,null);
        long alert=first.Current.Append(stats,[new("Remote","high","Test alert","Review")],[],30).Entries.Single().Id;
        using var next=new CollectorSlot(dir);
        Assert(next.Companion&&!next.TryPromote(),"A running release must keep recording");
        Assert(next.Current.ObserveStats().Stats.Alerts==1,"Read the current priority count");
        try{next.Current.Review(alert);throw new InvalidOperationException("Companion wrote through a read-only connection.");}
        catch(SqliteException ex) when(ex.SqliteErrorCode==8){}
        first.Current.Append(stats with {At=now},[],[],30);
        Assert(next.Current.Series(300,now).Count==2,"Read current samples without a copy");
        first.Dispose();
        Assert(next.TryPromote()&&!next.Companion,"Acquire the lease after normal exit");
        next.Current.Review(alert);
        var newStats=next.Current.Append(stats with {At=now+2000},[],[],30);
        Assert(newStats.Stats.Alerts==0&&next.Current.Series(300,now+2000).Count==3,"Continue the same database without duplicate samples");
        using var third=new CollectorSlot(dir);
        Assert(third.Companion&&!third.TryPromote(),"Later handovers still allow a single writer");
    }
    static void Listeners(string dir)
    {
        var sensor=new PortWatch(dir);
        List<Finding> events=[];
        var local=new SocketRow("TCP","127.0.0.1",8000,"",0,"Listen","listen",1,"sample",null,false,DateTimeOffset.UtcNow,"info");
        var wildcard=local with {LocalIp="0.0.0.0"};
        var udp=local with {Protocol="UDP",Direction="bound",LocalIp="::"};
        var snap=new NetworkSnapshot(0,0,[local,udp],[],[],[new("Connections","ok","")]);
        sensor.Observe(snap,events.Add);
        snap.Sockets.Add(wildcard);
        sensor.Observe(snap,events.Add);
        Assert(events.Count==0,"Ignore single-poll changes");
        sensor.Observe(snap,events.Add);
        Assert(events.Single().Severity=="notice" && sensor.Current.Changes.Single()==2,"Show only the network TCP listener");
        sensor.Save();
        sensor=new PortWatch(dir);
        for(int i=0;i<2;i++)sensor.Observe(snap,events.Add);
        Assert(sensor.Current.SavedAt!=null&&sensor.Current.Changes.Count==0,"Compare the saved fingerprint");
        snap.Sockets[2]=wildcard with {Process="another",Pid=9};
        for(int i=0;i<4;i++)sensor.Observe(snap,events.Add);
        Assert(sensor.Current.Changes.Count==1&&events.Count==2,"Changed owner must be surfaced once");
        sensor.Observe(snap with {Health=[new("Connections","limited","")]},events.Add);
        Assert(!sensor.Current.Available,"A partial sample must never replace a valid baseline");
        try {sensor.Save();throw new Exception("Partial snapshot accepted");}catch(InvalidOperationException){}
    }
}
