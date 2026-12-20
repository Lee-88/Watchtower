using Microsoft.Data.Sqlite;
using System.Text.Json;
using Watchtower;

public static class CookieTests
{
    static void Check(bool ok,string label){if(!ok)throw new Exception(label);}
    public static void Run()
    {
        long now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var c=new CookieMeta("a","example.org","_fbp",now,0,true,false,"Lax","");
        var firefoxRow=CookieDisk.LinkKeys(c,true,"/sample",false);
        Check(firefoxRow.LiveKey==CookieDisk.Hash("""["firefox-default","example.org","_fbp","/sample",null,null,""]""").ToLowerInvariant(),"firefox key compatibility");
        Check(firefoxRow.LiveKey!=CookieDisk.LinkKeys(c,true,"/",false).LiveKey,"path safety");
        var partitioned=CookieDisk.LinkKeys(c with{Partition="^partitionKey=%28https%2Csite.test%29&userContextId=5"},true,"/",false);
        Check(partitioned.LiveKey==CookieDisk.Hash("""["firefox-container-5","example.org","_fbp","/","https://site.test",null,""]""").ToLowerInvariant(),"Firefox partition");
        Check(CookieDisk.LinkKeys(c with{Partition="^privateBrowsingId=1"},true,"/",false).LiveKey==null,"unknown context");
        var chromeRow=CookieDisk.LinkKeys(c,false,"/",false);
        Check(chromeRow.LiveKey==CookieDisk.Hash("""["0","example.org","_fbp","/",null,null,null]""").ToLowerInvariant(),"Chrome key compatibility");
        using(var pair=new CookieMonitor("",true)){
            var link=new CookieBridge.Link(Stream.Null,CancellationToken.None);
            pair.Replace("disk","Chrome · Default",[chromeRow]);
            pair.Replace("live-edge","Edge · abc123",[c with{Key=chromeRow.LiveKey!}],link);
            pair.Replace("live-other","Chromium · abc124",[c with{Key="unrelated"}],link);
            Check(pair.Candidates("disk",c.Key).Length==0,"no name-only or wrong-browser matches");
            pair.Replace("live-right","Chromium · abc125",[c with{Key=chromeRow.LiveKey!}],link);
            Check(pair.Candidates("disk",c.Key) is [{Store:"live-right"}],"specific profile");
            pair.Drop(link);
            Check(pair.Candidates("disk",c.Key).Length==0,"disconnect");
        }
        var rules=CookieRules.Parse("""{"categories":{"Advertising":[{"Sample":{"https://ads.example/":["ads.example"]}}],"Content":[]}}""");
        Check(rules.Rate(c,now).Level=="High","ad");
        Check(rules.Rate(c with{Name="_ga_AB"},now).Level=="Medium","analytics");
        Check(rules.Rate(c with{Name="language"},now).Level=="Low","settings");
        Check(rules.Rate(c with{Name="opt_out",Domain=".ads.example"},now).Purpose=="Privacy choice","choice first");
        Check(rules.Rate(c with{Name="xyz",Domain=".a.ads.example"},now).Purpose=="Advertising","domain");
        Check(rules.Rate(c with{Name="xyz",Domain="notads.example"},now).Level=="Unknown","boundary");
        using var m=new CookieMonitor("",true);
        m.Replace("first","A",[c]);
        m.Replace("second","B",[c]);
        Check(m.Changes.Length==0,"baseline");
        m.Watch("first","a");
        m.Replace("first","A",[]);
        m.Replace("first","A",[c]);
        Check(m.Changes is [{Kind:"Returned",Watch:true},{Kind:"Gone",Watch:true}],"return");
        m.Replace("second","B",[c,c with {Key="b",Partition="https://other.example"}]);
        Check(m.Changes[0] is {Kind:"New",Watch:false},"partition and profile isolation");
        m.Replace("first","A",[c with {Expires=now+5000}]);
        Check(m.Changes[0].Kind=="Changed","refresh");
        bool denied=false;
        try{m.Target("first","a");}catch(InvalidOperationException){denied=true;}
        Check(denied,"disk removal forbidden");
        var path=Path.GetTempFileName();
        try{
            using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=path,Pooling=false}.ToString())){
                db.Open();
                using var cmd=db.CreateCommand();
                cmd.CommandText="""
                CREATE TABLE cookies(host_key,name,path,creation_utc,expires_utc,is_secure,is_httponly,samesite,top_frame_site_key,value);
                INSERT INTO cookies VALUES('example.org','a','/never-send',13344473600000000,13344473601000000,1,1,1,'','secret-value');
                CREATE TABLE moz_cookies(host,name,path,creationTime,expiry,isSecure,isHttpOnly,sameSite,originAttributes,value);
                INSERT INTO moz_cookies VALUES('example.org','b','/never-send',1700000000000000,1700000001,1,1,1,'','secret-value');
                INSERT INTO moz_cookies VALUES('example.org','b','/never-send',1700000000000000,1700000001000,1,1,1,'container','secret-value');
                """;
                cmd.ExecuteNonQuery();
            }
            foreach(var ff in new[]{true,false}){
                var rows=CookieDisk.Read(new("test",path,ff));
                Check(rows.Length==(ff?2:1)&&rows.DistinctBy(x=>x.Key).Count()==rows.Length,"partition identity");
                Check(rows.All(x=>x.Created==1700000000000&&x.Expires==1700000001000),"browser time");
                string json=JsonSerializer.Serialize(rows);
                Check(!json.Contains("secret-value")&&!json.Contains("never-send"),"minimal projection");
            }
            using var locked=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None);
            bool blocked=false;
            try{CookieDisk.Read(new("test",path,true));}catch(SqliteException){blocked=true;}
            Check(blocked,"respect locked file");
        }finally{File.Delete(path);}
        if(Environment.GetEnvironmentVariable("WATCHTOWER_CHECK_COOKIE_COVERAGE")=="1"){
            foreach(var store in CookieDisk.Discover().Stores){
                var app=store.Label.Split('·')[0];
                try{
                    var sample=CookieDisk.Read(store);
                    Console.WriteLine($"{app} · disk metadata available · {sample.Length} rows");
                }catch(Exception ex){Console.WriteLine($"{app} · {CookieMonitor.ExplainUnavailable(store,ex).State}");}
            }
        }
        if(Environment.GetEnvironmentVariable("WATCHTOWER_CHECK_COOKIE_CATALOG")=="1"){
            var catalog=CookieRules.Download().GetAwaiter().GetResult();
            Console.WriteLine($"Disconnect parsed {catalog.Rules.Count} domains");
        }
    }
}
