using Microsoft.Data.Sqlite;
using Watchtower;
using System.Text.Json;
public static class SavedCookieTests
{
    static void Check(bool ok,string label){if(!ok)throw new InvalidDataException(label);}
    static void MustStop(Action change){
        try{change();}catch(Exception e) when(e is IOException or SqliteException or InvalidOperationException or InvalidDataException){return;}
        throw new Exception("Unsafe cookie operation was accepted.");
    }
    public static void Run(){
        foreach(bool ff in new[]{true,false})foreach(bool wal in new[]{true,false}){
            var folder=Directory.CreateTempSubdirectory("Watchtower-cookie-fixture-");
            string path=Path.Combine(folder.FullName,ff?"cookies.sqlite":"Cookies");
            try{
                CookieStore store=new(ff?"Firefox · Test":"Chrome · Test",path,ff);
                void Exec(string sql){
                    using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=path,Pooling=false}.ToString());db.Open();
                    using var cmd=db.CreateCommand();cmd.CommandText=sql;cmd.ExecuteNonQuery();
                }
                string table=ff?"moz_cookies":"cookies";
                if(wal)Exec("PRAGMA journal_mode=WAL");
                Exec(ff?"""
                    CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY,host,name,path,creationTime,expiry,isSecure,isHttpOnly,sameSite,originAttributes,updateTime,value);
                    INSERT INTO moz_cookies VALUES(1,'shop.test','id','/',1700000000000000,1900000000,1,1,1,'',1,'a'),
                    (2,'shop.test','id','/',1700000000000001,1900000000,1,1,1,'^partitionKey=%28https%2Cshop.test%29',2,'b'),
                    (3,'shop.test','id','/basket',1700000000000002,1900000000,1,1,1,'',3,'c');
                    """:"""
                    CREATE TABLE cookies(host_key,name,path,creation_utc,expires_utc,is_secure,is_httponly,samesite,top_frame_site_key,has_cross_site_ancestor,last_update_utc,value);
                    INSERT INTO cookies VALUES('shop.test','id','/',13344473600000000,13344473601000000,1,1,1,'',0,1,'a'),
                    ('shop.test','id','/',13344473600000001,13344473601000000,1,1,1,'https://shop.test',1,2,'b'),
                    ('shop.test','id','/basket',13344473600000002,13344473601000000,1,1,1,'',0,3,'c');
                    """);
                var original=CookieDisk.Read(store);
                var chosen=original.Single(r=>r.Partition!="");
                MustStop(()=>CookieDisk.DeleteExact(store,chosen,()=>false));
                int calls=0;
                MustStop(()=>CookieDisk.DeleteExact(store,chosen,()=>++calls<3));
                Check(CookieDisk.Read(store).SequenceEqual(original),"late browser start rolls back");
                using(var locked=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None))
                    MustStop(()=>CookieDisk.DeleteExact(store,chosen,()=>true));
                Exec($"CREATE TRIGGER bad AFTER DELETE ON {table} BEGIN DELETE FROM {table}; END");
                MustStop(()=>CookieDisk.DeleteExact(store,chosen,()=>true));
                Exec("DROP TRIGGER bad");
                Check(CookieDisk.Read(store).SequenceEqual(original),"reject unexpected schema");
                Exec($"UPDATE {table} SET {(ff?"updateTime":"last_update_utc")}=22 WHERE rowid=2");
                MustStop(()=>CookieDisk.DeleteExact(store,chosen,()=>true));
                var fresh=CookieDisk.Read(store).Single(r=>r.Partition!="");
                MustStop(()=>CookieDisk.DeleteGroup(store,[original[0],chosen],()=>true));
                Check(CookieDisk.Read(store).Length==3,"batch with one stale selection changes nothing");
                int checks=0;
                MustStop(()=>CookieDisk.DeleteGroup(store,[original[0],fresh],()=>++checks<3));
                Check(CookieDisk.Read(store).Length==3,"atomic batch rollback");
                var simulated=store with{Label="Zen · Sample"};
                if(!CookieDisk.Running(simulated))Check(CookieDisk.RemoveClosed(simulated,fresh),"guarded removal");
                else Check(CookieDisk.DeleteExact(store,fresh,()=>true),"remove exactly one");
                Check(!CookieDisk.DeleteExact(store,fresh,()=>true),"missing cookie");
                Check(CookieDisk.Read(store).SequenceEqual(original.Where(c=>c.Partition=="")),"same name and different context preserved");
                Check(CookieDisk.DeleteGroup(store,[original[0],original[2]],()=>true),"multi removal");
                Check(CookieDisk.Read(store).Length==0,"two rows removed");
                if(ff){
                    Exec("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<201) INSERT INTO moz_cookies SELECT x,'demo.test','cookie'||x,'/',1700000000000000,1900000000,1,1,1,'',1,'sample' FROM n;");
                    var many=CookieDisk.Read(store);
                    MustStop(()=>CookieDisk.DeleteGroup(store,many,()=>true));
                    Check(CookieDisk.DeleteGroup(store,many[..200],()=>true)&&CookieDisk.Read(store).Single()==many[200],"200 selected and one untouched");
                }
                var reason=CookieMonitor.ExplainUnavailable(store,new UnauthorizedAccessException());
                Check(reason.State=="Access denied"&&reason.Reason.Length>10,"permission explanation");
                if(ff){
                    using var monitor=new CookieMonitor("",true);
                    monitor.Replace("firefox","Firefox · Test",original);
                    var linked=original.Select(r=>r with{Key=r.LiveKey!,Revision=null,Created=0}).ToArray();
                    var session=linked[0] with{Key=new string('a',64),Name="session",Expires=0};
                    var link=new CookieBridge.Link(Stream.Null,CancellationToken.None);
                    monitor.Replace("live-ff","Firefox · aabbcc",linked.Append(session).ToArray(),link);
                    var view=JsonSerializer.SerializeToElement(monitor.Snapshot("firefox",0),Desktop.Json);
                    Check(view.GetProperty("combined").GetBoolean() && view.GetProperty("rows").GetArrayLength()==4,"three overlapping and one session");
                    monitor.Drop(link);
                    view=JsonSerializer.SerializeToElement(monitor.Snapshot("firefox",0),Desktop.Json);
                    Check(!view.GetProperty("combined").GetBoolean() && view.GetProperty("rows").GetArrayLength()==3,"saved list after disconnect");
                }
            }finally{foreach(var suffix in new[]{"","-wal","-shm","-journal"})File.Delete(path+suffix);folder.Delete();}
        }
    }
}
