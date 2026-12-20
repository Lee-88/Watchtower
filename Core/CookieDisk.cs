using Microsoft.Data.Sqlite;
using Microsoft.Win32;
using System.Security.Cryptography;
using System.Text;

namespace Watchtower;
internal record CookieMeta(string Key,string Domain,string Name,long Created,long Expires,bool Secure,bool HttpOnly,string SameSite,string Partition)
{
    [System.Text.Json.Serialization.JsonIgnore] public string? LiveKey {get;init;}
    [System.Text.Json.Serialization.JsonIgnore] public string? Alternate {get;init;}
    public string? Revision {get;init;}
    [System.Text.Json.Serialization.JsonIgnore] public long DbRow {get;init;}
}
internal record CookieStore(string Label,string File,bool Firefox);

internal static partial class CookieDisk
{
    static string[] Folders(string path)
    {
        try { return Directory.EnumerateDirectories(path).Where(d=>!File.GetAttributes(d).HasFlag(FileAttributes.ReparsePoint)).Take(128).ToArray(); }
        catch(Exception){return [];}
    }
    public static (List<CookieStore> Stores,string[] Browsers) Discover()
    {
        var local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming=Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var installed=new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var stores=new List<CookieStore>();
        foreach(var hive in new[]{Registry.LocalMachine,Registry.CurrentUser})
        try {
            using var root=hive.OpenSubKey(@"Software\Clients\StartMenuInternet");
            if(root!=null)foreach(var id in root.GetSubKeyNames()){
                using var item=root.OpenSubKey(id);
                if(item?.GetValue("") is string name && name.Length is >0 and <90)installed.Add(name);
            }
        }catch(Exception){}
        (string App,string Root,bool Firefox)[] roots=[
            ("Chrome",Path.Combine(local,@"Google\Chrome\User Data"),false),
            ("Chrome Beta",Path.Combine(local,@"Google\Chrome Beta\User Data"),false),
            ("Chrome Canary",Path.Combine(local,@"Google\Chrome SxS\User Data"),false),
            ("Edge",Path.Combine(local,@"Microsoft\Edge\User Data"),false),
            ("Edge Beta",Path.Combine(local,@"Microsoft\Edge Beta\User Data"),false),
            ("Brave",Path.Combine(local,@"BraveSoftware\Brave-Browser\User Data"),false),
            ("Vivaldi",Path.Combine(local,@"Vivaldi\User Data"),false),
            ("Chromium",Path.Combine(local,@"Chromium\User Data"),false),
            ("Arc",Path.Combine(local,@"Packages\TheBrowserCompany.Arc_ttt1ap7aakyb4\LocalCache\Local\Arc\User Data"),false),
            ("Opera",Path.Combine(roaming,@"Opera Software\Opera Stable"),false),
            ("Opera GX",Path.Combine(roaming,@"Opera Software\Opera GX Stable"),false),
            ("Firefox",Path.Combine(roaming,@"Mozilla\Firefox\Profiles"),true),
            ("Waterfox",Path.Combine(roaming,@"Waterfox\Profiles"),true),
            ("LibreWolf",Path.Combine(roaming,@"librewolf\Profiles"),true),
            ("Zen",Path.Combine(roaming,@"zen\Profiles"),true)
        ];
        var extra=Folders(Path.Combine(local,"Packages"))
            .Where(x=>Path.GetFileName(x).StartsWith("Mozilla.Firefox_",StringComparison.OrdinalIgnoreCase))
            .Select(x=>("Firefox Store",Path.Combine(x,@"LocalCache\Roaming\Mozilla\Firefox\Profiles"),true));
        foreach(var (app,root,ff) in roots.Concat(extra))
        {
            if(!Directory.Exists(root))continue;
            installed.Add(app);
            foreach(var profile in Folders(root).Prepend(root))
            {
                string[] options=ff?["cookies.sqlite"]:[@"Network\Cookies","Cookies"];
                foreach(var file in options)
                {
                    string path=Path.Combine(profile,file);
                    if(File.Exists(path))stores.Add(new(app+" · "+(profile==root?"Main":Path.GetFileName(profile))+(file=="Cookies"?" (legacy)":""),path,ff));
                }
            }
        }
        return (stores,installed.ToArray());
    }

    public static string Hash(string s)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)));
    // Reproduce worker.js keyOf without retaining paths. Unknown scopes never fall back to name-only removal.
    static readonly System.Text.Json.JsonSerializerOptions KeyJson=new(){Encoder=System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping};
    internal static CookieMeta LinkKeys(CookieMeta row,bool firefox,string path,bool ancestor)
    {
        string store=firefox?"firefox-default":"0";
        string? top=null;
        bool? cross=null;
        if(firefox && row.Partition.Length>0){
            foreach(var part in row.Partition.TrimStart('^').Split('&')){
                if(part.StartsWith("userContextId=") && int.TryParse(part[14..],out var container) && container>0)
                    store="firefox-container-"+container;
                else if(part.StartsWith("partitionKey=")){
                    var fields=Uri.UnescapeDataString(part[13..]).Trim('(',')').Split(',');
                    if(fields.Length!=2 || fields[0] is not ("http" or "https"))return row;
                    top=fields[0]+"://"+fields[1];
                }else return row;
            }
        }
        if(!firefox && row.Partition.Length>0){top=row.Partition;cross=ancestor;}
        string Key(bool? flag,string? first)=>Hash(System.Text.Json.JsonSerializer.Serialize(new object?[]{
            store,row.Domain,row.Name,path,top,flag,first},KeyJson)).ToLowerInvariant();
        return row with{LiveKey=Key(cross,firefox?"":null),Alternate=firefox?Key(null,null):null};
    }
    // Fixed metadata projection. No values, encrypted payloads, copying, lock bypass or writes.
    public static CookieMeta[] Read(CookieStore store)
    {
        var cs=new SqliteConnectionStringBuilder{DataSource=store.File,Mode=SqliteOpenMode.ReadOnly,Pooling=false,DefaultTimeout=1};
        using var db=new SqliteConnection(cs.ToString());
        db.Open();
        using var cmd=db.CreateCommand();
        cmd.CommandText="PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;";
        cmd.ExecuteNonQuery();
        return Project(store,cmd);
    }
    static CookieMeta[] Project(CookieStore store,SqliteCommand cmd)
    {
        bool ff=store.Firefox;
        string table=ff?"moz_cookies":"cookies";
        cmd.CommandText="PRAGMA table_info("+table+")";
        var cols=new HashSet<string>();
        using(var columns=cmd.ExecuteReader())while(columns.Read())cols.Add(columns.GetString(1));
        string Field(string field,string fallback="''")=>cols.Contains(field)?field:fallback;
        string projection=ff?
            $"host,name,path,creationTime,expiry,isSecure,isHttpOnly,{Field("sameSite","-1")},{Field("originAttributes")}":
            $"host_key,name,path,creation_utc,expires_utc,is_secure,is_httponly,{Field("samesite","-1")},{Field("top_frame_site_key")},{Field("has_cross_site_ancestor","0")}";
        var change=Field(ff?"updateTime":"last_update_utc","0");
        cmd.CommandText=$"SELECT {projection},_rowid_,coalesce({change},0) FROM {table} LIMIT 20001";
        using var reader=cmd.ExecuteReader();
        var rows=new List<CookieMeta>();
        while(reader.Read())
        {
            if(rows.Count>=20000)throw new InvalidDataException("Profile exceeds the monitoring limit.");
            var domain=reader.GetString(0);var name=reader.GetString(1);
            var context=reader.GetString(8);
            var key=Hash(string.Join('\0',domain,name,reader.GetString(2),context,ff?"":reader.GetInt64(9).ToString()));
            long created=reader.GetInt64(3)/1000-(ff?0:11644473600000L),exp=reader.GetInt64(4);
            long expires=exp<=0?0:ff?(exp<100000000000?exp*1000:exp):exp/1000-11644473600000L;
            var same=reader.GetInt64(7) switch {0=>"None",1=>"Lax",2=>"Strict",_=>"Default"};
            int offset=ff?9:10;
            long rowId=reader.GetInt64(offset);
            var revision=Hash($"{key}|{rowId}|{reader.GetInt64(3)}|{exp}|{reader.GetInt64(offset+1)}|{reader.GetInt64(5)}|{reader.GetInt64(6)}|{reader.GetInt64(7)}");
            rows.Add(LinkKeys(new CookieMeta(key,domain,name,Math.Max(0,created),expires,reader.GetBoolean(5),reader.GetBoolean(6),same,context)
                {Revision=revision,DbRow=rowId},ff,reader.GetString(2),!ff && reader.GetBoolean(9)));
        }
        return rows.ToArray();
    }
}
