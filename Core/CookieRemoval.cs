using Microsoft.Data.Sqlite;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Watchtower;

internal static partial class CookieDisk
{
    internal static string Browser(CookieStore store)=>store.Label.Split(" · ")[0];
    static string ProcessName(CookieStore s)=>Browser(s).Split(' ')[0] switch{
        "Firefox"=>"firefox","Chrome" or "Chromium"=>"chrome","Edge"=>"msedge","Brave"=>"brave",
        "Vivaldi"=>"vivaldi","Opera"=>"opera","Waterfox"=>"waterfox","LibreWolf"=>"librewolf","Zen"=>"zen",
        _=>throw new InvalidOperationException("This browser does not support closed-browser removal.")
    };
    internal static bool Running(CookieStore s)
    {
        var procs=Process.GetProcessesByName(ProcessName(s));
        foreach(var p in procs)p.Dispose();
        return procs.Length!=0;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileInfoNative {
        public uint Attributes,CreatedLo,CreatedHi,AccessLo,AccessHi,WriteLo,WriteHi,Serial,SizeHi,SizeLo,Links,IndexHi,IndexLo;
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file,out FileInfoNative data);
    static FileStream Guard(string path)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\")||new DriveInfo(Path.GetPathRoot(path)!).DriveType!=DriveType.Fixed)
            throw new IOException();
        for(string? item=path;item!=null;item=Path.GetDirectoryName(item))
            if(File.GetAttributes(item).HasFlag(FileAttributes.ReparsePoint))throw new IOException();
        foreach(var ext in new[]{"-wal","-shm","-journal"})
        {
            var side=new FileInfo(path+ext);
            if(side.LinkTarget!=null)throw new IOException();
            if(side.Exists){
                using var file=File.OpenRead(side.FullName);
                if(!GetFileInformationByHandle(file.SafeFileHandle,out var info)||info.Links!=1)throw new IOException();
            }
        }
        var handle=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
        if(GetFileInformationByHandle(handle.SafeFileHandle,out var data)&&data.Links==1)return handle;
        handle.Dispose();throw new IOException();
    }

    // Called only for a discovered profile after the desktop confirmation. No file supplied by the renderer.
    internal static bool RemoveClosed(CookieStore store,CookieMeta expected)
        =>RemoveGroup(store,[expected]);
    internal static bool RemoveGroup(CookieStore store,CookieMeta[] selected)
    {
        if(Running(store))throw new IOException();
        if(!Path.GetFileName(store.File).Equals(store.Firefox?"cookies.sqlite":"Cookies",StringComparison.OrdinalIgnoreCase))
            throw new IOException();
        using var pin=Guard(store.File);
        string profileLock=Path.Combine(Path.GetDirectoryName(store.File)!,"parent.lock");
        using var hold=store.Firefox && File.Exists(profileLock)?File.Open(profileLock,FileMode.Open,FileAccess.Read,FileShare.None):null;
        return DeleteGroup(store,selected,()=>!Running(store));
    }
    internal static bool DeleteExact(CookieStore store,CookieMeta expected,Func<bool> idle)
        =>DeleteGroup(store,[expected],idle);
    internal static bool DeleteGroup(CookieStore store,CookieMeta[] selected,Func<bool> idle)
    {
        if(!idle()||selected.Length is <1 or >200||selected.Any(x=>x.Revision==null))throw new IOException();
        var expected=selected.ToDictionary(x=>x.Key);
        var cs=new SqliteConnectionStringBuilder{DataSource=store.File,Mode=SqliteOpenMode.ReadWrite,Pooling=false,DefaultTimeout=1,ForeignKeys=true};
        using var db=new SqliteConnection(cs.ToString());
        db.Open();
        using var cmd=db.CreateCommand();
        cmd.CommandText="PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA locking_mode=EXCLUSIVE;";
        cmd.ExecuteNonQuery();
        using var tx=db.BeginTransaction(deferred:false);
        cmd.Transaction=tx;
        string table=store.Firefox?"moz_cookies":"cookies";
        cmd.CommandText="SELECT count(*) FROM sqlite_schema WHERE type IN ('trigger','view') OR sql LIKE 'CREATE VIRTUAL%' OR (type='table' AND name NOT IN ('"+table+"','meta','sqlite_sequence','sqlite_stat1','sqlite_stat4'))";
        if((long)cmd.ExecuteScalar()! !=0)throw new InvalidDataException();
        cmd.CommandText="PRAGMA quick_check(1)";
        if(cmd.ExecuteScalar() as string!="ok")throw new InvalidDataException();
        var rows=Project(store,cmd);
        var matches=rows.Where(c=>expected.ContainsKey(c.Key)).ToArray();
        if(matches.Length==0)return false;
        if(matches.Length!=expected.Count || matches.DistinctBy(c=>c.Key).Count()!=expected.Count ||
            matches.Any(c=>c!=expected[c.Key]) || !idle())throw new InvalidOperationException("The cookie or browser changed. Check again before removing it.");
        cmd.CommandText="DELETE FROM "+table+" WHERE _rowid_=$id";
        var parameter=cmd.Parameters.Add("$id",SqliteType.Integer);
        foreach(var m in matches){
            parameter.Value=m.DbRow;
            if(cmd.ExecuteNonQuery()!=1)throw new InvalidDataException();
        }
        cmd.Parameters.Clear();
        var remaining=Project(store,cmd);
        if(remaining.Length!=rows.Length-matches.Length || remaining.Any(c=>expected.ContainsKey(c.Key)))throw new InvalidDataException();
        cmd.CommandText="SELECT total_changes()";
        if((long)cmd.ExecuteScalar()! !=matches.Length || !idle())throw new IOException();
        tx.Commit();
        return true;
    }
}

internal sealed partial class CookieMonitor
{
    internal sealed record SavedTarget(CookieStore Store,CookieMeta Row);
    internal SavedTarget? Saved(string id,string key,string revisionId)
    {
        if(test)throw new InvalidOperationException("Test mode does not change browser data.");
        lock(gate){
            if(id.StartsWith("live-")||!sources.TryGetValue(id,out var s)||!s.Ready)throw new InvalidOperationException("This source is unavailable. Close the browser and click Check now.");
            if(!s.Rows.TryGetValue(key,out var row))return null;
            if(row.Revision!=revisionId)throw new InvalidOperationException("The cookie changed. Reopen its details and review the new record.");
            var store=stores.Single(x=>CookieDisk.Hash(x.File)==id);
            return new(store,row);
        }
    }
    internal async Task<string> RemoveSaved(SavedTarget target)
    {
        await scanning.WaitAsync();
        try{
            if(test||!CookieDisk.Discover().Stores.Contains(target.Store))throw new IOException();
            var removed=CookieDisk.RemoveClosed(target.Store,target.Row);
            var rows=CookieDisk.Read(target.Store);
            Replace(CookieDisk.Hash(target.Store.File),target.Store.Label,rows);
            if(rows.Any(c=>c.Key==target.Row.Key))return "The cookie is still present. Check the browser before retrying.";
            return removed?"Saved cookie removed.":"The cookie was already absent.";
        }
        catch(InvalidOperationException e) when(e.Message.StartsWith("The cookie or browser changed")){return e.Message;}
        catch(Exception){return "Removal could not be verified. The profile may be busy or unsupported. Check the list again. Watchtower will not force a locked file open.";}
        finally{scanning.Release();}
    }
}
