using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace Watchtower;
internal sealed partial class CookieMonitor
{
    internal static (string State,string Reason) ExplainUnavailable(CookieStore store,Exception error)
    {
        var app=CookieDisk.Browser(store);
        string busy=$"Close {app} normally, including any background windows, then choose Check now. Live access is optional while the browser is open.";
        if(error is InvalidDataException)return ("Size limit","This profile exceeds the 20,000 cookie safety limit. Manage this profile inside the browser.");
        if(error is SqliteException {SqliteErrorCode:5 or 6})return ("Database busy","Another operation is using the cookie database. "+busy);
        if(error is SqliteException {SqliteErrorCode:11 or 26})return ("Unreadable format","SQLite could not recognise this database or reported damage. Check that the browser can open the profile. Watchtower will not repair it.");
        if(error is SqliteException {SqliteErrorCode:1} sql && sql.Message.Contains("no such table:",StringComparison.OrdinalIgnoreCase))
            return ("No cookie table","This file has no cookie table. It may be an unused or older profile file. Try another profile for this browser or open the browser and choose Check now.");
        if(error is SqliteException {SqliteErrorCode:1} || error is InvalidCastException or FormatException or OverflowException)
            return ("Unsupported format","The saved format does not match the supported cookie fields. Check for a Watchtower update or use the browser’s cookie controls.");
        if(error is UnauthorizedAccessException)return ("Access denied","Windows denied read access. Check that this is your Windows profile. Do not disable browser protections.");
        try{
            // Ask for read access only. Never copy, unlock or read the contents of an unavailable file.
            using var probe=File.Open(store.File,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
        }catch(Exception ex) when(ex is FileNotFoundException or DirectoryNotFoundException){
            return ("File missing","The profile moved or its file has not been created yet. Open the browser, then choose Check now.");
        }catch(UnauthorizedAccessException){return ("Access denied","Windows denied access to this profile. Use the browser’s cookie controls.");}
        catch(IOException e) when((e.HResult&65535) is 32 or 33){
            return ("File locked","Windows reports a sharing conflict. A program has the file open exclusively. "+busy);
        }catch(Exception){return ("Read error","Windows could not open the file. Check the drive and profile location, then choose Check now.");}
        if(error is SqliteException {SqliteErrorCode:8 or 14})
            return ("Cannot open","The file exists but SQLite could not open a read-only snapshot. Browser restrictions or missing journal access are possible. "+busy);
        return ("Read error","The saved records could not be read. The exact cause is unknown. "+busy);
    }

    internal record Pick(string Key,string Token);
    internal record Outcome(string[] Removed,string Message);
    internal static string BatchToken(CookieMeta c)=>c.Revision??CookieDisk.Hash(JsonSerializer.Serialize(c));
    internal object BatchState(string id)
    {
        lock(gate){
            if(!sources.TryGetValue(id,out var s)||!s.Ready)return new{ready=false,detail="Profile unavailable. Check coverage and refresh the list."};
            return new{ready=true,live=s.Link!=null,running=!test&&s.Link==null&&CookieDisk.Running(stores.Single(x=>CookieDisk.Hash(x.File)==id))};
        }
    }
    internal sealed record Plan(string Id,string Label,CookieMeta[] Rows,CookieBridge.Link? Link,CookieStore? Disk);
    internal Plan Prepare(string id,Pick[] picks)
    {
        lock(gate){
            if(picks.Length is <1 or >200 || picks.DistinctBy(p=>p.Key).Count()!=picks.Length ||
               !sources.TryGetValue(id,out var s)||!s.Ready)throw new InvalidOperationException("Selection unavailable. Refresh the list and try again.");
            var rows=picks.Select(p=>s.Rows.TryGetValue(p.Key,out var row)&&BatchToken(row)==p.Token?row:
                throw new InvalidOperationException("The selected cookies changed. Cancel and select the current records again.")).ToArray();
            return new(id,s.Label,rows,s.Link,s.Link==null?stores.Single(x=>CookieDisk.Hash(x.File)==id):null);
        }
    }
    internal async Task<Outcome> RunBatch(Plan plan)
    {
        if(test)throw new InvalidOperationException("Desktop verification cannot remove cookies.");
        if(plan.Link!=null){
            List<string> done=[];
            int failed=0;
            foreach(var row in plan.Rows){
                lock(gate){
                    if(!sources.TryGetValue(plan.Id,out var s)||s.Link!=plan.Link)break;
                    if(!s.Rows.TryGetValue(row.Key,out var cur)||cur!=row){failed++;continue;}
                }
                var result=await plan.Link.Remove(row.Key,row!=plan.Rows[^1]);
                if(result.StartsWith("Browser confirmed"))done.Add(row.Key);
                else if(result.StartsWith("Browser could not"))failed++;
                else break;
            }
            return new(done.ToArray(),$"Browser confirmed {done.Count} of {plan.Rows.Length} removals. "+
                (done.Count<plan.Rows.Length?$"{failed} changed or ambiguous. Check the browser for unconfirmed records.":"Sites can set cookies again."));
        }
        await scanning.WaitAsync();
        try{
            var store=plan.Disk!;
            if(!CookieDisk.Discover().Stores.Contains(store))throw new IOException();
            bool changed=CookieDisk.RemoveGroup(store,plan.Rows);
            var rows=CookieDisk.Read(store);
            Replace(plan.Id,plan.Label,rows);
            if(!changed)return new([],"The selected records were already absent. Nothing was removed.");
            var remaining=rows.Select(c=>c.Key).ToHashSet();
            var removed=plan.Rows.Where(c=>!remaining.Contains(c.Key)).Select(c=>c.Key).ToArray();
            return new(removed,$"Verified {removed.Length} of {plan.Rows.Length} removals. You can reopen your browser.");
        }
        catch(InvalidOperationException){return new([],"The selected records or browser changed. Refresh and select again.");}
        catch(Exception){return new([],"Unable to verify removal. Check that the browser has fully closed and refresh before retrying.");}
        finally{scanning.Release();}
    }
}
internal sealed partial class Desktop
{
    async Task<object?> ReviewBatch(PanelWindow w,JsonElement p)
    {
        var id=p.GetProperty("store").GetString()!;
        var picks=p.GetProperty("picks").Deserialize<CookieMonitor.Pick[]>(Json)!;
        var plan=cookies.Prepare(id,picks);
        if(plan.Disk!=null&&CookieDisk.Running(plan.Disk))throw new InvalidOperationException("Close the browser before removing saved cookies.");
        var sites=plan.Rows.Select(c=>c.Domain).Distinct().Count();
        var warning=plan.Rows.Any(c=>CookieRules.IsChoice(c.Name))?"\nPossible opt-out or consent cookies are selected.":"";
        var method=plan.Link==null?"Watchtower will change the saved database. Keep the browser closed.":"The browser will remove records individually. Some may remain.";
        if(!Yes(w,$"Permanently remove {picks.Length} selected cookies from {sites} site scopes?\n\n{plan.Label}\n{method}\n\nThis can sign you out or reset preferences. It cannot be undone.{warning}"))
            return new CookieMonitor.Outcome([],"Cancelled. No cookies removed.");
        var check=cookies.Prepare(id,picks);
        if(plan.Link!=check.Link||plan.Disk!=check.Disk||!plan.Rows.SequenceEqual(check.Rows))throw new InvalidOperationException("Profile changed. Refresh the list.");
        return await Task.Run(()=>cookies.RunBatch(check));
    }
}
