using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using Microsoft.Web.WebView2.Core;

namespace Watchtower;

internal sealed partial class Desktop
{
    static bool Trusted(PanelWindow window)
    {
        try { return !window.ClosedAlready && window.Browser.CoreWebView2?.Source==Home; }
        catch(Exception e) when(e is InvalidOperationException or COMException) { return false; }
    }
    static void Send(PanelWindow window,string response)
    {
        if(!Trusted(window))return;
        try { window.Browser.CoreWebView2.PostWebMessageAsJson(response); }
        catch(Exception e) when(e is InvalidOperationException or COMException) { /* A closed renderer cannot receive a reply. */ }
    }
    static void SetVisibility(PanelWindow window)
    {
        if(!Trusted(window))return;
        bool hidden=!window.IsVisible || window.WindowState==WindowState.Minimized;
        Send(window,hidden?"{\"hidden\":true}":"{\"hidden\":false}");
        try
        {
            window.Browser.CoreWebView2.MemoryUsageTargetLevel=hidden?
                CoreWebView2MemoryUsageTargetLevel.Low : CoreWebView2MemoryUsageTargetLevel.Normal;
        }
        catch(Exception e) when (e is InvalidOperationException or COMException or NotImplementedException) { }
    }

    sealed record Usage(double? Cpu,long Memory,int Processes);
    volatile Usage? usage;
    long measured;
    Dictionary<int,double> lastCpu=[];
    void Measure(PanelWindow window)
    {
        var at=Environment.TickCount64;
        if(at-measured<8000 && measured!=0)return;
        var cpu=new Dictionary<int,double>();
        double delta=0;
        long memory=0;
        try
        {
            var ids=window.Browser.CoreWebView2.Environment.GetProcessInfos()
                .Select(p=>p.ProcessId).Append(Environment.ProcessId).Distinct();
            foreach(int id in ids)
            {
                try
                {
                    using var process=Process.GetProcessById(id);
                    cpu[id]=process.TotalProcessorTime.TotalMilliseconds;
                    memory+=process.PrivateMemorySize64;
                    if(lastCpu.TryGetValue(id,out double prev))delta+=Math.Max(0,cpu[id]-prev);
                }
                catch(Exception e) when(e is InvalidOperationException or ArgumentException or System.ComponentModel.Win32Exception) {}
            }
            usage=new(measured==0?null:Math.Round(100*delta/(at-measured)/Environment.ProcessorCount,2),memory,cpu.Count);
            measured=at;
            lastCpu=cpu;
        }
        catch(Exception e) when (e is COMException or InvalidOperationException or NotImplementedException) { usage=null; }
    }

    readonly object policyGate=new();
    long policyAt;
    FirewallReport? firewall;

    FirewallReport Rules()
    {
        lock(policyGate)
        {
            if(firewall==null||Environment.TickCount64-policyAt>120000)
            {
                firewall=FirewallReview.Read();
                policyAt=Environment.TickCount64;
            }
            return firewall;
        }
    }

    object Dashboard(Query q,int seconds,long end)
    {
        var f=engine.Current;
        if(f==null)return new {frame=(Frame?)null,error=engine.Fault};
        var history=engine.History;
        var entries=q.View switch {
            "overview"=>history.Read(new("journal"),10),
            "alerts" or "files" or "remote" or "journal" or "network" or "transfers"=>history.Read(q),
            _=>null };
        var series=q.View is "overview" or "traffic" or "packets" ?
            history.Series(seconds,end>0?end:DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()):null;
        // Do not copy irrelevant process paths and addresses into every separate window.
        var frame=f with {
            Sockets=q.View switch {
                "connections"=>f.Sockets,
                "overview"=>f.Sockets.Where(s=>s.State=="Established").ToList(),
                _=>[] },
            Adapters=q.View=="devices"?f.Adapters:[],
            Neighbors=q.View=="devices"?f.Neighbors:[]
        };
        var ports=engine.Ports.Current;
        var local=q.View=="defence";
        var portView=q.View=="ports";
        var policy=portView?Rules():null;
        if(policy!=null)
        {
            var used=ports.Rows.Select(x=>(x.Protocol,x.LocalPort)).ToHashSet();
            policy=policy with { Rules=policy.Rules.Where(x=>used.Contains((x.Protocol,x.Port))).ToList() };
        }
        var hardware=engine.Hardware.Current;
        var pulse=engine.Pulse.Current;
        return new { frame,entries,series,error=engine.Fault,companion=engine.Companion,
            cookieNotice=cookies.Attention, pulse=q.View=="pulse"?pulse:null, pulseCount=pulse?.Signals.Length??0,
            hardware=q.View=="hardware"?hardware:null,hardwareWarning=hardware.Warning,
            continuity=q.View=="hardware"?history.RecentGaps(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()):null,
            audit=q.View is "remote" or "health" or "files" or "defence" ? engine.Audit.Current : null,
            economy=engine.Options.Economy,usage,portChanges=ports.Changes.Count,
            listeners=local?ports.Rows.Count(r=>r.Direction=="listen"):0,
            ports=portView?ports:null,policy,
            checks=local?engine.Posture:null,checkedAt=Interlocked.Read(ref engine.CheckedAt),
            catalog=local?engine.Catalog.Status():null };
    }

    long lastManual, lastSnapshotPrompt;
    long lastHardware;
    bool verifyingPolicy;
    Task<AuditEvidenceReport>? evidence;
    long evidenceAt,evidenceRevision;
    async Task<object> AuditDetails()
    {
        long now=Environment.TickCount64;
        var policy=engine.Audit;
        if(evidence==null || (evidence.IsCompleted && (evidence.IsFaulted || now-evidenceAt>10000 || evidenceRevision!=policy.Revision)))
        {
            evidenceAt=now;
            evidenceRevision=policy.Revision;
            evidence=Task.Run(()=>{ policy.Refresh(true);return AuditEvidence.Read(); });
        }
        var report=await evidence;
        return new { reading=policy.Current, report, companion=engine.Companion, feeds=engine.Current?.Health.Where(h=>
            h.Name is "Windows Security" or "Remote sessions" or "Windows events" or "Earlier recorder").ToArray() };
    }
    async Task<object> VerifyPolicy(PanelWindow w)
    {
        if(verify || w.View is not ("remote" or "files" or "health") || !w.IsActive || !Trusted(w))
            throw new InvalidOperationException("Select the Watchtower window and try again.");
        if(verifyingPolicy || (lastSnapshotPrompt!=0 && Environment.TickCount64-lastSnapshotPrompt<10000))
            throw new InvalidOperationException("Please wait a moment before checking again.");
        verifyingPolicy=true;
        try
        {
            lastSnapshotPrompt=Environment.TickCount64;
            if(!Yes(w,"Check four Windows audit settings once?\n\nWindows will ask you to approve Windows PowerShell. It runs the built-in auditpol.exe /get to read logon, file share, detailed share and file system settings. No policies, permissions or files are changed.\n\nOnly the four results return to Watchtower, for up to 15 minutes."))
                throw new OperationCanceledException("Check cancelled. Monitoring continues.");
            if(!Trusted(w)) throw new OperationCanceledException("Window closed.");
            var policy=engine.Audit;
            var revision=policy.Revision;
            var values=await AuditSnapshot.CheckAsync();
            if(!policy.AcceptSnapshot(values,revision,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()))
                throw new InvalidOperationException("Settings changed or the reading was incomplete. Please check again.");
            return await AuditDetails();
        }
        finally { verifyingPolicy=false; }
    }
    async Task<object?> DefenceCommand(PanelWindow w,string cmd,JsonElement p)
    {
        switch(cmd)
        {
            case "checkHardware":
                if(lastHardware!=0 && Environment.TickCount64-lastHardware<5000)return "Please wait a few seconds between checks.";
                lastHardware=Environment.TickCount64;
                engine.Hardware.Refresh();
                return "Checking Windows reports and device names…";
            case "copyHardware":
                if(verify || !w.IsActive || w.View!="hardware" || !Trusted(w))throw new InvalidOperationException("Select Hardware health and try again.");
                Clipboard.SetText(engine.Hardware.Current.Report());
                return "Copied all hardware groups and drive names. Review before sharing.";
            case "auditDetails":return await AuditDetails();
            case "verifyPolicy":return await VerifyPolicy(w);
            case "recheck":
                if(lastManual!=0 && Environment.TickCount64-lastManual<10000)return "A recent check was requested. Please wait a few seconds.";
                lastManual=Environment.TickCount64;
                engine.RefreshProtection();
                lock(policyGate)firewall=null;
                return "Checking Windows settings again…";
            case "reference":
                if(!Yes(w,"Use the current network-facing TCP listeners as your comparison? Only fingerprints are saved. This replaces the previous reference without granting any access."))return "Comparison unchanged";
                engine.Ports.Save();
                return "Saved for comparison. Firewall rules are unchanged.";
            case "updates":
                return await Task.Run(UpdateCache.Read);
            case "catalog":
                return await Task.Run(()=>engine.Catalog.Read(p.GetProperty("search").GetString()!,
                    p.GetProperty("category").GetString()!,p.GetProperty("offset").GetInt32()));
            case "kev":
                if(!Yes(w,"Download the public Known Exploited Vulnerabilities catalog from www.cisa.gov? The request sends no software list or activity records."))return "Download cancelled";
                return await engine.Catalog.RefreshAsync();
            case "nvd":
                return await engine.Catalog.LookupAsync(p.GetProperty("cve").GetString()!);
            case "settings":
                // The renderer cannot provide a URI, file name or command line.
                var link=p.GetProperty("key").GetString() switch
                {
                    "remote"=>"ms-settings:remotedesktop",
                    "security" or "firewall"=>"ms-settings:windowsdefender",
                    "update"=>"ms-settings:windowsupdate",
                    "sharing"=>"ms-settings:network-advancedsettings",
                    _=>throw new InvalidOperationException("Unsupported Settings page.")
                };
                if(engine.Current?.Admin==true)throw new InvalidOperationException("Open Windows Settings directly from your normal desktop.");
                Process.Start(new ProcessStartInfo(link){UseShellExecute=true});
                return null;
            default: throw new InvalidOperationException("Unknown request.");
        }
    }
}
