using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Controls;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
using Forms = System.Windows.Forms;
using Drawing = System.Drawing;

namespace Watchtower;

internal static partial class Program
{
    internal static readonly string Release=typeof(Program).Assembly.GetName().Version!.ToString(3);
    static partial void RunDesktop(string[] args)
    {
        if(CookieBridge.IsHost(args)){CookieBridge.Relay();return;}
        bool verify=false;
#if DEBUG
        verify = args.Contains("--verify");
        if (verify) Directory.CreateDirectory("artifacts");
#endif
        string dir = verify ? Path.Combine(Path.GetTempPath(),"Watchtower-check-"+Guid.NewGuid().ToString("N"))
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Watchtower");
        Directory.CreateDirectory(dir);
        var app=new Application { ShutdownMode=ShutdownMode.OnMainWindowClose };
        try
        {
            if(args is ["--documentation"]){
                Desktop.ReadGuide(app,dir);
                return;
            }
            // A separate per-release UI lock permits the original dashboard to
            // continue recording during a side-by-side upgrade.
            using var lease = new FileStream(Path.Combine(dir,$"dashboard-{Release}.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
            var options=Settings.Load(dir);
            var main=new PanelWindow("overview",true);
            app.MainWindow=main;
#if DEBUG
            // Only the isolated verification directory gets a simulated earlier recorder.
            using var earlier=verify ? new CollectorSlot(dir) : null;
            earlier?.Current.Append(new Sample(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),2,0,0,0,0,null,null,null),[],[],30);
#endif
            using var activity=new ActivitySensor(main);
            using var engine=new MonitorEngine(dir,options,activity);
            engine.KeyboardRequested+=on=>app.Dispatcher.InvokeAsync(()=>activity.Configure(on));
            if(engine.Companion)
            {
                main.View=verify?"pulse":"cookies";
                // WPF rejects a non-activating window that starts maximized.
                main.WindowState=WindowState.Normal;
                main.Width=Math.Min(main.Width,SystemParameters.WorkArea.Width);
                main.Height=Math.Min(main.Height,SystemParameters.WorkArea.Height);
                main.ShowActivated=false;
            }
            using var desktop=new Desktop(dir,engine,verify);
#if DEBUG
            desktop.Earlier=earlier;
#endif
            engine.Start();
            app.Dispatcher.InvokeAsync(()=>desktop.Start(main));
            app.Run();
        }
        catch(Exception ex)
        {
            string error=ex.GetBaseException().Message;
            if (verify) File.WriteAllText("artifacts/startup.txt",ex.ToString());
            else MessageBox.Show("Unable to start. If Watchtower is already open, use its tray icon.\n\n"+error,
                "Watchtower",MessageBoxButton.OK,MessageBoxImage.Warning);
            Environment.ExitCode=1;
        }
        finally
        {
#if DEBUG
            if (verify && Path.GetDirectoryName(dir)==Path.TrimEndingDirectorySeparator(Path.GetTempPath()) &&
                Path.GetFileName(dir).StartsWith("Watchtower-check-"))
            {
                for(int i=0;i<20;i++)
                {
                    try { Directory.Delete(dir,true);break; }
                    catch(Exception ex) when (ex is IOException or UnauthorizedAccessException) { Thread.Sleep(150); }
                }
            }
#endif
        }
    }
}

internal sealed class PanelWindow : Window
{
    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(nint window,int attribute,ref int value,int size);
    public readonly WebView2 Browser = new() { DefaultBackgroundColor=Drawing.Color.FromArgb(11,16,23), AllowExternalDrop=false };
    public string View;
    public bool ClosedAlready;
    public PanelWindow(string view,bool main)
    {
        View=view;
        Title=$"Watchtower {Program.Release}  ·  "+(main?"Host security":view);
        WindowStartupLocation=WindowStartupLocation.CenterScreen;
        Background=new SolidColorBrush(Color.FromRgb(11,16,23));
        Width=main ? 1460:1100;
        Height=main ? 930:760;
        MinHeight=560;
        MinWidth=740;
        if (main) WindowState=WindowState.Maximized;
        Content=Browser;
        SourceInitialized+=(_,_)=>{
            var handle=new WindowInteropHelper(this).Handle;
            int dark=1, color=0x17100b;
            DwmSetWindowAttribute(handle,20,ref dark,4);
            DwmSetWindowAttribute(handle,35,ref color,4);
        };
        Closed+=(_,_)=> {ClosedAlready=true;Browser.Dispose();};
    }
}

internal sealed partial class Desktop : IDisposable
{
    internal const string Home = "https://watchtower.invalid/";
    readonly CookieMonitor cookies;
    readonly MonitorEngine engine;
    readonly string dir;
    readonly bool verify;
    readonly Task<CoreWebView2Environment> environment;
    readonly Forms.NotifyIcon tray = new();
    readonly List<PanelWindow> panels=[];
    PanelWindow? guideWindow;
    static byte[] GuideData(string topic)
    {
        var assembly=typeof(Desktop).Assembly;
        var chapters=new Dictionary<string,string>();
        foreach(var key in Views.Append("README")){
            using var reader=new StreamReader(assembly.GetManifestResourceStream($"Watchtower.Documentation.{key}.md")
                ?? throw new InvalidDataException("Missing documentation for "+key));
            chapters[key]=reader.ReadToEnd();
        }
        return System.Text.Encoding.UTF8.GetBytes("const guideData="+JsonSerializer.Serialize(new{topic,chapters,version=Program.Release})+";");
    }
    async Task ShowGuide(string topic)
    {
        if(!Views.Contains(topic))topic="README";
        if(guideWindow is {ClosedAlready:false} current){
            if(current.WindowState==WindowState.Minimized)current.WindowState=WindowState.Maximized;
            current.Activate();
            if(current.Browser.CoreWebView2 is {} browser)
                await browser.ExecuteScriptAsync($"window.openChapter?.({JsonSerializer.Serialize(topic)})");
            return;
        }
        guideWindow=new PanelWindow("Documentation",false){
            Width=1460,Height=930,WindowState=verify?WindowState.Normal:WindowState.Maximized
        };
        Open(guideWindow,guideTopic:topic);
    }
    static readonly Dictionary<string,(byte[] Bytes,string Type)> files=LoadAssets();
    static Dictionary<string,(byte[] Bytes,string Type)> LoadAssets()
    {
        Dictionary<string,(byte[] Bytes,string Type)> files=[];
        foreach(var name in new[] {"index.html","menu.js","guide.html","guide.css","guide.js","styles.css","app.js","icons.js","defence.js","defence.css","coverage.js","hardware.js","hardware.css","pulse.js","pulse.css","navigation.js","selection.js","navigation.css","saved.js","removal.js","cookies.js","cookies.css"})
        {
            using var resource=Assembly.GetExecutingAssembly().GetManifestResourceStream("Watchtower.Web."+name)
                ?? throw new InvalidDataException("Missing UI resource "+name);
            using var ms=new MemoryStream();
            resource.CopyTo(ms);
            files[Home+(name=="index.html"?"":name)] = (ms.ToArray(),name.EndsWith(".html")?"text/html":name.EndsWith(".css")?"text/css":"application/javascript");
        }
        return files;
    }
    static Task<CoreWebView2Environment> CreateEnvironment(string dir)=>
        CoreWebView2Environment.CreateAsync(userDataFolder:Path.Combine(dir,"WebView-"+Program.Release),
            options:new CoreWebView2EnvironmentOptions { AllowSingleSignOnUsingOSPrimaryAccount=false, AreBrowserExtensionsEnabled=false });

    // A separate reader can run while another copy of the same build records.
    // It never creates a monitor, opens the activity database or registers app commands.
    internal static void ReadGuide(Application app,string dir)
    {
        var reader=new PanelWindow("Documentation",false){WindowState=WindowState.Maximized};
        reader.Loaded+=async (_,_)=>{
            try { await ConnectView(reader,CreateEnvironment(dir),"README"); }
            catch(Exception ex){
                if(!reader.ClosedAlready){
                    MessageBox.Show(reader,ex.GetBaseException().Message,"Watchtower documentation");
                    reader.Close();
                }
            }
        };
        app.Run(reader);
    }
    static async Task<CoreWebView2?> ConnectView(PanelWindow w,Task<CoreWebView2Environment> environment,string? guideTopic)
    {
        bool guide=guideTopic!=null;
        string target=guide?Home+"guide.html":Home;
        var env=await environment;
        if (w.ClosedAlready) return null;
        await w.Browser.EnsureCoreWebView2Async(env);
        if (w.ClosedAlready) return null;
        var core=w.Browser.CoreWebView2;
        var s=core.Settings;
        s.AreDevToolsEnabled=false;
        s.AreDefaultContextMenusEnabled=false;
        s.AreHostObjectsAllowed=false;
        s.AreDefaultScriptDialogsEnabled=false;
        s.IsStatusBarEnabled=false;
        s.IsPasswordAutosaveEnabled=false;
        s.IsGeneralAutofillEnabled=false;
        s.AreBrowserAcceleratorKeysEnabled=false;
        s.IsWebMessageEnabled=!guide;
        core.NavigationStarting+=(_,e)=>e.Cancel=e.Uri!=target;
        core.NewWindowRequested+=(_,e)=>e.Handled=true;
        core.PermissionRequested+=(_,e)=>e.State=CoreWebView2PermissionState.Deny;
        core.DownloadStarting+=(_,e)=>e.Cancel=true;
        core.AddWebResourceRequestedFilter("*",CoreWebView2WebResourceContext.All,CoreWebView2WebResourceRequestSourceKinds.All);
        core.WebResourceRequested+=(_,e)=>
        {
            const string headers="Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
            if(guide && e.Request.Uri==Home+"guide-data.js"){
                e.Response=env.CreateWebResourceResponse(new MemoryStream(GuideData(guideTopic!),false),200,"OK","Content-Type: application/javascript; charset=UTF-8\r\n"+headers);
                return;
            }
            e.Response=files.TryGetValue(e.Request.Uri,out var file)
                ? env.CreateWebResourceResponse(new MemoryStream(file.Bytes,false),200,"OK","Content-Type: "+file.Type+"; charset=UTF-8\r\n"+headers)
                : env.CreateWebResourceResponse(null,403,"Forbidden",headers);
        };
        core.ProcessFailed+=(_,e)=> { if (!w.ClosedAlready && e.ProcessFailedKind==CoreWebView2ProcessFailedKind.RenderProcessExited) core.Reload(); };
        // The guide has no privileged message handler or dashboard data.
        if(guide){core.Navigate(target);return null;}
        return core;
    }
    Window? popup;
    bool showingCritical;
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    static readonly string[] Views=["overview","defence","hardware","pulse","cookies","ports","advisories","connections","traffic","packets","transfers","alerts","remote","files","journal","devices","health","controls"];
    bool updating;

    public Desktop(string dir, MonitorEngine engine, bool verify)
    {
        this.engine=engine;
        this.dir=dir;
        this.verify=verify;
        cookies=new(dir,verify);
        environment=CreateEnvironment(dir);
        if (verify) return;
        tray.Icon=Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? Drawing.SystemIcons.Shield;
        tray.Text="Watchtower "+Program.Release+" · Host security";
        tray.ContextMenuStrip=new Forms.ContextMenuStrip();
        tray.ContextMenuStrip.Items.Add("Show dashboard",null,(_,_)=>Restore());
        tray.ContextMenuStrip.Items.Add("Open alerts",null,(_,_)=>ShowAlerts());
        tray.ContextMenuStrip.Items.Add("Exit this version",null,(_,_)=>Application.Current.Shutdown());
        tray.DoubleClick+=(_,_)=>Restore();
        tray.Visible=true;
        engine.Alarm+=OnAlarm;
    }
    static void Restore()
    {
        var w=Application.Current.MainWindow;
        w.Show();
        if (w.WindowState==WindowState.Minimized) w.WindowState=WindowState.Maximized;
        w.Activate();
    }
    void ShowAlerts()
    {
        Restore();
        if(panels.FirstOrDefault() is { } main)Send(main,"{\"navigate\":\"alerts\"}");
    }
    void OnAlarm(Entry e)
    {
        Application.Current?.Dispatcher.BeginInvoke(new Action(()=>
        {
            if (popup!=null && showingCritical && e.Severity!="critical") return;
            popup?.Close();
            showingCritical=e.Severity=="critical";
            var bounds=SystemParameters.WorkArea;
            var red=Brushes.LightSalmon;
            var box=new StackPanel { Margin=new Thickness(20) };
            box.Children.Add(new TextBlock { Text="WATCHTOWER    /    "+e.Severity.ToUpperInvariant()+"     ·     "+
                DateTimeOffset.FromUnixTimeMilliseconds(e.At).LocalDateTime.ToString("g"),Foreground=red,FontWeight=FontWeights.Bold });
            box.Children.Add(new TextBlock { Text=e.Title,FontSize=19,FontWeight=FontWeights.SemiBold,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,8) });
            box.Children.Add(new TextBlock { Text=e.Severity=="test"?e.Detail:"Review the time and evidence in Watchtower. Sensitive details are hidden here.",MaxHeight=84,TextWrapping=TextWrapping.Wrap,TextTrimming=TextTrimming.CharacterEllipsis,Foreground=Brushes.LightGray });
            var buttons=new StackPanel { Orientation=Orientation.Horizontal,Margin=new Thickness(0,16,0,0) };
            var open=new Button { Content=e.Source=="Hardware"?"Hardware health":e.Source=="Port activity"?"Port activity":"Review alerts",Padding=new Thickness(16,6,16,6) };
            var dismiss=new Button { Content="Dismiss",Padding=new Thickness(16,6,16,6),Margin=new Thickness(12,0,0,0) };
            buttons.Children.Add(open);
            buttons.Children.Add(dismiss);
            box.Children.Add(buttons);
            popup=new Window { Title="Watchtower notification",Topmost=true,ShowActivated=false,ShowInTaskbar=false,WindowStyle=WindowStyle.None,
                ResizeMode=ResizeMode.NoResize,Width=428,SizeToContent=SizeToContent.Height,Background=new SolidColorBrush(Color.FromRgb(22,30,39)),
                Foreground=Brushes.White,Content=new Border { Child=box,BorderBrush=red,BorderThickness=new Thickness(1) },
                Left=verify?SystemParameters.VirtualScreenLeft-1800:bounds.Right-450,Top=bounds.Top+20 };
            open.Click+=(_,_)=>
            {
                popup?.Close();
                if(e.Source is not ("Hardware" or "Port activity")){ShowAlerts();return;}
                Restore();
                if(panels.FirstOrDefault() is { } main)Send(main,JsonSerializer.Serialize(new {navigate=e.Source=="Hardware"?"hardware":"pulse"}));
            };
            dismiss.Click+=(_,_)=>popup?.Close();
            popup.Closed+=(_,_)=>popup=null;
            popup.Show();
        }));
    }
    public async void Open(PanelWindow w,SavedWindow? layout=null,string? guideTopic=null)
    {
        try
        {
            bool guide=guideTopic!=null;
            if(guide)w.Closed+=(_,_)=>guideWindow=null;
            else{
                panels.Add(w);
                w.Closed+=(_,_)=>panels.Remove(w);
            }
            if(verify)
            {
                if(!w.ShowActivated && w.WindowState==WindowState.Maximized)
                    throw new InvalidOperationException("A non-activating companion must open in a normal window.");
                w.ShowActivated=false;
                w.ShowInTaskbar=false;
                w.WindowState=WindowState.Normal;
                w.WindowStartupLocation=WindowStartupLocation.Manual;
                w.Left=SystemParameters.VirtualScreenLeft-1800;
                w.Top=SystemParameters.VirtualScreenTop;
            }
            if(layout!=null)w.WindowState=WindowState.Normal;
            w.Show();
            if(layout!=null)Place(w,layout);
            var core=await ConnectView(w,environment,guideTopic);
            if(core==null)return;
            // Do not run dialogs or a nested message loop inside a WebView callback.
            core.WebMessageReceived+=(_,e)=>
            {
                if(e.Source!=Home)return;
                var raw=e.WebMessageAsJson;
                w.Dispatcher.InvokeAsync(()=>{ if(Trusted(w))Receive(w,raw); });
            };
            w.StateChanged+=(_,_)=>SetVisibility(w);
            w.IsVisibleChanged+=(_,_)=>SetVisibility(w);
            core.Navigate(Home);
#if DEBUG
            if (verify && w==Application.Current.MainWindow) await Verify(w);
#endif
        }
        catch(Exception ex)
        {
            if (w.ClosedAlready) return;
            if (verify) { Environment.ExitCode=1;File.WriteAllText("artifacts/error.txt",ex.ToString()); }
            else MessageBox.Show("Dashboard failed to load. Check Microsoft Edge WebView2 Runtime.\n"+ex.GetBaseException().Message,"Watchtower");
            w.Close();
        }
    }
    async void Receive(PanelWindow window,string raw)
    {
        if (raw.Length>64000) return;
        int id=0;
        string result;
        try
        {
            using var d=JsonDocument.Parse(raw);
            var msg=d.RootElement;
            id=msg.GetProperty("id").GetInt32();
            var data=await Handle(window,msg.GetProperty("cmd").GetString()!,msg.GetProperty("data"));
            result=await Task.Run(()=>JsonSerializer.Serialize(new { id,data },Json));
        }
        catch(Exception e) { result=JsonSerializer.Serialize(new { id,error=e.GetBaseException().Message }); }
        Send(window,result);
    }
    async Task<object?> Handle(PanelWindow w,string cmd,JsonElement p)
    {
        string Str(string name)=>p.GetProperty(name).GetString()!;
        switch(cmd)
        {
            case "documentation":await ShowGuide(Str("topic"));return null;
            case "cookieBatch":return await ReviewBatch(w,p);
            case "cookieBatchState":return cookies.BatchState(Str("store"));
            case "cookieReviewed":cookies.Acknowledge(p.GetProperty("at").GetInt64());return null;
            case "cookieSnapshot":return await Task.Run(()=>cookies.Snapshot(Str("store"),p.GetProperty("version").GetInt64()));
            case "cookieScan":await Task.Run(()=>cookies.Scan(true));return "Browser discovery and disk check complete.";
            case "cookieWatch":cookies.Watch(Str("store"),Str("key"),p.TryGetProperty("disk",out var diskId)?diskId.GetString():null,p.TryGetProperty("paired",out var paired)?paired.GetString():null);return null;
            case "cookieRemove":{
                var target=cookies.Target(Str("store"),Str("key"));
                var item=target.Row;
                if(!Yes(w,$"Remove one cookie from {target.Label}?\n\nSite: {item.Domain}\nName: {item.Name}\nContext: {item.Partition}\n\nThis can sign you out or reset consent and opt-out settings. The site can set it again. This cannot be undone."))return "Removal cancelled.";
                var check=cookies.Target(Str("store"),Str("key"));
                if(check.Link!=target.Link||!ReferenceEquals(check.Row,item))return "This record changed. Review it again.";
                return await target.Link.Remove(item.Key);
            }
            case "cookieRules":
                if(!Yes(w,"Download Disconnect’s domain categories from raw.githubusercontent.com? No browser data is sent. The list is licensed CC BY-NC-SA 4.0 for non-commercial use. See the cookie guide for terms."))return "Download cancelled.";
                return await Task.Run(cookies.RefreshCatalog);
            case "cookieLink":
                bool enable=p.GetProperty("enable").GetBoolean();
                if(!Yes(w,enable?"Allow the browser add-on to connect to Watchtower "+Program.Release+" on this PC? This replaces the connection to any older copy. You will still need to enable the add-on in your browser. No cookies will be removed.":"Disconnect live profiles and remove Watchtower’s per-user messaging registrations? Remove the add-on separately in each browser."))return "No changes made.";
                cookies.Configure(enable);
                return enable?"Watchtower is ready. Continue in your browser.":"Browser connection disabled.";
            case "cookieSetup":
                return new{enabled=verify||CookieBridge.Enabled(dir),location=verify?"Test path":CookieBridge.Location(Str("family"))};
            case "cookieCopy":{
                var family=Str("family");
                var text=Str("part")=="path"?CookieBridge.Location(family):family switch{
                    "Edge"=>"edge://extensions/", "Firefox"=>"about:debugging#/runtime/this-firefox",
                    "Chrome"=>"chrome://extensions/", "Brave"=>"brave://extensions/",
                    _=>throw new InvalidOperationException("Choose a supported browser.")};
                Clipboard.SetText(text);
                return "Copied. Paste with Ctrl+V in "+family+".";
            }
            case "cookiePlan":{
                var storeId=Str("store");var key=Str("key");
                var matches=cookies.Candidates(storeId,key);
                if(verify)return new{running=true,matches};
                var item=cookies.Saved(storeId,key,Str("revision"));
                if(item==null)return new{absent=true};
                return new{running=CookieDisk.Running(item.Store),matches};
            }
            case "cookieSavedRemove":{
                var item=cookies.Saved(Str("store"),Str("key"),Str("revision"));
                if(item==null)return "The cookie was already absent.";
                if(CookieDisk.Running(item.Store))return "Close the browser first. No changes made.";
                var c=item.Row;
                if(!Yes(w,$"Remove this saved cookie permanently?\n\nProfile: {item.Store.Label}\nSite: {c.Domain}\nName: {c.Name}\nContext: {c.Partition}\n\nWatchtower will change one record in the closed browser’s cookie database. This may sign you out or reset privacy choices. Keep the browser closed until the result appears."))return "Removal cancelled.";
                return await Task.Run(()=>cookies.RemoveSaved(item));
            }
            case "cookieCandidates":return cookies.Candidates(Str("store"),Str("key"));
            case "init": return new {view=w.View,main=w==Application.Current.MainWindow,pinned=w.Topmost,version=Program.Release,companion=engine.Companion};
            case "view":
                if(Views.Contains(Str("view"))) w.View=Str("view");
                return null;
            case "layout":
                SaveLayout();
                return $"Saved {panels.Count} window(s) for the next launch";
            case "forgetLayout":
                File.Delete(LayoutFile);
                return "Next launch will open one overview window";
            case "testPopup":
                if(popup!=null)return "An alert is already open";
                OnAlarm(new(0,DateTimeOffset.Now.ToUnixTimeMilliseconds(),"System","test","Notification test",
                    "This is a manual test. No alert was recorded. The live monitor continues in the background.",null,null,null,false));
                return "Test notification sent";
            case "read":
                var q=p.GetProperty("query").Deserialize<Query>(Json)!;
                var seconds=p.GetProperty("seconds").GetInt32();
                var end=p.GetProperty("end").GetInt64();
                if(q.View is "health" or "defence")Measure(w);
                return await Task.Run(()=>Dashboard(q,seconds,end));
            case "preferences": return new { config=engine.Options, startup=Settings.AutoStart, directory=dir,companion=engine.Companion };
            case "save":
                engine.RequireOwner();
                var next=p.GetProperty("config").Deserialize<Settings>(Json)!.Validate();
                if (next.Days<engine.Options.Days && !Yes(w,$"Remove history older than {next.Days} days? This cannot be undone.")) throw new OperationCanceledException("No changes saved.");
                bool startup=p.GetProperty("startup").GetBoolean();
                if (startup!=Settings.AutoStart) Settings.AutoStart=startup;
                engine.Apply(next);
                return "Preferences saved";
            case "folder":
                var dialog=new Microsoft.Win32.OpenFolderDialog { Title="Monitor file changes in this local folder" };
                return dialog.ShowDialog(w)==true ? dialog.FolderName:null;
            case "review":
                engine.RequireOwner();
                await Task.Run(()=>engine.History.Review(p.GetProperty("entry").GetInt64()));
                return "Marked as reviewed";
            case "lookup": return await engine.Intel.Lookup(Str("ip"));
            case "versions": return await VersionCheck.CheckAsync();
            case "download":
                engine.RequireOwner();
                if(!Yes(w,"Download the IPv4 and IPv6 DROP lists from www.spamhaus.org? No observed addresses are sent.\n\nUse is subject to The Spamhaus Project DROP terms at https://www.spamhaus.org/blocklists/drop-fair-use-policy/.")) return "Download cancelled";
                var status=await engine.Intel.Refresh();
                engine.Enqueue(new("System","info","Spamhaus DROP refreshed",status));
                return status;
            case "signatures":
                if(updating) return "A Defender update is already in progress";
                if(!Yes(w,"Ask the installed Microsoft Defender client to update security intelligence now using its configured sources?")) return "Update cancelled";
                updating=true;
                try {
                    var update=await ProtectionSensor.UpdateSignaturesAsync();
                    engine.Enqueue(new("Defender","info","Signature update requested",update));
                    return update;
                } finally { updating=false;engine.RefreshProtection(); }
            case "export":
                var pick=new Microsoft.Win32.SaveFileDialog { Filter="JSON records|*.json",DefaultExt=".json",FileName="Watchtower-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+".json" };
                if(pick.ShowDialog(w)!=true) return "Export cancelled";
                if(!pick.FileName.EndsWith(".json",StringComparison.OrdinalIgnoreCase) || Path.GetFullPath(pick.FileName).StartsWith(Path.TrimEndingDirectorySeparator(dir)+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Choose a new JSON file outside the Watchtower data folder.");
                var filter=p.GetProperty("query").Deserialize<Query>(Json)!;
                if(filter.View is not ("journal" or "network" or "files" or "remote" or "alerts" or "transfers")) throw new ArgumentException();
                var rows=await Task.Run(()=>engine.History.Read(filter,150));
                await using(var target=new FileStream(pick.FileName,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    await JsonSerializer.SerializeAsync(target,rows,Json);
                return "Exported current page";
            case "pop":
                string view=Str("view");
                if(Views.Contains(view) && panels.Count<15) Open(new(view,false));
                else throw new InvalidOperationException("Close a detached window first.");
                return null;
            case "tray": w.Hide(); return null;
            case "pin": return w.Topmost=!w.Topmost;
            default: return await DefenceCommand(w,cmd,p);
        }
    }
    static bool Yes(Window parent,string prompt) => MessageBox.Show(parent,prompt,"Watchtower",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes;
    public void Dispose()
    {
        cookies.Dispose();
        engine.Alarm-=OnAlarm;
        tray.Visible=false;
        tray.Dispose();
    }
}
