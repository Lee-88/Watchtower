using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Watchtower;

internal static class CookieBridge
{
    const string Host="com.watchtower.cookies";
    const string Origin="chrome-extension://fkghhkielkhifhjbnaikbahbbcnhhnfo/";
    const string Firefox="cookie-monitor@watchtower.local";
    static readonly string Channel="Watchtower.CookieMetadata."+Program.Release;
    static readonly string[] Browsers=[@"Google\Chrome",@"Microsoft\Edge",@"Chromium",@"BraveSoftware\Brave-Browser","Mozilla"];
    static string Reg(string browser)=>$@"Software\{browser}\NativeMessagingHosts\{Host}";
    static string Manifest(string dir,string browser)=>Path.Combine(dir,browser=="Mozilla"?"cookies-firefox.json":"cookies-chrome.json");
    internal static bool Enabled(string dir)=>Browsers.All(b=>Registered(dir,b));
    internal static bool Registered(string dir,string browser){
        try{
            var file=Manifest(dir,browser);
            if(Registry.GetValue(@"HKEY_CURRENT_USER\"+Reg(browser),"","") as string!=file)return false;
            using var doc=JsonDocument.Parse(LocalFile.Read(file,16384));
            return string.Equals(doc.RootElement.GetProperty("path").GetString(),Environment.ProcessPath,StringComparison.OrdinalIgnoreCase);
        }catch(Exception){return false;}
    }
    public static string Location(string family){
        var folder=Path.Combine(AppContext.BaseDirectory,"BrowserLink",family=="Firefox"?"Firefox":"Chromium");
        var file=Path.Combine(folder,"manifest.json");
        if(!File.Exists(file)||!File.Exists(Path.Combine(folder,"worker.js")))throw new InvalidOperationException("The add-on files are missing. Extract the full Watchtower ZIP before continuing.");
        return family=="Firefox"?file:folder;
    }
    internal static void Configure(string dir,bool enable)
    {
        foreach(var browser in Browsers)
        {
            var file=Manifest(dir,browser);
            using var old=Registry.CurrentUser.OpenSubKey(Reg(browser));
            if(old!=null && old.GetValue("") as string!=file)throw new InvalidOperationException("Unexpected host registration. No replacement attempted.");
            if(!enable){if(old!=null)Registry.CurrentUser.DeleteSubKey(Reg(browser),false);continue;}
            var data=new Dictionary<string,object> {["name"]=Host,["description"]="Watchtower cookie metadata",["path"]=Environment.ProcessPath!,["type"]="stdio"};
            if(browser=="Mozilla")data["allowed_extensions"]=new[]{Firefox};
            else data["allowed_origins"]=new[]{Origin};
            LocalFile.Write(file,JsonSerializer.Serialize(data));
            using var key=Registry.CurrentUser.CreateSubKey(Reg(browser));
            key.SetValue("",file);
        }
    }

    [DllImport("kernel32.dll")] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint id);
    [DllImport("kernel32.dll")] static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint id);
    static bool Peer(PipeStream pipe,bool server)
    {
        uint id;
        if(!(server?GetNamedPipeClientProcessId(pipe.SafePipeHandle,out id):GetNamedPipeServerProcessId(pipe.SafePipeHandle,out id)))return false;
        using var p=Process.GetProcessById((int)id);
        return string.Equals(p.MainModule?.FileName,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase);
    }
    public static bool IsHost(string[] args)=>args.Length>0 && (args[0]==Origin || (args.Length>1 && args[1]==Firefox));
    // A browser-launched instance only relays framed messages to the running desktop.
    public static void Relay()
    {
        try {
            using var pipe=new NamedPipeClientStream(".",Channel,PipeDirection.InOut,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
            pipe.Connect(1200);
            if(!Peer(pipe,false))return;
            using var input=Console.OpenStandardInput();
            using var output=Console.OpenStandardOutput();
            var up=Task.Run(()=>input.CopyTo(pipe,16384));
            var down=Task.Run(async ()=>{
                while(true){
                    var message=await Read(pipe,CancellationToken.None);
                    await Write(output,message,CancellationToken.None);
                }
            });
            Task.WaitAny(up,down);
        }catch(Exception){ /* Browser disconnect or no local desktop. */ }
    }
    internal static async Task<byte[]> Read(Stream s,CancellationToken ct)
    {
        var header=new byte[4];await s.ReadExactlyAsync(header,ct);
        int size=BitConverter.ToInt32(header);
        if(size is <2 or >8_000_000)throw new InvalidDataException();
        var buf=new byte[size];await s.ReadExactlyAsync(buf,ct);return buf;
    }
    static async Task Write(Stream s,byte[] buf,CancellationToken ct)
    {
        await s.WriteAsync(BitConverter.GetBytes(buf.Length),ct);
        await s.WriteAsync(buf,ct);await s.FlushAsync(ct);
    }
    public static async Task Serve(CookieMonitor monitor,CancellationToken ct)
    {
        while(!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? listener=null;
            try {
                listener=new(Channel,PipeDirection.InOut,16,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
                await listener.WaitForConnectionAsync(ct);
                _=Session(listener,monitor,ct);
            }catch(Exception){listener?.Dispose();if(!ct.IsCancellationRequested)await Task.Delay(1000);}
        }
    }
    internal sealed record Packet(string Browser,string Profile,CookieMeta[]? Rows,CookieMeta? Change,bool Removed,string? Result);
    internal sealed class Link(Stream pipe,CancellationToken ct)
    {
        readonly SemaphoreSlim writeLock=new(1);
        TaskCompletionSource<string>? pending;
        bool uncertain;
        public async Task<string> Remove(string key,bool more=false)
        {
            if(!await writeLock.WaitAsync(0))return "Another request is in progress.";
            try {
                // A late reply from an older add-on must never confirm a different deletion.
                if(uncertain)return "Reconnect the browser add-on before trying another removal.";
                pending=new(TaskCreationOptions.RunContinuationsAsynchronously);
                await Write(pipe,JsonSerializer.SerializeToUtf8Bytes(new{remove=key,more,deadline=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()+8000}),ct);
                return await pending.Task.WaitAsync(TimeSpan.FromSeconds(10),ct);
            }catch(Exception){uncertain=true;return "Removal unconfirmed. Check the browser before trying again.";}
            finally{pending=null;writeLock.Release();}
        }
        public void Result(string result)=>pending?.TrySetResult(result=="ok"?"Browser confirmed removal.":"Browser could not safely remove that exact cookie. Refresh or use browser settings.");
    }
    static async Task Session(NamedPipeServerStream pipe,CookieMonitor monitor,CancellationToken ct)
    {
        using(pipe)
        {
            var link=new Link(pipe,ct);
            try{
                if(!Peer(pipe,true))return;
                while(!ct.IsCancellationRequested){
                    var msg=JsonSerializer.Deserialize<Packet>(await Read(pipe,ct),Desktop.Json)!;
                    if(msg.Result!=null)link.Result(msg.Result);
                    else monitor.Receive(link,msg);
                }
            }catch(Exception){ /* Reject malformed frames and release disconnected sources. */ }
            finally{monitor.Drop(link);}
        }
    }
}
