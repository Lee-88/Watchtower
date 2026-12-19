using System.Text.Json;
using System.Net.NetworkInformation;
namespace Watchtower;

// Optional user-provided Suricata EVE alert stream. No downloads, log writes or engine launch.
internal sealed class IdsFeed
{
    internal volatile Health Status=new("IDS alerts","off","Optional Suricata feed not connected.");
    internal static PortHit? Parse(ReadOnlyMemory<byte> line,HashSet<IPAddress> local,long now)
    {
        try
        {
            using var doc=JsonDocument.Parse(line,new(){MaxDepth=24});
            var r=doc.RootElement;
            if(r.GetProperty("event_type").GetString()!="alert"||
               !IPAddress.TryParse(r.GetProperty("src_ip").GetString(),out var src)||
               !IPAddress.TryParse(r.GetProperty("dest_ip").GetString(),out var dst))return null;
            if(src.IsIPv4MappedToIPv6)src=src.MapToIPv4();
            if(dst.IsIPv4MappedToIPv6)dst=dst.MapToIPv4();
            if(!local.Contains(dst)||local.Contains(src)||IPAddress.IsLoopback(src)||src.Equals(IPAddress.Any)||src.Equals(IPAddress.IPv6Any))return null;
            var proto=r.GetProperty("proto").GetString();
            if(proto is not ("TCP" or "UDP")||!r.GetProperty("dest_port").TryGetInt32(out int port)||port is <1 or >65535)return null;
            var alert=r.GetProperty("alert");
            if(!alert.GetProperty("signature_id").TryGetUInt32(out uint id))return null;
            string name=AuditRules.Clean(alert.GetProperty("signature").GetString()??"",120);
            return new(now,AddressPolicy.Normalize(src),port,proto,"signature",$"SID {id} · {name}");
        }
        catch(Exception e) when(e is JsonException or InvalidOperationException or KeyNotFoundException or FormatException){return null;}
    }
    internal async Task Run(string directory,PortActivity pulse,CancellationToken stop)
    {
        var path=Path.Combine(directory,"suricata-alerts.json");
        long offset=-1,birth=0;
        byte[] buffer=new byte[131072],line=new byte[65536];
        int used=0;
        bool skip=false;
        int delay=0;
        while(!stop.IsCancellationRequested)
        {
            if(delay!=0)await Task.Delay(delay,stop);
            delay=10000;
            try
            {
                var f=new FileInfo(path);
                if(!f.Exists){Status=new("IDS alerts","off","Optional Suricata feed not connected.");continue;}
                if((f.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException();
                using var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
                delay=2000;
                if(offset<0||birth!=f.CreationTimeUtc.Ticks||offset>stream.Length)
                {
                    // Start at the end. Never re-issue historical alarms on restart or rotation.
                    offset=stream.Length;birth=f.CreationTimeUtc.Ticks;used=0;skip=false;
                }
                Status=new("IDS alerts","ok","Suricata log attached · engine activity unverified.");
                if(offset==stream.Length)continue;
                if(stream.Length-offset>buffer.Length)
                {
                    offset=stream.Length-buffer.Length;used=0;skip=true;
                    Status=new("IDS alerts","limited","Suricata log burst · some alerts omitted.");
                }
                var local=NetworkInterface.GetAllNetworkInterfaces().SelectMany(n=>n.GetIPProperties().UnicastAddresses)
                    .Select(a=>InboundHeaders.Plain(a.Address)).ToHashSet();
                stream.Position=offset;
                int count=stream.Read(buffer);offset+=count;
                for(int i=0;i<count;i++)
                {
                    if(buffer[i]==10)
                    {
                        if(!skip && used>0 && Parse(line.AsMemory(0,used),local,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()) is {} hit)pulse.Queue(hit);
                        skip=false;used=0;
                    }
                    else if(used>=line.Length)skip=true;
                    else if(!skip)line[used++]=buffer[i];
                }
            }
            catch(Exception){Status=new("IDS alerts","limited","Suricata log unavailable. Retrying.");}
        }
    }
}
