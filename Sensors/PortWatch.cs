using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Watchtower;

internal sealed record PortSnapshot(long? SavedAt, string? Problem, List<SocketRow> Rows, List<int> Changes, bool Available);
internal sealed record PortReference(long SavedAt,string[] Keys);

/// A port number alone never establishes reachability or the identity of an app.
/// Only compare non-loopback TCP listeners. UDP bindings include ephemeral clients.
internal sealed class PortWatch
{
    readonly string file;
    readonly object gate = new();
    HashSet<string>? baseline;
    HashSet<string> previous=[];
    HashSet<string> notified=[];
    long? saved;
    string? problem;
    public volatile PortSnapshot Current=new(null,null,[],[],false);

    public PortWatch(string dir)
    {
        file=Path.Combine(dir,"port-reference.json");
        if(!File.Exists(file))return;
        try
        {
            var data=JsonSerializer.Deserialize<PortReference>(LocalFile.Read(file,640000))!;
            if (data.Keys.Length>8192 || data.Keys.Any(k=>k.Length!=64 || !k.All(char.IsAsciiHexDigit)))throw new InvalidDataException();
            baseline=new(data.Keys,StringComparer.Ordinal);
            saved=data.SavedAt;
        }
        catch { problem="Saved comparison could not be read. Review the listeners before saving a new reference."; }
    }
    static string? Key(SocketRow row)
    {
        if(row.Direction!="listen"||row.Protocol!="TCP"||!IPAddress.TryParse(row.LocalIp,out var ip))return null;
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        if(IPAddress.IsLoopback(ip))return null;
        // Compare scope and family without storing DHCP addresses or process paths.
        string scope=ip.Equals(IPAddress.Any)||ip.Equals(IPAddress.IPv6Any)?"any":"interface";
        var key=$"{ip.AddressFamily}|{scope}|{row.LocalPort}|{(row.Path??row.Process).ToUpperInvariant()}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
    }

    public void Observe(NetworkSnapshot snapshot, Action<Finding> report)
    {
        var rows=snapshot.Sockets.Where(s=>s.Direction is "listen" or "bound").ToList();
        bool available=snapshot.Health.Any(h=>h.Name=="Connections"&&h.State=="ok");
        lock(gate)
        {
            List<int> changed=[];
            if(available)
            {
                var keys=rows.Select(Key).ToArray();
                var now=keys.OfType<string>().ToHashSet(StringComparer.Ordinal);
                baseline??=now;
                for(int i=0;i<rows.Count;i++)
                {
                    string? key=keys[i];
                    if(key==null||baseline.Contains(key)||!previous.Contains(key))continue;
                    changed.Add(i);
                    if(notified.Count>=8192)notified.Clear();
                    if(!notified.Add(key))continue;
                    var r=rows[i];
                    report(new("Network","notice","New TCP listener",
                        $"{r.Process} · local TCP port {r.LocalPort} · New since the comparison. Check recent app starts and updates. Firewall rules still apply.",
                        Process:r.Process,Path:r.Path,Key:"listener-"+key));
                }
                previous=now;
            }
            Current=new(saved,problem,rows,changed,available);
        }
    }

    public void Save()
    {
        lock(gate)
        {
            if(!Current.Available || previous.Count>8192) throw new InvalidOperationException("Wait for a complete socket reading before saving.");
            var data=new PortReference(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),previous.ToArray());
            LocalFile.Write(file,JsonSerializer.Serialize(data));
            baseline=previous;
            saved=data.SavedAt;
            problem=null;
            notified.Clear();
            Current=new(saved,null,Current.Rows,[],true);
        }
    }
}
