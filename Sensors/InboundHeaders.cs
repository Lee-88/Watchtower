using System.Buffers.Binary;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;
namespace Watchtower;

// Optional installed Npcap. No promiscuous capture, packet injection, file capture or DNS.
internal sealed class InboundHeaders
{
    const string Library="WatchtowerInstalledNpcap";
    [StructLayout(LayoutKind.Sequential)] struct Filter { public uint Count; public nint Code; }
    [DllImport(Library)] static extern nint pcap_open_live(string device,int snap,int promisc,int timeout,byte[] error);
    [DllImport(Library)] static extern int pcap_datalink(nint h);
    [DllImport(Library)] static extern int pcap_compile(nint h,out Filter program,string expression,int optimize,uint mask);
    [DllImport(Library)] static extern void pcap_freecode(ref Filter program);
    [DllImport(Library)] static extern int pcap_setfilter(nint h,ref Filter program);
    [DllImport(Library)] static extern int pcap_setnonblock(nint h,int on,byte[] error);
    [DllImport(Library)] static extern int pcap_next_ex(nint h,out nint header,out nint data);
    [DllImport(Library)] static extern void pcap_close(nint h);
    [DllImport(Library)] static extern int pcap_stats(nint h,[Out] uint[] stats);
    static InboundHeaders()
    {
        NativeLibrary.SetDllImportResolver(typeof(InboundHeaders).Assembly,(name,assembly,_)=>name!=Library?0:
            NativeLibrary.Load(Path.Combine(Environment.SystemDirectory,"Npcap","wpcap.dll"),assembly,
                DllImportSearchPath.UseDllDirectoryForDependencies|DllImportSearchPath.System32));
    }
    internal volatile Health Status=new("Inbound headers","off","Checking installed Npcap…");
    internal static IPAddress Plain(IPAddress ip)=>new(ip.GetAddressBytes());
    static bool Usable(IPAddress ip)=>!IPAddress.IsLoopback(ip)&&!ip.IsIPv6Multicast&&!ip.Equals(IPAddress.Any)&&!ip.Equals(IPAddress.IPv6Any)&&!ip.Equals(IPAddress.Broadcast);
    internal static PortHit? Parse(ReadOnlySpan<byte> data,HashSet<IPAddress> local,long at)
    {
        if(data.Length<34)return null;
        int type=BinaryPrimitives.ReadUInt16BigEndian(data[12..]);
        var packet=data[14..];
        bool v6=type==0x86dd;
        if(!v6&&type!=0x800 || packet.Length<(v6?40:20) || packet[0]>>4!=(v6?6:4))return null;
        int offset=v6?40:(packet[0]&15)*4;
        if(offset<20||!v6&&(BinaryPrimitives.ReadUInt16BigEndian(packet[6..])&0x1fff)!=0)return null;
        int proto=packet[v6?6:9];
        if(proto is not (6 or 17)||packet.Length<offset+(proto==6?14:8))return null;
        var source=new IPAddress(packet.Slice(v6?8:12,v6?16:4));
        var dest=new IPAddress(packet.Slice(v6?24:16,v6?16:4));
        if(!local.Contains(dest)||local.Contains(source)||!Usable(source))return null;
        var transport=packet[offset..];
        int port=BinaryPrimitives.ReadUInt16BigEndian(transport[2..]);
        if(port==0)return null;
        if(proto==6)
        {
            // Exclude replies, including SYN/ACK and resets. Accept unusual flag probes.
            int flags=transport[13]&63;
            if(flags is not (2 or 1 or 0 or 41))return null;
        }
        else if(port>=49152)return null;
        return new(at,AddressPolicy.Normalize(source),port,proto==6?"TCP":"UDP","arrival","");
    }
    sealed class Source:IDisposable
    {
        internal nint Handle;
        internal uint Lost;
        internal string Key="";
        internal readonly byte[] Prefix=new byte[68];
        internal readonly uint[] Counters=new uint[16];
        public void Dispose(){if(Handle!=0){pcap_close(Handle);Handle=0;}}
    }
    static Source Open(string id,string targets)
    {
        var error=new byte[256];
        var s=new Source{Key=targets,Handle=pcap_open_live(@"\Device\NPF_"+id,68,0,200,error)};
        if(s.Handle==0)throw new IOException("Adapter access unavailable");
        try
        {
            if(pcap_datalink(s.Handle)!=1||pcap_setnonblock(s.Handle,1,error)!=0)throw new IOException();
            string filter="("+targets+") and ((ip and ((tcp and (tcp[13] & 0x16 = 2 or tcp[13] & 0x17 = 1 or tcp[13] & 0x3f = 0)) or (udp and udp[2:2] < 49152))) or "+
                "(ip6 and ((ip6[6] = 6 and (ip6[53] & 0x16 = 2 or ip6[53] & 0x17 = 1 or ip6[53] & 0x3f = 0)) or (ip6[6] = 17 and ip6[42:2] < 49152))))";
            if(pcap_compile(s.Handle,out var program,filter,1,uint.MaxValue)!=0)throw new IOException();
            try{if(pcap_setfilter(s.Handle,ref program)!=0)throw new IOException();}
            finally{pcap_freecode(ref program);}
            return s;
        }
        catch{s.Dispose();throw;}
    }
    internal async Task Run(PortActivity pulse,CancellationToken stop)
    {
        var handles=new Dictionary<string,Source>();
        var local=new HashSet<IPAddress>();
        long next=0;
        int expected=0;
        long lost=0;
        try
        {
            if(!File.Exists(Path.Combine(Environment.SystemDirectory,"Npcap","wpcap.dll"))||
                Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\npcap\Parameters","AdminOnly",1) is not 0)
            {
                Status=new("Inbound headers","limited","Npcap absent or restricted. Using socket samples and available Windows events.");
                return;
            }
            while(!stop.IsCancellationRequested)
            {
                if(Environment.TickCount64>=next)
                {
                    next=Environment.TickCount64+30000;
                    var adapters=NetworkInterface.GetAllNetworkInterfaces()
                        .Where(n=>n.OperationalStatus==OperationalStatus.Up&&n.NetworkInterfaceType!=NetworkInterfaceType.Loopback&&Guid.TryParse(n.Id,out _))
                        .Select(n=>(Id:Guid.Parse(n.Id).ToString("B").ToUpperInvariant(),Ips:n.GetIPProperties().UnicastAddresses.Select(a=>Plain(a.Address)).Where(Usable).ToArray()))
                        .Where(n=>n.Ips.Length>0).ToArray();
                    local=adapters.SelectMany(x=>x.Ips).ToHashSet();
                    pulse.Local=local;
                    expected=adapters.Length;
                    var desired=adapters.Take(24).ToDictionary(a=>a.Id,a=>string.Join(" or ",a.Ips.Select(ip=>"dst host "+ip)));
                    foreach(var key in handles.Keys.ToArray())
                        if(!desired.TryGetValue(key,out var v)||handles[key].Key!=v){handles[key].Dispose();handles.Remove(key);}
                    foreach(var (id,targets) in desired)
                    {
                        if(handles.ContainsKey(id))continue;
                        try{handles[id]=Open(id,targets);}catch(IOException){}
                    }
                }
                foreach(var (id,s) in handles.ToArray())
                {
                    for(int i=0;i<1024;i++)
                    {
                        int rc=pcap_next_ex(s.Handle,out var header,out var data);
                        if(rc==0)break;
                        if(rc<0){s.Dispose();handles.Remove(id);break;}
                        int len=Marshal.ReadInt32(header,8);
                        if(len<34||len>s.Prefix.Length)continue;
                        Marshal.Copy(data,s.Prefix,0,len);
                        long stamp=(long)Marshal.ReadInt32(header)*1000+Marshal.ReadInt32(header,4)/1000;
                        var hit=Parse(s.Prefix.AsSpan(0,len),local,stamp);
                        Array.Clear(s.Prefix);
                        if(hit!=null)pulse.Queue(hit);
                    }
                    if(s.Handle!=0&&pcap_stats(s.Handle,s.Counters)==0)
                    {
                        if(s.Counters[1]>=s.Lost)lost+=s.Counters[1]-s.Lost;
                        s.Lost=s.Counters[1];
                    }
                }
                Status=new("Inbound headers",expected>0&&handles.Count==expected&&lost==0?"ok":"limited",
                    $"Npcap · {handles.Count} of {expected} active IP adapters · {lost:N0} driver drops. Inbound TCP starts, unusual flags and UDP below port 49152.");
                await Task.Delay(350,stop);
            }
        }
        catch(OperationCanceledException) when(stop.IsCancellationRequested){}
        catch(Exception e){Status=new("Inbound headers","limited","Header feed unavailable ("+e.GetType().Name+"). Windows sources continue.");}
        finally{foreach(var s in handles.Values)s.Dispose();}
    }
}
