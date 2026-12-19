using Watchtower;

public static class PortActivityTests
{
    static void Check(bool ok){if(!ok)throw new Exception("Port activity assertion failed.");}
    public static void Run()
    {
        long now=1800000000000;
        const string ip="192.0.2.1";
        List<Finding> alerts=[];
        var fields=new Dictionary<string,string>{{"Direction","%%14592"},{"SourceAddress","::ffff:192.0.2.1"},{"DestPort","445"},{"Protocol","6"},{"IpAddress",ip},{"LogonType","10"}};
        PortHit? Parse(int id)=>PortActivity.Decode(id,k=>fields.GetValueOrDefault(k),now);
        var block=Parse(5157)!;
        Check(block.Peer==ip&&block.Port==445&&block.Kind=="blocked");
        fields["Protocol"]="17";Check(Parse(5152)!.Transport=="UDP");
        fields["Direction"]="%%14593";Check(Parse(5157)==null);
        fields["Direction"]="%%14592";fields["SourceAddress"]="127.0.0.1";Check(Parse(5152)==null);
        var p=new PortActivity();
        SocketRow Row(int port,string direction="outbound")=>new("TCP","192.0.2.2",52000,ip,port,"Established",direction,15,"Example",null,false,DateTimeOffset.FromUnixTimeMilliseconds(now),"info");
        var web=Row(443);
        p.Poll([web],now,alerts.Add);
        p.Poll([web],now+1000,alerts.Add);
        Check(p.Current!.Active==1&&p.Current.Outbound.Sum()==0);
        p.Poll([web,Row(21)],now+2000,alerts.Add);
        Check(p.Current.Outbound.Sum()==1&&p.Current.Services.Length==2);
        for(int i=0;i<5;i++)p.Queue(block with {Port=80+i});
        p.Poll([],now+3000,alerts.Add);
        Check(alerts.Count==0);
        p.Queue(block);
        p.Poll([],now+4000,alerts.Add);
        Check(alerts.Count==1&&p.Current.Blocks.Sum()==6&&p.Current.Signals[0].Ports.Length==6);
        for(int i=0;i<25;i++)p.Queue(block);
        p.Poll([],now+5000,alerts.Add);
        Check(alerts.Count==1);
        for(int i=0;i<5;i++)p.Queue(Parse(4625)!);
        p.Poll([],now+6000,alerts.Add);
        Check(p.Current.Failures==5&&p.Current.Signals.Length==2&&alerts.Count==1);
        p.Poll([],now+910000,alerts.Add);
        Check(p.Current.Signals.Length==0&&p.Current.Services.Length==0);
        p.Poll(Enumerable.Range(2000,12).Select(i=>Row(i)).ToList(),now+912000,alerts.Add);
        Check(alerts.Count==1&&p.Current.Signals.Length==0);
        p=new();
        for(int i=0;i<20;i++)p.Queue(block);
        p.Poll([],now,alerts.Add);
        Check(alerts.Count==2);
        p=new();
        for(int i=0;i<6;i++)p.Queue(block with {Port=100+i,At=i==0?now-61000:now});
        p.Poll([],now,alerts.Add);
        Check(alerts.Count==2);
        for(int i=0;i<4200;i++)p.Queue(block);
        p.Poll([],now,alerts.Add);
        Check(p.Current!.Dropped==104);
        p=new();
        var local=System.Net.IPAddress.Parse("192.0.2.2");
        p.Local=[local];
        byte[] packet=new byte[68];
        packet[12]=8;packet[14]=0x45;packet[23]=6;
        System.Net.IPAddress.Parse(ip).GetAddressBytes().CopyTo(packet,26);
        local.GetAddressBytes().CopyTo(packet,30);
        packet[37]=80;packet[47]=2;
        var syn=InboundHeaders.Parse(packet,p.Local,now)!;
        Check(syn.Port==80&&syn.Peer==ip&&syn.Kind=="arrival");
        packet[47]=18;
        Check(InboundHeaders.Parse(packet,p.Local,now)==null);
        packet[47]=2;
        Check(InboundHeaders.Parse(packet,[],now)==null);
        Check(InboundHeaders.Parse(packet.AsSpan(0,30),p.Local,now)==null);
        packet[23]=17;
        Check(InboundHeaders.Parse(packet,p.Local,now)?.Transport=="UDP");
        packet[36]=255;
        Check(InboundHeaders.Parse(packet,p.Local,now)==null);
        packet[12]=0x86;packet[13]=0xdd;packet[14]=0x60;packet[20]=6;
        var local6=System.Net.IPAddress.Parse("2001:db8::2");
        System.Net.IPAddress.Parse("2001:db8::1").GetAddressBytes().CopyTo(packet,22);
        local6.GetAddressBytes().CopyTo(packet,38);
        packet[57]=22;packet[67]=2;
        Check(InboundHeaders.Parse(packet,[local6],now)?.Port==22);
        for(int i=1;i<=12;i++){
            p.Queue(syn with {Port=i,At=now+i*65000});
            p.Poll([],now+i*65000,alerts.Add);
        }
        Check(p.Current!.Signals.Single().Title.Contains("Gradual")&&p.Current.Sources.Single().Distinct==12);
        p.Queue(syn with {Kind="logon",Port=0,At=now+790000});
        p.Poll([],now+790000,alerts.Add);
        Check(alerts.Last().Severity=="critical");
        p=new(){Local=[local]};
        for(int i=1;i<=6;i++)p.Queue(syn with {Port=i,Peer=local.ToString()});
        p.Poll([],now,alerts.Add);
        Check(p.Current!.Sources.Length==0);
        var json="""{"event_type":"alert","src_ip":"192.0.2.1","dest_ip":"192.0.2.2","proto":"TCP","dest_port":443,"alert":{"signature_id":1,"signature":"test signal"}}"""u8.ToArray();
        Check(IdsFeed.Parse(json,[],now)==null&&IdsFeed.Parse(json,[local,System.Net.IPAddress.Parse(ip)],now)==null);
        var finding=IdsFeed.Parse(json,[local],now)!;
        p.Queue(finding);p.Queue(finding);p.Poll([],now,alerts.Add);
        Check(p.Current!.Signals.Single().Title.Contains("IDS"));
        p=new();
        p.Poll([],now,alerts.Add);
        var incoming=Row(15000,"inbound") with {LocalPort=443,State="SynReceived"};
        p.Poll([incoming],now+2000,alerts.Add);
        Check(p.Current!.Sources.Single().Connections==0);
        p.Poll([incoming with {State="Established"}],now+4000,alerts.Add);
        Check(p.Current!.Sources.Single().Connections==1&&p.Current.Inbound.Sum()==1);
        p=new();
        for(int i=0;i<6;i++)p.Queue(syn with {Port=100+i});
        p.Poll([],now,alerts.Add);
        Check(p.Current!.Signals.Single().Title.Contains("inbound")&&p.Current.Arrivals.Sum()==6);
        if(Environment.GetEnvironmentVariable("WATCHTOWER_HEADER_CHECK")=="1"){
            var sensor=new InboundHeaders();
            using var stop=new CancellationTokenSource(3000);
            sensor.Run(p,stop.Token).GetAwaiter().GetResult();
            Console.WriteLine(sensor.Status);
        }
    }
}

