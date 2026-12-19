namespace Watchtower;

// Count actual newly observed inbound sessions, never probe the peer.
internal sealed class InboundPattern
{
    sealed class Peer
    {
        public DateTimeOffset Last, NextNotice;
        public Dictionary<int,DateTimeOffset> Ports = [];
    }
    readonly Dictionary<string,Peer> peers = [];
    public bool Observe(string address, int port, DateTimeOffset now)
    {
        if(!peers.TryGetValue(address,out var peer))
        {
            if(peers.Count>=2048) peers.Remove(peers.MinBy(pair=>pair.Value.Last).Key);
            peers[address]=peer=new();
        }
        peer.Last=now;
        if(now<peer.NextNotice)return false;
        foreach(var stale in peer.Ports.Where(x=>now-x.Value>TimeSpan.FromSeconds(60)).ToArray())
            peer.Ports.Remove(stale.Key);
        peer.Ports[port]=now;
        if(peer.Ports.Count<6)return false;
        peer.NextNotice=now.AddMinutes(5);
        peer.Ports.Clear();
        return true;
    }
}
