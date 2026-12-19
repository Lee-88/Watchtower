namespace Watchtower;

/// The exclusive v1 protocol is also used for later releases. Only the owner
/// can change the activity database. No process is killed during upgrades.
internal sealed class CollectorSlot : IDisposable
{
    readonly string directory;
    FileStream? lease;
    History? previous;
    volatile History active;
    volatile bool owner;
    internal bool Companion => !owner;
    internal History Current => active;

    internal CollectorSlot(string directory)
    {
        this.directory=directory;
        Directory.CreateDirectory(directory);
        lease=Acquire();
        try
        {
            if(lease!=null) { active=new History(directory);owner=true; }
            else active=History.Observe(directory);
        }
        catch { lease?.Dispose();throw; }
    }

    FileStream? Acquire()
    {
        try
        {
            return new FileStream(Path.Combine(directory,"monitor.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
        }
        catch(IOException e) when ((e.HResult&0xffff) is 32 or 33) { return null; }
    }

    // The single polling worker performs promotion. Retain both reader handles
    // for any queries that were already in flight at the moment of promotion.
    internal bool TryPromote()
    {
        if(owner)return false;
        var candidate=Acquire();
        if(candidate==null)return false;
        try
        {
            var writer=new History(directory);
            previous=active;
            active=writer;
            lease=candidate;
            owner=true;
            return true;
        }
        catch { candidate.Dispose();throw; }
    }
    public void Dispose()
    {
        try { previous?.Dispose();active.Dispose(); }
        finally { lease?.Dispose(); }
    }
}
