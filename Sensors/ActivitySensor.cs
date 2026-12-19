using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace Watchtower;

/// Keyboard occupancy only. Never ask Windows for the raw keystroke body.
/// Coalesce all activity within a second, including key-up and repeats.
public sealed class ActivitySensor : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    struct Device { public ushort Page, Usage; public uint Flags; public nint Target; }
    [StructLayout(LayoutKind.Sequential)]
    struct Header { public uint Type, Size; public nint Device, Param; }
    [DllImport("user32.dll",SetLastError=true)]
    static extern bool RegisterRawInputDevices(Device[] devices,uint n,uint size);
    [DllImport("user32.dll")]
    static extern uint GetRawInputData(nint input,uint command,out Header header,ref uint size,uint headerSize);
    readonly HwndSource source;
    int active;
    long prior = -1;
    volatile bool enabled;
    public volatile Health Status = new("Keyboard activity","off","Opt in to count active seconds, without key values.");
    public ActivitySensor(Window host)
    {
        source = HwndSource.FromHwnd(new WindowInteropHelper(host).EnsureHandle())!;
        source.AddHook(Hook);
    }
    public void Configure(bool on)
    {
        if (on==enabled) return;
        var d = new Device { Page=1, Usage=6, Flags=on ? 0x100u:1u, Target=on ? source.Handle:0 };
        if (!RegisterRawInputDevices([d],1,(uint)Marshal.SizeOf<Device>()))
        {
            enabled=false;
            Status = new("Keyboard activity","error","Windows input registration failed.");
            return;
        }
        Interlocked.Exchange(ref active,0);
        enabled=on;
        Status = new("Keyboard activity",on?"ok":"off",on?"Active seconds only. Keyboard device headers, no key codes or text.":"Counting is off.");
    }
    nint Hook(nint hwnd,int message,nint w,nint l,ref bool handled)
    {
        if (enabled && message==0xff)
        {
            long second = Environment.TickCount64/1000;
            uint size=(uint)Marshal.SizeOf<Header>();
            if (prior!=second && GetRawInputData(l,0x10000005,out var h,ref size,size)!=uint.MaxValue && h.Type==1)
            {
                prior=second;
                Interlocked.Increment(ref active);
            }
        }
        return 0;
    }
    public int? Drain() => enabled ? Interlocked.Exchange(ref active,0) : null;
    public void Dispose()
    {
        Configure(false);
        if (!source.IsDisposed) source.RemoveHook(Hook);
    }
}
