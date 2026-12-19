using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using System.Runtime.InteropServices;
using Forms = System.Windows.Forms;

namespace Watchtower;

internal sealed partial class Desktop
{
    // Coordinates here are native virtual desktop pixels, including negative monitor origins.
    [StructLayout(LayoutKind.Sequential)]
    struct Bounds { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")]
    static extern bool GetWindowRect(nint hwnd,out Bounds rect);
    [DllImport("user32.dll")]
    static extern bool SetWindowPos(nint hwnd,nint after,int x,int y,int width,int height,uint flags);
    internal record SavedWindow(string View,int Left,int Top,int Width,int Height,bool Full,bool Pinned);
    string LayoutFile=>Path.Combine(dir,"layout.json");
    public void Start(PanelWindow main)
    {
        SavedWindow[]? layout=null;
        if(!verify && !engine.Companion && File.Exists(LayoutFile))
        {
            try
            {
                if(new FileInfo(LayoutFile).Length>32000)throw new InvalidDataException();
                layout=JsonSerializer.Deserialize<SavedWindow[]>(File.ReadAllText(LayoutFile));
                if(layout==null || layout.Length>15 || layout.Any(x=>x==null||!Views.Contains(x.View)))throw new InvalidDataException();
            }
            catch(Exception)
            {
                layout=null;
                engine.Enqueue(new("System","notice","Saved layout unavailable","Opening the default dashboard."));
            }
        }
        if(layout is not {Length:>0}){ Open(main);return; }
        main.View=layout[0].View;
        Open(main,layout[0]);
        foreach(var item in layout.Skip(1))Open(new(item.View,false),item);
    }

    void SaveLayout()
    {
        List<SavedWindow> layout=[];
        foreach(var w in panels)
        {
            if(w.WindowState==WindowState.Minimized || !w.IsVisible)
                throw new InvalidOperationException("Show each dashboard window before saving your layout.");
            if(!GetWindowRect(new WindowInteropHelper(w).Handle,out var r))throw new InvalidOperationException("Could not read window bounds.");
            layout.Add(new(w.View,r.Left,r.Top,r.Right-r.Left,r.Bottom-r.Top,w.WindowState==WindowState.Maximized,w.Topmost));
        }
        LocalFile.Write(LayoutFile,JsonSerializer.Serialize(layout));
    }

    static void Place(PanelWindow w,SavedWindow saved)
    {
        var area=Forms.Screen.FromPoint(new System.Drawing.Point(saved.Left+60,saved.Top+45)).WorkingArea;
        int width=Math.Min(area.Width,Math.Max(740,saved.Full?1100:saved.Width));
        int height=Math.Min(area.Height,Math.Max(560,saved.Full?760:saved.Height));
        int x=Math.Clamp(saved.Left,area.Left,area.Right-width),y=Math.Clamp(saved.Top,area.Top,area.Bottom-height);
        SetWindowPos(new WindowInteropHelper(w).Handle,0,x,y,width,height,0x14);
        if(saved.Full)w.WindowState=WindowState.Maximized;
        w.Topmost=saved.Pinned;
    }
}
