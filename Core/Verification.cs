#if DEBUG
using Microsoft.Web.WebView2.Core;
namespace Watchtower;
internal sealed partial class Desktop
{
    internal CollectorSlot? Earlier;
    async Task Verify(PanelWindow w)
    {
        Directory.CreateDirectory("artifacts");
        var b=w.Browser.CoreWebView2;
        File.WriteAllText("artifacts/results.log","");
        w.WindowState=System.Windows.WindowState.Normal;
        w.Width=1460;
        w.Height=925;
        for (int i=0;i<90;i++)
        {
            await Task.Delay(200);
            if(await b.ExecuteScriptAsync("!!globalThis.testReady")=="true") break;
        }
        if(Earlier is null || !engine.Companion ||
            await b.ExecuteScriptAsync("view==='pulse' && currentInfo?.companion && !document.getElementById('companion').hidden")!="true")
            throw new InvalidOperationException("The companion did not open on the port activity page.");
        await Task.Delay(500);
        if(await b.ExecuteScriptAsync("!!document.querySelector('.pa-dashboard')")!="true")throw new InvalidDataException("Port activity missing.");
        await b.ExecuteScriptAsync("document.querySelector('[data-action=pa-coverage]').click()");
        if(await b.ExecuteScriptAsync("document.querySelector('dialog[open]')?.innerText.includes('5157')")!="true")throw new InvalidDataException("Port guidance missing.");
        await b.ExecuteScriptAsync("document.querySelector('dialog').close();navigate('hardware')");
        await Task.Delay(600);
        await VerifyHardware(b);
        w.Width=810;
        w.Height=770;
        await Task.Delay(400);
        if(await b.ExecuteScriptAsync("document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth && document.body.scrollWidth<=innerWidth")!="true")
            throw new InvalidDataException("Hardware page overflow in small window.");
        if(Environment.GetEnvironmentVariable("WATCHTOWER_SAVE_PREVIEWS")=="1")
        {
            await using var file=File.Create("artifacts/hardware-small.png");
            await b.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
        }
        w.Width=1460;
        w.Height=925;
        await Task.Delay(300);
        await b.ExecuteScriptAsync("navigate('remote')");
        await Task.Delay(600);
        await VerifyCoverage(b, true);
        await b.ExecuteScriptAsync("navigate('controls')");
        await Task.Delay(600);
        if(await b.ExecuteScriptAsync("document.querySelector('[data-action=save]')?.disabled")!="true")
            throw new InvalidOperationException("Settings changed while another collector held the lock.");
        await VerifyGuide(b);
        long lastWrite=Earlier.Current.ObserveStats().LastWrite!.Value;
        Earlier.Dispose();
        Earlier=null;
        for(int i=0;i<60;i++){
            await Task.Delay(200);
            if(!engine.Companion && engine.History.ObserveStats().LastWrite>lastWrite)break;
        }
        if(engine.Companion || !(engine.History.ObserveStats().LastWrite>lastWrite))
            throw new InvalidOperationException("The collector failed to resume writing after handover.");
        await b.ExecuteScriptAsync("refresh(true)");
        await Task.Delay(850);
        if(await b.ExecuteScriptAsync("!currentInfo.companion && document.getElementById('companion').hidden && document.querySelector('[data-action=save]')?.disabled===false")!="true")
            throw new InvalidOperationException("Settings did not unlock after handover.");
        File.AppendAllText("artifacts/results.log","Companion and automatic handover passed"+Environment.NewLine);
        await Task.Delay(3300);
        foreach (var view in Views)
        {
            await b.ExecuteScriptAsync($"navigate('{view}')");
            await Task.Delay(450);
            var state=await b.ExecuteScriptAsync("JSON.stringify({view:document.querySelector('h1')?.innerText,errors:globalThis.failures.length,width:document.body.scrollWidth,window:innerWidth})");
            File.AppendAllText("artifacts/results.log",state+Environment.NewLine);
            if(await b.ExecuteScriptAsync("Boolean(globalThis.testReady && !globalThis.failures.length && document.querySelector('h1').innerText)")!="true")
                throw new InvalidOperationException("Dashboard did not render "+view);
            if(view=="cookies")await CheckCookiePage(b);
            if(view=="pulse")
            {
                if(await b.ExecuteScriptAsync("""
                    (()=>{
                        if(document.querySelectorAll('.pa-bars span').length!==30||!document.querySelector('#pa-heat h2')||!document.querySelector('.pa-peers'))return false;
                        if(document.querySelector('[data-action=pa-peer]')){
                            document.querySelector('[data-action=pa-peer]').click();
                            if(!document.querySelector('dialog[open]')?.innerText.includes('Successful sign-ins'))return false;
                            document.querySelector('dialog').close();
                        }
                        const search=document.querySelector('#pa-search');
                        search.value='no-matching-service';search.dispatchEvent(new Event('input'));
                        if(!document.querySelector('#pa-list .empty'))return false;
                        search.value='';search.dispatchEvent(new Event('input'));
                        if(paRows.length){
                            document.querySelector('[data-action=pa-row]').click();
                            if(!document.querySelector('dialog[open]')?.innerText.includes('Sample peers'))return false;
                            document.querySelector('dialog').close();
                        }
                        document.querySelector('[data-filter=blocks]').click();
                        if(paFilter!=='blocks'||paRows.some(x=>!x.blocks))return false;
                        document.querySelector('[data-action=pa-filter][data-filter=all]').click();
                        return true;
                    })()
                    """)!="true")throw new InvalidDataException("Port activity chart or filters failed");
                File.AppendAllText("artifacts/results.log","Port activity details, chart and filters passed"+Environment.NewLine);
            }
            if(view=="remote")await VerifyCoverage(b,false);
            if(view is "defence" or "ports" or "advisories" or "overview" or "hardware" or "pulse")
            {
                if(Environment.GetEnvironmentVariable("WATCHTOWER_SAVE_PREVIEWS")=="1")
                {
                    await using var file = File.Create("artifacts/"+view+".png");
                    await b.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
                }
                string selector=view switch {
                    "defence"=>".checkrow","ports"=>"[data-port]","advisories"=>"#catalog-date","pulse"=>".pa-dashboard","hardware"=>".hw-hero",_=>".metric"
                };
                var found=await b.ExecuteScriptAsync($"document.querySelectorAll('{selector}').length");
                File.AppendAllText("artifacts/results.log",view+" · "+found+Environment.NewLine);
                if(found=="0" && view!="ports")throw new InvalidOperationException("Missing components on "+view);
                if((view=="defence" || view=="ports") && found!="0")
                {
                    await b.ExecuteScriptAsync($"document.querySelector('{selector}').click()");
                    await Task.Delay(120);
                    if(await b.ExecuteScriptAsync("document.querySelector('dialog').open")!="true")
                        throw new InvalidOperationException("Missing detail dialog for "+view);
                    await b.ExecuteScriptAsync("document.querySelector('dialog').close()");
                }
            }
        }
        await b.ExecuteScriptAsync("navigate('connections')");
        await Task.Delay(650);
        await b.ExecuteScriptAsync("document.querySelector('tr[data-row]')?.click()");
        await Task.Delay(250);
        File.AppendAllText("artifacts/results.log","Details opened "+await b.ExecuteScriptAsync("document.querySelector('dialog').open")+Environment.NewLine);
        await b.ExecuteScriptAsync("document.querySelector('dialog').close();document.getElementById('pop').click()");
        await Task.Delay(1500);
        if (panels.Count!=2) throw new InvalidOperationException("Detached window failed to open");
        File.AppendAllText("artifacts/results.log","Detached view "+await panels[1].Browser.CoreWebView2.ExecuteScriptAsync("document.querySelector('h1').innerText")+Environment.NewLine);
        SaveLayout();
        var saved=System.Text.Json.JsonSerializer.Deserialize<SavedWindow[]>(File.ReadAllText(LayoutFile))!;
        if(saved.Length!=2 || saved.Any(s=>s.View!="connections"))throw new InvalidDataException("Layout did not retain both views.");
        panels[1].Close();
        await b.ExecuteScriptAsync("navigate('packets')");
        await Task.Delay(450);
        await b.ExecuteScriptAsync("document.querySelector('tr[data-interval]')?.click()");
        await Task.Delay(500);
        File.AppendAllText("artifacts/results.log","Interval "+await b.ExecuteScriptAsync("JSON.stringify(query)")+Environment.NewLine);
        if(await b.ExecuteScriptAsync("query.view==='transfers' && query.start < query.end")!="true")throw new InvalidDataException("Interval filter failed");
        await b.ExecuteScriptAsync("navigate('controls')");
        await Task.Delay(500);
        await b.ExecuteScriptAsync("document.querySelector('[data-action=testPopup]').click()");
        await Task.Delay(700);
        if(popup==null||!popup.IsVisible)throw new InvalidDataException("Alert preview failed");
        popup.Close();
        await b.ExecuteScriptAsync("navigate('overview')");
        await Task.Delay(800);
        if(await b.ExecuteScriptAsync("globalThis.failures.length")!="0")throw new InvalidDataException("JavaScript errors during verification.");
        System.Windows.Application.Current.Shutdown();
    }

    static async Task VerifyHardware(CoreWebView2 b)
    {
        for(int i=0;i<20;i++)
        {
            if(await b.ExecuteScriptAsync("!!currentInfo.hardware?.checkedAt || currentInfo.hardware?.unavailable")=="true")break;
            await Task.Delay(250);
            await b.ExecuteScriptAsync("refresh(true)");
        }
        if(await b.ExecuteScriptAsync("""
            (()=>{
              const s=currentInfo.hardware;
              if(!s?.checkedAt||s.unavailable||!document.querySelector('.hw-chart'))return false;
              document.querySelector('[data-action=hw-gaps]').click();
              if(!document.querySelector('dialog[open] #hw-gaps') || !currentInfo.continuity?.last)return false;
              document.querySelector('dialog').close();
              document.querySelector('[data-action=hw-mark]').click();
              if(!hwMark || !document.querySelector('.hw-marker').innerText.includes('since'))return false;
              document.querySelector('[data-action=hw-clear]').click();
              if(hwMark)return false;
              document.querySelector('[data-action=hw-range][data-hours="168"]')?.click();
              if(s.days===7 && document.querySelectorAll('.hw-graph button').length!==28)return false;
              document.querySelector('[data-action=hw-range][data-hours="1"]').click();
              if(document.querySelectorAll('.hw-graph button').length!==30)return false;
              document.querySelector('[data-action=hw-bar]').click();
              if(!document.querySelector('dialog[open]'))return false;
              document.querySelector('dialog').close();
              const choice=document.querySelector('.hw-choice[data-scope]:nth-child(2)');
              choice?.click();
              if(choice&&hwScope!==choice.dataset.scope)return false;
              document.querySelector('.hw-choice[data-scope=all]').click();
              document.querySelector('[data-action=hw-range][data-hours="24"]').click();
              const issue=document.querySelector('.hw-issue');
              if(issue){
                issue.click();
                if(!document.querySelector('dialog[open]')?.innerText.includes('What this means'))return false;
                document.querySelector('dialog').close();
              }
              document.querySelector('[data-action=hw-help]').click();
              if(!document.querySelector('dialog[open] #hw-help'))return false;
              document.querySelector('dialog').close();
              return !globalThis.failures.length && document.querySelectorAll('.hw-graph button').length===24;
            })()
            """)!="true")throw new InvalidDataException("Hardware health view, event selection or device filters failed.");
        File.AppendAllText("artifacts/results.log","Hardware health · history, graph, drive filters and guidance passed"+Environment.NewLine);
    }
    static async Task VerifyCoverage(CoreWebView2 b,bool observer)
    {
        for(int i=0;i<15;i++)
        {
            if(await b.ExecuteScriptAsync("frame?.health.some(h=>h.name==='Windows Security') && currentInfo.audit?.source!=='pending'")=="true")break;
            await Task.Delay(300);
            await b.ExecuteScriptAsync("refresh(true)");
        }
        var status=await b.ExecuteScriptAsync("JSON.stringify([currentInfo.audit?.source,frame.health.find(h=>h.name==='Windows Security')?.state,frame.health.find(h=>h.name==='Remote sessions')?.state,document.querySelector('#notice').hidden])");
        File.AppendAllText("artifacts/results.log",$"Observer {observer} audit and feed states, banner hidden {status}"+Environment.NewLine);
        if(await b.ExecuteScriptAsync("""
            (()=>{
              const remote={name:'Remote sessions',state:'ok'}, log={name:'Windows Security',state:'ok'};
              const restricted={source:'restricted',remoteGap:null};
              const alert=(checks,p=restricted)=>{
                showAuditStatus('remote',checks,p,false);
                const n=document.querySelector('#notice');
                return !n.hidden&&n.classList.contains('caution');
              };
              const good=!alert([log,remote])&&document.querySelector('#notice').hidden;
              const failures=alert([{...log,state:'limited',detail:'Access denied'},remote])&&
                alert([log,{...remote,state:'off',detail:'Disabled'}])&&
                alert([log,remote],{source:'direct',remoteGap:'Sign-ins disabled'})&&
                alert([log,remote,{name:'Local history',state:'error',detail:'Write failed'}]);
              renderTable();
              return good&&failures;
            })()
            """)!="true") throw new InvalidDataException("Audit banner regression.");
        if(Environment.GetEnvironmentVariable("WATCHTOWER_SAVE_PREVIEWS")=="1"&&!observer)
        {
            await using var file=File.Create("artifacts/remote.png");
            await b.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
        }
        await b.ExecuteScriptAsync("document.querySelector('[data-action=audit-details]').click()");
        for(int i=0;i<40;i++)
        {
            if(await b.ExecuteScriptAsync("!!document.getElementById('audit-panel')")=="true")break;
            await Task.Delay(125);
        }
        if(await b.ExecuteScriptAsync("document.querySelector('dialog').open && document.getElementById('audit-panel')?.innerText.includes('Windows Security')")!="true")
            throw new InvalidDataException("Coverage report failed.");
        if(Environment.GetEnvironmentVariable("WATCHTOWER_SAVE_PREVIEWS")=="1"&&!observer)
        {
            await using var file=File.Create("artifacts/check.png");
            await b.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
        }
        await b.ExecuteScriptAsync("document.querySelector('dialog').close()");
    }
}
#endif
