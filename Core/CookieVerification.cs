#if DEBUG
using System.Diagnostics;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
namespace Watchtower;
internal sealed partial class Desktop
{
    async Task CheckCookiePage(CoreWebView2 b)
    {
        var now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var demo=new CookieMeta(new string('a',64),"example.test","_fbp",0,now+200L*86400000,true,false,"None","");
        using var ct=new CancellationTokenSource(TimeSpan.FromSeconds(20));
        _=Task.Run(()=>CookieBridge.Serve(cookies,ct.Token));
        await Task.Delay(150);
        using var relay=Process.Start(new ProcessStartInfo(Environment.ProcessPath!,"chrome-extension://fkghhkielkhifhjbnaikbahbbcnhhnfo/"){
            RedirectStandardInput=true,RedirectStandardOutput=true,UseShellExecute=false,CreateNoWindow=true})!;
        try {
            string profile=Guid.NewGuid().ToString(),id="live-"+profile;
            async Task Post(object message){
                var bytes=JsonSerializer.SerializeToUtf8Bytes(message,Json);
                var stream=relay.StandardInput.BaseStream;
                await stream.WriteAsync(BitConverter.GetBytes(bytes.Length),ct.Token);
                await stream.WriteAsync(bytes,ct.Token);await stream.FlushAsync(ct.Token);
            }
            await Post(new{browser="Edge",profile,rows=new[]{
                demo,demo with{Key=new string('b',64),Name="_ga",Domain="shop.example.test"},
                demo with{Key=new string('c',64),Name="OptOut",Expires=now+86400000},
                demo with{Key=new string('d',64),Name="language",Domain="news.example.test",Expires=0},
                demo with{Key=new string('e',64),Name="<img onerror=fail()>",Expires=0,SameSite="Default"}}});
            for(int i=0;i<40;i++){
                try{cookies.Target(id,demo.Key);break;}catch(InvalidOperationException){await Task.Delay(100);}
            }
            var target=cookies.Target(id,demo.Key);
            var request=target.Link.Remove(demo.Key);
            using var payload=JsonDocument.Parse(await CookieBridge.Read(relay.StandardOutput.BaseStream,ct.Token));
            if(payload.RootElement.GetProperty("remove").GetString()!=demo.Key)throw new InvalidDataException();
            await Post(new{browser="Edge",profile,result="ok"});
            if(!(await request).Contains("confirmed removal"))throw new InvalidDataException("No native messaging reply.");
            cookies.Watch(id,demo.Key);
            await Post(new{browser="Edge",profile,change=demo,removed=true});
            await Post(new{browser="Edge",profile,change=demo,removed=false});
            await Task.Delay(200);
            await b.ExecuteScriptAsync("refreshCookies(true)");
            await Task.Delay(350);
            if(await b.ExecuteScriptAsync("""
                (()=>{
                  if(!ck?.selected?.ready||ck.rows.length!==5||!ck.rows[0].returned||document.querySelector('.ck-panel img'))return false;
                  document.querySelector('[data-action=ck-detail]').click();
                  if(!document.querySelector('dialog[open] [data-action=ck-remove]'))return false;
                  document.querySelector('dialog').close();
                  ckFilter('Returning');if(document.querySelectorAll('[data-action=ck-detail]').length!==1)return false;
                  ckFilter('By site');if(document.querySelectorAll('[data-action=ck-site]').length!==3)return false;
                  ckFilter('');return true;
                })()
                """)!="true")throw new InvalidDataException("Cookie rendering or filters failed.");
            if(Environment.GetEnvironmentVariable("WATCHTOWER_SAVE_PREVIEWS")=="1"){
                await using var file=File.Create("artifacts/cookies.png");
                await b.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
            }
            cookies.Replace("disk-check","Firefox · Sample",[demo with{Key="disk-key",LiveKey=demo.Key}]);
            await b.ExecuteScriptAsync("ckSwitch('disk-check')");
            await Task.Delay(400);
            await b.ExecuteScriptAsync("document.querySelector('[data-action=ck-detail]').click();document.querySelector('[data-action=ck-remove]').click()");
            await Task.Delay(350);
            if(await b.ExecuteScriptAsync("!!document.querySelector('#ck-saved') && document.querySelector('dialog').innerText.includes('Waiting for Firefox') && !document.querySelector('dialog [data-action=ck-path]') && !document.querySelector('[data-action=ck-confirm]')")!="true")
                throw new InvalidDataException("Firefox setup or profile isolation failed");
            if(Environment.GetEnvironmentVariable("WATCHTOWER_SAVE_PREVIEWS")=="1"){
                await using var pic=File.Create("artifacts/removal.png");
                await b.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,pic);
            }
            cookies.Replace("live-test","Firefox · 012345",[demo],target.Link);
            await b.ExecuteScriptAsync("refreshCookies(true)");
            await Task.Delay(2000);
            if(await b.ExecuteScriptAsync("!!document.querySelector('dialog [data-action=ck-confirm]') && document.querySelector('dialog').innerText.includes('012345') && document.querySelector('dialog').innerText.includes('_fbp')")!="true")
                throw new InvalidDataException("Guided matching failed");
            await b.ExecuteScriptAsync("window.realCookieCall=call;call=(cmd,args)=>cmd==='cookiePlan'?Promise.resolve({running:false,matches:[]}):realCookieCall(cmd,args)");
            await Task.Delay(1950);
            if(await b.ExecuteScriptAsync("!!document.querySelector('[data-action=ck-saved-now]') && !document.querySelector('[data-action=ck-confirm]')")!="true")
                throw new InvalidDataException("Saved cookie confirmation missing after browser closes");
            await b.ExecuteScriptAsync("call=realCookieCall");
            await b.ExecuteScriptAsync("document.querySelector('dialog').close()");
            await VerifySelection(b,demo);
            File.AppendAllText("artifacts/results.log","Guided setup, wrong-browser rejection and return to cookie passed"+Environment.NewLine);
            File.AppendAllText("artifacts/results.log","Cookie host, profile, display, escaping, removal protocol and returns passed\n");
        }finally{ct.Cancel();relay.StandardInput.Close();}
    }
}
#endif
