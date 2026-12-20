#if DEBUG
using Microsoft.Web.WebView2.Core;
namespace Watchtower;
internal sealed partial class Desktop
{
    async Task VerifySelection(CoreWebView2 b,CookieMeta demo)
    {
        var large=Enumerable.Range(0,217).Select(i=>demo with {Name="sample_"+i,Key=CookieDisk.Hash(i.ToString()),LiveKey=null,Domain=$"example{i%12}.test"}).ToArray();
        cookies.Replace("paging","Firefox · Demo",large);
        cookies.Watch("paging",large[0].Key);
        await b.ExecuteScriptAsync("ckSwitch('paging')");
        await Task.Delay(550);
        async Task Check(string js,string label){
            var result=await b.ExecuteScriptAsync("(()=>{"+js+"})()");
            if(result!="true")throw new InvalidDataException(label+" "+result);
        }
        await Check("""
            if(all('[data-pick]').length!==10)return [ckStore,ckSize,all('[data-pick]').length];
            for(const n of [20,50,100,200]){
              $('#ck-size').value=String(n);$('#ck-size').dispatchEvent(new Event('change',{bubbles:true}));
              if(all('[data-pick]').length!==n||$('#ck-scrollbox').scrollHeight<=$('#ck-scrollbox').clientHeight)return [n,ckSize,all('[data-pick]').length,$('#ck-scrollbox').scrollHeight,$('#ck-scrollbox').clientHeight];
            }
            $('[data-pick]').click();
            $('[data-action=ck-bulk-all]').click();
            return ckPicked.size===200&&all('[data-pick]:checked').length===200;
            ""","Page selection");
        if(Environment.GetEnvironmentVariable("WATCHTOWER_SAVE_PREVIEWS")=="1"){
            await using var file=File.Create("artifacts/selection.png");
            await b.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
        }
        await b.ExecuteScriptAsync("$('[data-action=ck-bulk-review]').click()");
        await Task.Delay(350);
        await Check("""
            if(!$('#detail').open||all('.ck-review>div').length!==200||!$('[data-action=ck-bulk-confirm]'))return false;
            $('#detail').close();
            $('[data-action=ck-bulk-cancel]').click();
            return !ckPicked.size&&!$('#ck-list').classList.contains('ck-selecting');
            ""","Cancel selection");
        await Task.Delay(300);
        await Check("""
            $('#ck-scrollbox').scrollTop=120;
            $('[data-action=ck-watched]').click();
            return $('#nav-child').textContent.includes('Watching')&&all('[data-pick]').length===1;
            ""","Watching breadcrumb");
        await b.ExecuteScriptAsync("$('#crumb').click()");
        await Task.Delay(800);
        await Check("return view==='cookies'&&ckSize===200&&all('[data-pick]').length===200&&$('#ck-scrollbox').scrollTop===120;","Restore page");
        await b.ExecuteScriptAsync("navigate('ports');window.dispatchEvent(new MouseEvent('mouseup',{button:3}))");
        await Task.Delay(1000);
        await Check("return view==='cookies'&&ckStore==='paging'&&ckSize===200;","Mouse back");
        File.AppendAllText("artifacts/results.log","Page sizes, selection, cancel, breadcrumb, scroll restoration and mouse Back passed\n");
    }
}
#endif
