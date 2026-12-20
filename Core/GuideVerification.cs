#if DEBUG
using Microsoft.Web.WebView2.Core;
namespace Watchtower;
internal sealed partial class Desktop
{
    async Task VerifyGuide(CoreWebView2 dashboard)
    {
        await dashboard.ExecuteScriptAsync("document.querySelector('nav [data-action=documentation]').click()");
        for(int i=0;i<60;i++){
            await Task.Delay(120);
            if(guideWindow?.Browser.CoreWebView2 is {} ready &&
                await ready.ExecuteScriptAsync("!!document.querySelector('.topics')")=="true")break;
        }
        var window=guideWindow??throw new InvalidDataException("Documentation did not open");
        var guide=window.Browser.CoreWebView2;
        if(guide.Settings.IsWebMessageEnabled || panels.Contains(window))throw new InvalidDataException("Guide isolation failed");
        async Task Check(string script,string label){
            var result=await guide.ExecuteScriptAsync("(()=>{"+script+"})()");
            if(result!="true")throw new InvalidDataException(label+": "+result);
        }
        async Task Capture(string name){
            if(Environment.GetEnvironmentVariable("WATCHTOWER_GUIDE_PREVIEW")!="1")return;
            await Task.Delay(190);
            await using var file=File.Create("artifacts/guide-"+name+".png");
            await guide.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
        }
        await Check("return all('.topics button').length===Object.keys(titles).length&&page==='README';","Guide index");
        window.Width=1950;
        window.Height=1100;
        await Task.Delay(250);
        await Check("""
            const box=$('.directory').getBoundingClientRect(),width=main.clientWidth;
            return box.width>width-90&&box.height>=main.clientHeight-68&&all('article.chapter').length===18&&!$('details');
            ""","Full window and continuous chapters");
        await Capture("index");
        await dashboard.ExecuteScriptAsync("document.querySelector('[data-action=help-controls]').click()");
        await Task.Delay(400);
        await Check("return page==='controls'&&all('.mark.minor').length>8&&$('#outline').getBoundingClientRect().right<$('#controls').getBoundingClientRect().left;","Control settings");
        await Capture("controls");
        await Check("""
            const marker=$('.mark.minor'),first=main.scrollTop;
            marker.click();
            if(active!==marker.dataset.target||main.scrollTop<=first)return 'marker did not jump';
            back();
            if(Math.abs(main.scrollTop-first)>2)return 'position not restored';
            find.value='quiet mode';find.dispatchEvent(new Event('input'));
            const match=$('.result[data-go=controls][data-target]');if(!match)return 'search results missing';
            match.click();
            if(!at(active)?.innerText.includes('critical')||active!==match.dataset.target)return 'nested result missing';
            $('#back').click();if(find.value!=='quiet mode')return 'Back lost search';
            $('#clear').click();
            return page==='controls'&&!find.value;
            ""","Guide search, sections and Back");
        window.Width=780;
        await Task.Delay(200);
        await Check("""
            for(const key of keys){
              openChapter(key);
              if(page!==key)return 'lost chapter '+key;
              if(key!=='README'&&!$('.mark[aria-current]'))return 'missing marker '+key;
              if(main.scrollWidth>main.clientWidth+1||document.body.scrollWidth>innerWidth+1)return 'overflow '+key;
            }
            return true;
            ""","Narrow guide");
        await Capture("narrow");
        await Check("""
            for(const id of keys.slice(1)){
              openChapter(id);
              for(const m of all('.mark')){
                m.click();
                if(active!==m.dataset.target||page!==id)return 'misdirected marker '+m.dataset.target;
              }
            }
            openChapter('defence');
            main.scrollTop+=at('hardware').getBoundingClientRect().top-main.getBoundingClientRect().top-20;
            follow();
            return page==='hardware'&&$('nav [aria-current]').dataset.go==='hardware';
            ""","All guide anchors and scrolling across chapters");
        await Capture("scroll");

        await dashboard.ExecuteScriptAsync("document.dispatchEvent(new KeyboardEvent('keydown',{key:'F1'}))");
        await Task.Delay(270);
        await Check("return page==='controls'&&!!$('.mark')&&!$('details');","Contextual help");
        window.Close();
        File.AppendAllText("artifacts/results.log","Offline guide, chapter coverage, search, Back, F1, narrow layout and isolation passed\n");
    }
}
#endif
