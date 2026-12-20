using System.Text.Json;

namespace Watchtower;

internal record CookieRating(string Level,string Purpose,string Evidence);
internal sealed class CookieRules
{
    readonly Dictionary<string,string> vendors=new(StringComparer.OrdinalIgnoreCase);
    public int Count=>vendors.Count;
    public static CookieRules Parse(string json)
    {
        using var doc=JsonDocument.Parse(json);
        var rules=new CookieRules();
        foreach(var group in doc.RootElement.GetProperty("categories").EnumerateObject())
        {
            var purpose=group.Name switch {
                "Advertising"=>"Advertising","Analytics"=>"Analytics","Social"=>"Social",
                "FingerprintingInvasive"=>"Fingerprinting","ConsentManagers"=>"Consent service",_=>null };
            if(purpose==null)continue;
            foreach(var company in group.Value.EnumerateArray())
            foreach(var props in company.EnumerateObject())
            foreach(var attr in props.Value.EnumerateObject())
            {
                if(attr.Value.ValueKind!=JsonValueKind.Array || !attr.Name.StartsWith("http",StringComparison.Ordinal))continue;
                foreach(var item in attr.Value.EnumerateArray())
                {
                    if(item.ValueKind!=JsonValueKind.String || item.GetString() is not {Length:>2 and <=253} host ||
                       !host.Contains('.') || Uri.CheckHostName(host)!=UriHostNameType.Dns)continue;
                    if(purpose=="Fingerprinting")rules.vendors[host]=purpose;
                    else rules.vendors.TryAdd(host,purpose);
                }
            }
        }
        return rules;
    }
    static bool Under(string host,string root)=>host==root || host.EndsWith("."+root,StringComparison.Ordinal);
    public CookieRating Rate(CookieMeta c,long now)
    {
        var site=c.Domain.TrimStart('.').ToLowerInvariant();
        var name=c.Name.ToLowerInvariant();
        bool longLife=c.Expires>now+90L*86400000;
        if(IsChoice(name))return new("Low","Privacy choice","Possible consent or opt-out record. Removing it can reset preferences. Its value and your consent status are unknown.");
        if(name is "_fbp" or "_fbc" or "_gcl_au" or "_tt_enable_cookie" or "_ttp" or "_uetsid" or "_uetvid" or "ttclid" or "_pin_unauth" or "li_fat_id" ||
           (Under(site,"doubleclick.net") && name is "ide" or "test_cookie") || name.StartsWith("_gcl_"))
            return new(name=="test_cookie"?"Medium":"High","Advertising","Name matches an advertising or conversion measurement pattern. The match is a clue, not proof of use.");
        if(name is "_ga" or "_gid" or "_gat" or "_clck" or "_clsk" or "_hjabsolutesessioninprogress" || name.StartsWith("_ga_") || name.StartsWith("_pk_id.") || name.StartsWith("_hjsession"))
            return new("Medium","Analytics","Name resembles a visitor or session measurement cookie.");
        for(string domain=site;domain.Contains('.');domain=domain[(domain.IndexOf('.')+1)..])
        {
            if(!vendors.TryGetValue(domain,out var category))continue;
            return new(category=="Fingerprinting" || (category=="Advertising" && longLife)?"High":"Medium",category,
                $"Disconnect lists {domain} under {category}. "+(longLife?"More than 90 days remain. ":"")+"Domain evidence cannot identify the purpose of each cookie.");
        }
        if(new[]{"doubleclick.net","adnxs.com","criteo.com","criteo.net","adsrvr.org","demdex.net","rubiconproject.com","pubmatic.com","taboola.com","outbrain.com","advertising.com","casalemedia.com"}.Any(d=>Under(site,d)))
            return new(longLife?"High":"Medium","Advertising","Known ad-service domain (built-in list). "+(longLife?"More than 90 days remain.":"Individual purpose is uncertain."));
        if(name is "phpsessid" or "jsessionid" or "asp.net_sessionid" or "sessionid" or "csrftoken" or "xsrf-token" or "__cf_bm" or "cf_clearance" or "connect.sid" or "language" or "locale" or "theme" or "cart")
            return new("Low","Site function","Typical session, security or preference name. Removing it may interrupt sign-in, shopping or site access.");
        return new(longLife || c.SameSite=="None"?"Medium":"Unknown","Unclassified",
            longLife?"More than 90 days remain. Persistence alone does not prove tracking.":c.SameSite=="None"?"Allows cross-site use where browser policy permits it.":"No reliable match. Unknown does not mean safe.");
    }
    public static bool IsChoice(string name)=>name.Contains("optout",StringComparison.OrdinalIgnoreCase)||name.Contains("opt_out",StringComparison.OrdinalIgnoreCase)||name.Contains("opt-out",StringComparison.OrdinalIgnoreCase)||
        name.ToLowerInvariant() is "euconsent-v2" or "gdpr_consent" or "optanonconsent" or "optanonalertboxclosed" or "cookieconsent" or "cookie_consent" or "didomi_token" or "usprivacy" or "consent" or "gpp";
    public static async Task<(CookieRules Rules,string Json)> Download()
    {
        using var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false}){Timeout=TimeSpan.FromSeconds(25),MaxResponseContentBufferSize=6_000_000};
        var json=await http.GetStringAsync("https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json");
        var rules=Parse(json);
        if(rules.Count<200 || rules.Count>100000)throw new InvalidDataException("Unexpected catalog size. Existing list retained.");
        return (rules,json);
    }
}
