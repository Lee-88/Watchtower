using System.Globalization;
using System.IO;
using System.Net;
using System.Xml.Linq;

namespace Watchtower;

/// <summary>Decode documented fields only. Avoid retaining full event XML, task definitions,
/// service command lines, Defender URLs and command arguments.</summary>
internal sealed class AuditRules(SensorContext context)
{
    // Five Windows failures in two minutes is a review threshold, not proof of an attack.
    private sealed class Attempts : Queue<DateTimeOffset>
    {
        internal DateTimeOffset NextAlert;
    }
    private readonly Dictionary<string, Attempts> _failures = [];

    internal Finding? Decode(int id, string xml, DateTimeOffset time, string recordKey, bool failure)
    {
        var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in XElement.Parse(xml).Elements()
                     .Where(x => x.Name.LocalName is "EventData" or "UserData"))
        {
            foreach (var field in group.Descendants().Where(x => !x.HasElements))
                data[field.Attribute("Name")?.Value ?? field.Name.LocalName] = field.Value;
        }

        string Field(string name) => Clean(data.GetValueOrDefault(name, ""));
        if (id == 4719)
            return Guid.TryParse(Field("SubcategoryGuid"),out var category)
                ? AuditEvidence.PolicyEvent(category,Field("AuditPolicyChanges"),time,recordKey) : null;
        string Account(string user, string domain)
        {
            var name = Field(user);
            if (name is "" or "-") return "Unknown account";
            var prefix = Field(domain);
            return prefix is "" or "-" ? name : $@"{prefix}\{name}";
        }

        string actor = Account("SubjectUserName", "SubjectDomainName");
        string target = Account("TargetUserName", "TargetDomainName");
        Finding Event(string source, string severity, string title, string detail,
            string? ip = null, string? process = null, string? path = null) =>
            new(source, severity, title, $"Event {id} · {detail}", ip, process, path, time, recordKey);

        if (id is 4624 or 4625 or 4778 or 4779 or 5140 or 5145 or 21 or 24 or 25)
        {
            string address = Field(id switch
            {
                21 or 24 or 25 => "Address",
                4778 or 4779 => "ClientAddress",
                _ => "IpAddress"
            });
            string? ip = NormalizeIp(address);
            bool local = ip != null && IPAddress.IsLoopback(IPAddress.Parse(ip));
            bool trusted = ip != null && !local && context.IsTrusted(ip);
            string origin = ip == null ? "No source IP recorded" :
                local ? $"{ip} (loopback)" : trusted ? $"{ip} (trusted)" : $"{ip} (outside trust list)";
            bool unlisted = ip != null && !trusted && !local;
            string remoteLevel = unlisted ? "high" : trusted ? "info" : "notice";

            switch (id)
            {
                case 4624:
                case 4625:
                    var kind = Field("LogonType") switch
                    {
                        "3" => "Network",
                        "8" => "NetworkCleartext",
                        "10" => "Remote interactive",
                        "12" => "Cached remote interactive",
                        _ => null
                    };
                    if (kind == null) return null;
                    bool interactive = Field("LogonType") is "10" or "12";
                    if (!interactive && local) return null;
                    var evidence = $"{target} · {origin} · type {Field("LogonType")}";
                    bool burst = ip != null && !local && RecentFailures(ip, time, id == 4625);
                    if (id == 4625)
                        return Event("Remote", burst ? "high" : "notice",
                            burst ? "Repeated remote logon failures" : $"{kind} logon failed",
                            $"{evidence} · status {Field("Status")} / {Field("SubStatus")}" +
                            (burst ? " · At least 5 failures from this source in 2 minutes. Check saved credentials." : ""), ip);
                    if (burst)
                        return Event("Remote", unlisted ? "critical" : "high", $"{kind} logon after repeated failures",
                            $"{evidence} · 5+ failures from this IP in 2 minutes, possibly for other accounts. Verify the session.", ip);
                    return Event("Remote", interactive ? remoteLevel : unlisted ? "notice" : "info",
                        $"{kind} logon succeeded", evidence +
                        (interactive ? " · Verify this session." : " · Network logons include routine resource access."), ip);

                case 21:
                case 24:
                case 25:
                    // Terminal Services also records local console logons with Address=LOCAL.
                    if (ip == null) return null;
                    return Event("Remote", id == 24 ? "info" : remoteLevel,
                        id == 21 ? "Remote session logon" : id == 24 ? "Remote session disconnected" : "Remote session resumed",
                        $"{Field("User")} · {origin} · Terminal Services session {Field("SessionID")}", ip);

                case 4778:
                case 4779:
                    if (!Field("SessionName").StartsWith("RDP-", StringComparison.OrdinalIgnoreCase))
                        return null; // Local fast user switching can emit these IDs too.
                    return Event("Remote", id == 4779 ? "info" : remoteLevel,
                        id == 4779 ? "RDP session disconnected" : "RDP session reconnected",
                        $"{Account("AccountName", "AccountDomain")} · {origin} · {Field("SessionName")}", ip);

                default:
                    if (local) return null;
                    string share = Field("ShareName");
                    // A UNC share is a root, so Path.GetFileName returns an empty string.
                    string name = share[(share.LastIndexOf('\\') + 1)..].ToUpperInvariant();
                    bool admin = name == "ADMIN$" || (name.Length == 2 && char.IsAsciiLetter(name[0]) && name[1] == '$');
                    // 5145 is a permissions check on the share. It cannot demonstrate a file read.
                    string path = id == 5140 ? share : $@"{share}\{Field("RelativeTargetName")}";
                    string title = id == 5145 ? (failure ? "Share check denied" : "Share check allowed") :
                        failure ? "Share access denied" : admin ? "Administrative share accessed" : "Network share accessed";
                    string level = admin && unlisted && !failure && id == 5140 ? "high" :
                        failure || (id == 5140 && unlisted) ? "notice" : "info";
                    return Event("Remote", level, title,
                        $"{actor} · {origin} · {path}" + (id == 5145 ? $" · requested {Field("AccessMask")}" : ""),
                        ip, path: path);
            }
        }

        if (id == 4663)
        {
            // Windows uses ObjectType=File for both files and directories.
            string file = data.GetValueOrDefault("ObjectName", "");
            if (Field("ObjectType") != "File" || !AuditFolders.InScope(context, file)) return null;
            var mask = Field("AccessMask");
            string process = Field("ProcessName");
            string path = Clean(file, 1024);
            return Event("Files", "info", $"Audit · {AccessRights(mask)}",
                $"{actor} · {process} · {mask} · {path}", process: Path.GetFileName(process), path: path);
        }

        string threat = Field("Threat Name");
        return id switch
        {
            1101 => Event("System", "notice", "Windows dropped audit records", "Some activity may be missing. Review Security in Event Viewer."),
            1102 => Event("System", "high", "Security log cleared", $"{actor} · Confirm this maintenance was expected."),
            1104 => Event("System", "high", "Security log full", "Review log capacity and retention in Event Viewer."),
            4698 or 4702 => Event("System", "notice", id == 4698 ? "Scheduled task created" : "Scheduled task changed",
                $"{actor} · {Field("TaskName")} · Check Task Scheduler if unexpected."),
            4732 when Field("TargetSid") == "S-1-5-32-544" => Event("System", "high", "Administrator group member added",
                $"{actor} added {Field("MemberSid")} · Verify group membership."),
            7045 => Event("System", "notice", "Windows service installed",
                $"{Field("ServiceName")} · {Field("StartType")} · {Field("AccountName")} · Compare with recent installations."),
            1116 => Event("Defender", "high", "Defender detection",
                $"{threat} · {Field("Severity Name")} · Check Windows Security protection history for the outcome."),
            1117 => Event("Defender", "notice", "Defender action recorded", $"{threat} · {Field("Action Name")}"),
            1118 or 1119 => Event("Defender", id == 1119 ? "critical" : "high", "Defender remediation error",
                $"{threat} · {Field("Error Code")} · Review Windows Security protection history now."),
            5000 => Event("Defender", "info", "Real-time scanning enabled", "Defender recorded a protection change."),
            5001 => Event("Defender", "high", "Real-time scanning disabled",
                "Check active antivirus coverage. Another security product or administrator may have changed this setting."),
            5013 => Event("Defender", "notice", "Defender tamper protection event", "Review the attempted change in Windows Security."),
            _ => null
        };
    }

    private bool RecentFailures(string ip, DateTimeOffset at, bool failed)
    {
        lock (_failures)
        {
            if (!_failures.TryGetValue(ip, out var attempts))
            {
                if (!failed) return false;
                if (_failures.Count >= 2048) _failures.Remove(_failures.MinBy(p => p.Value.Last()).Key);
                _failures[ip] = attempts = new();
            }
            while (attempts.Count > 0 && at - attempts.Peek() > TimeSpan.FromMinutes(2)) attempts.Dequeue();
            if (failed)
            {
                if (attempts.Count >= 5) attempts.Dequeue();
                attempts.Enqueue(at);
            }
            bool burst = attempts.Count >= 5 && attempts.Last() <= at;
            if (!failed) _failures.Remove(ip);
            else if (burst)
            {
                // Continue to log each failure, but do not open a high-priority incident for every retry.
                if (at < attempts.NextAlert) return false;
                attempts.NextAlert = at.AddMinutes(2);
            }
            return burst;
        }
    }

    private static string? NormalizeIp(string address)
    {
        if (!IPAddress.TryParse(address, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ? null : ip.ToString();
    }

    internal static string Clean(string value, int limit = 256)
    {
        // Event fields can be supplied by remote clients or contain misleading bidirectional controls.
        var chars = value.AsSpan(0, Math.Min(limit, value.Length)).ToArray();
        for (int i = 0; i < chars.Length; i++)
            if (char.IsControl(chars[i]) || char.GetUnicodeCategory(chars[i]) == UnicodeCategory.Format)
                chars[i] = '�';
        return new string(chars) + (value.Length > limit ? "…" : "");
    }

    private static string AccessRights(string raw)
    {
        var mask = raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? raw[2..] : raw;
        if (!uint.TryParse(mask, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint bits))
            return "File access";
        List<string> rights = [];
        if ((bits & 1) != 0) rights.Add("Read data/list");
        if ((bits & 6) != 0) rights.Add("Write/add");
        if ((bits & 0x20) != 0) rights.Add("Execute/traverse");
        if ((bits & 0x10040) != 0) rights.Add("Delete right");
        if ((bits & 0xc0000) != 0) rights.Add("Permissions");
        return rights.Count == 0 ? "File metadata/other" : string.Join(" + ", rights);
    }
}
