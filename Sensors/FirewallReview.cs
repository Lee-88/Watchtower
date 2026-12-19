using System.Collections;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Watchtower;

public record FirewallReport(string State, string Detail, List<PortRule> Rules);
public record PortRule(string Protocol, int Port, string Name, string Action, string Scope);

/// A local snapshot of configured inbound port rules. This is not a simulation of
/// Windows Filtering Platform, application identity, interface selection or NAT.
public static class FirewallReview
{
    const int MaxRules = 8192, MaxMatches = 2048, MaxPortsPerRule = 32;
    const int KnownProfiles = 1 | 2 | 4; // Domain, Private and Public.
    const string Context = "Only numbered ports and small ranges are shown. App and network restrictions may apply. A rule alone cannot show whether the internet can reach this PC.";

    public static FirewallReport Read()
    {
        object? policy = null, collection = null;
        int skipped = 0, scanned = 0;
        bool capped = false;
        HashSet<PortRule> matches = [];
        try
        {
            var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
            policy = Activator.CreateInstance(type)!;
            int active = (Get(policy, "CurrentProfileTypes") as int? ?? 0) & KnownProfiles;
            if (active == 0)
                return new("limited", "Windows did not report an active network profile. Check Sensor health.", []);
            collection = Get(policy, "Rules");
            if (collection is not IEnumerable rules)
                return new("limited", "Windows did not return a firewall rule collection.", []);

            // Do not read application paths or retain remote address lists. Fetch
            // only the extra properties needed for rules with explicit ports.
            foreach (object rule in rules)
            {
                try
                {
                    if (++scanned > MaxRules || matches.Count >= MaxMatches)
                    {
                        capped = true;
                        break;
                    }
                    if (Get(rule, "Enabled") is not true || Get(rule, "Direction") is not 1) continue;
                    int profiles = Get(rule, "Profiles") as int? ?? 0;
                    if (!AppliesTo(active, profiles)) continue;
                    var protocol = Get(rule, "Protocol") switch { 6 => "TCP", 17 => "UDP", _ => null };
                    if (protocol == null) continue;
                    var ports = Ports(Get(rule, "LocalPorts") as string);
                    if (ports.Count == 0) continue;
                    var action = Get(rule, "Action") switch { 0 => "Block", 1 => "Allow", _ => null };
                    if (action == null) { skipped++; continue; }
                    var name = AuditRules.Clean(Get(rule, "Name") as string ?? "", 1024);
                    if (string.IsNullOrWhiteSpace(name)) name = "Unnamed Windows rule";
                    var scope = AddressScope(Get(rule, "RemoteAddresses") as string);
                    foreach (int port in ports)
                    {
                        if (matches.Count >= MaxMatches) { capped = true; break; }
                        matches.Add(new(protocol, port, name, action, scope));
                    }
                }
                catch (Exception) { skipped++; } // Rules can change during enumeration.
                finally { Release(rule); }
            }
            var sorted = matches.OrderBy(r => r.Protocol, StringComparer.Ordinal)
                .ThenBy(r => r.Port).ThenBy(r => r.Action, StringComparer.Ordinal)
                .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
            string detail = $"{ProfileLabel(active)} · {sorted.Count:N0} distinct inbound port entries. {Context}";
            if (skipped > 0) detail += $" {skipped:N0} unreadable rules.";
            if (capped) detail += " Large rule list truncated.";
            return new(capped || skipped > 0 ? "limited" : "ok", detail, sorted);
        }
        catch (Exception ex)
        {
            return new("error", $"Windows firewall rules unavailable (0x{ex.GetBaseException().HResult:X8}). " +
                "Review Firewall & network protection in Windows Security.", []);
        }
        finally
        {
            Release(collection);
            Release(policy);
        }
    }

    // The firewall COM API exposes IDispatch. Restrict calls to property reads.
    static object? Get(object target, string name) =>
        target.GetType().InvokeMember(name, BindingFlags.GetProperty, null, target, null);

    static void Release(object? target)
    {
        if (target != null && Marshal.IsComObject(target)) Marshal.ReleaseComObject(target);
    }

    internal static bool AppliesTo(int active, int configured) => (active & configured & KnownProfiles) != 0;
    static string ProfileLabel(int active)
    {
        List<string> labels = [];
        if ((active & 1) != 0) labels.Add("Domain");
        if ((active & 2) != 0) labels.Add("Private");
        if ((active & 4) != 0) labels.Add("Public");
        return string.Join(" + ", labels);
    }

    internal static string AddressScope(string? addresses)
    {
        var value = addresses?.Trim();
        if (string.IsNullOrEmpty(value)) return "Unknown";
        if (value == "*") return "Any address";
        if (value.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase)) return "Local subnet";
        return "Address filter";
    }

    // A rule must have an entirely numeric, small port set. Do not reinterpret
    // dynamic Windows tokens (e.g. RPC) or expand wildcard rules or large ranges.
    internal static List<int> Ports(string? text)
    {
        static bool Port(ReadOnlySpan<char> s, out int port)
        {
            s = s.Trim();
            port = 0;
            return s.Length is >= 1 and <= 5 && !s.ContainsAnyExceptInRange('0', '9') &&
                int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out port)
                && port is >= 1 and <= 65535;
        }
        if (text is null or "" or "*" || text.Length > 512) return [];
        List<int> result = [];
        foreach (var token in text.AsSpan().Split(','))
        {
            var span = text.AsSpan()[token];
            int dash = span.IndexOf('-');
            if (!Port(dash < 0 ? span : span[..dash], out int first)) return [];
            int last = first;
            if (dash >= 0 && (!Port(span[(dash + 1)..], out last) || last < first)) return [];
            if (result.Count + last - first + 1 > MaxPortsPerRule) return [];
            for (int n = first; n <= last; n++)
                if (!result.Contains(n)) result.Add(n);
        }
        return result;
    }
}
