using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Watchtower;

/// Read-only host configuration. These checks make no network requests, enumerate no
/// remote systems and never infer that a Windows setting proves external access.
public static class PostureSensor
{
    const string Terminal = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    const string Policy = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    static readonly TimeSpan Timeout = TimeSpan.FromSeconds(4);
    static readonly string[] ProfileNames = ["Public", "Private", "Domain"];

    public static List<PostureCheck> Check()
    {
        var services = ReadServices();
        return [
            Firewall(ReadProfiles(), services.Firewall),
            Desktop(ReadSetting(Terminal, "fDenyTSConnections"),
                ReadSetting(Terminal + @"\WinStations\RDP-Tcp", "UserAuthentication")),
            Assistance(ReadSetting(@"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp")),
            Management(services.WinRM),
            FileSharing(ReadSmbServer()),
            Restart(ReadRestart())
        ];
    }

    // A policy value overrides the local value. An unreadable or malformed policy
    // must not silently fall through to a more reassuring local setting.
    internal readonly record struct Switch(bool? Value, bool Managed = false)
    {
        internal string Origin => Managed ? "policy" : "local setting";
    }
    internal static Switch Effective(object? policy, object? local) =>
        new((policy ?? local) switch { 0 => false, 1 => true, _ => null }, policy != null);

    static Switch ReadSetting(string path, string value)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var policy = root.OpenSubKey(Policy, writable: false);
            object? configured = policy?.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (configured != null) return Effective(configured, null);
            using var local = root.OpenSubKey(path, writable: false);
            return Effective(null, local?.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return default;
        }
    }

    static (bool? Firewall, bool? WinRM) ReadServices()
    {
        bool? firewall = null, winrm = null;
        try
        {
            using var search = new ManagementObjectSearcher(@"root\cimv2",
                "SELECT Name, State FROM Win32_Service WHERE Name='MpsSvc' OR Name='WinRM'");
            search.Options.Timeout = Timeout;
            search.Options.Rewindable = false;
            using var results = search.Get();
            foreach (ManagementObject row in results)
            {
                using (row)
                {
                    bool? running = row["State"] switch { "Running" => true, "Stopped" => false, _ => null };
                    if ("WinRM".Equals(row["Name"] as string, StringComparison.OrdinalIgnoreCase)) winrm = running;
                    if ("MpsSvc".Equals(row["Name"] as string, StringComparison.OrdinalIgnoreCase)) firewall = running;
                }
            }
        }
        catch (Exception) { /* Preserve each result already returned by the local provider. */ }
        return (firewall, winrm);
    }

    internal readonly record struct Profile(bool? Enabled, bool? Block, bool Exclusions);
    static Dictionary<string, Profile> ReadProfiles()
    {
        var profiles = new Dictionary<string, Profile>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var search = new ManagementObjectSearcher(@"root\StandardCimv2",
                "SELECT Name, Enabled, DefaultInboundAction, DisabledInterfaceAliases FROM MSFT_NetFirewallProfile");
            search.Options.Timeout = Timeout;
            search.Options.Rewindable = false;
            search.Options.Context.Add("PolicyStore", "ActiveStore");
            using var results = search.Get();
            foreach (ManagementObject row in results)
            {
                using (row)
                {
                    // NetSecurity Action enum on the CIM provider, distinct from the COM firewall enum.
                    if (row["Name"] is string name) profiles[name] = new Profile(
                        row["Enabled"] switch { (ushort)1 => true, (ushort)0 => false, _ => null },
                        row["DefaultInboundAction"] switch { (ushort)4 => true, (ushort)2 => false, _ => null },
                        row["DisabledInterfaceAliases"] is string[] aliases &&
                            aliases.Any(a => !string.IsNullOrWhiteSpace(a) && a != "NotConfigured"));
                }
            }
        }
        catch (Exception) { /* Absent profiles are reported as unknown. */ }
        return profiles;
    }

    static bool? ReadSmbServer()
    {
        try
        {
            // Same local, read-only method as Windows' Get-SmbServerConfiguration.
            // Querying all Win32_OptionalFeature entries would invoke expensive servicing work.
            using var provider = new ManagementClass(@"root\Microsoft\Windows\SMB:MSFT_SmbServerConfiguration");
            using var result = provider.InvokeMethod("GetConfiguration", null, new InvokeMethodOptions { Timeout = Timeout });
            using var configuration = result?["Output"] as ManagementBaseObject;
            return result?["ReturnValue"] is 0u ? configuration?["EnableSMB1Protocol"] as bool? : null;
        }
        catch (Exception) { return null; }
    }

    static bool? ReadRestart()
    {
        // ISystemInformation.RebootRequired reads local Windows Update state.
        // No update search, installation, service reconfiguration or reboot.
        object? instance = null;
        try
        {
            var type = Type.GetTypeFromProgID("Microsoft.Update.SystemInfo");
            if (type == null) return null;
            instance = Activator.CreateInstance(type);
            return type.InvokeMember("RebootRequired", BindingFlags.GetProperty, null, instance, null) as bool?;
        }
        catch (Exception) { return null; }
        finally
        {
            if (instance != null && Marshal.IsComObject(instance)) Marshal.ReleaseComObject(instance);
        }
    }

    internal static PostureCheck Firewall(Dictionary<string, Profile> profiles, bool? service)
    {
        bool weak = service == false, missing = service == null, excluded = false;
        var details = new List<string>();
        foreach (var name in ProfileNames)
        {
            var p = profiles.GetValueOrDefault(name);
            weak |= p.Enabled == false || p.Block == false;
            missing |= p.Enabled == null || p.Block == null;
            excluded |= p.Exclusions;
            var mode = p.Block switch { true => "block", false => "allow", _ => "default unknown" };
            if (p.Enabled == false) mode = "off";
            if (p.Enabled == null) mode += " (status unknown)";
            details.Add($"{name} {mode}" + (p.Exclusions ? " (adapter excluded)" : ""));
        }
        if (service != true) details.Add(service == false ? "Firewall service stopped" : "Service status unknown");
        return new("firewall", "Incoming connections",
            weak ? "attention" : missing ? "unknown" : excluded ? "review" : "ok",
            weak ? "A Windows firewall profile allows incoming traffic by default or protection is off."
            : missing ? "Windows could not confirm all three firewall profiles."
            : excluded ? "Some network adapters are excluded from Windows Firewall."
            : "All three profiles block incoming traffic by default. Individual rules can allow exceptions.",
            string.Join(" · ", details),
            weak || excluded || missing
                ? "Check the firewall provider in Windows Security. If Windows Firewall protects this PC, review the affected profiles with your administrator."
                : "Keep blocking as the default. Only allow apps you recognise and need.",
            "firewall");
    }

    internal static PostureCheck Desktop(Switch deny, Switch nla)
    {
        var auth = nla.Value switch { true => "required", false => "optional", _ => "unknown" };
        string evidence = $"Remote Desktop {OnOff(!deny.Value)} ({deny.Origin}) · Network Level Authentication {auth} ({nla.Origin})";
        if (deny.Value == true)
            return new("rdp", "Remote Desktop", "ok", "This PC is set to refuse Remote Desktop sign-ins.",
                evidence, "Leave this off unless you need remote sign-in.", "remote");
        if (deny.Value == null)
            return new("rdp", "Remote Desktop", "unknown", "Windows did not confirm the Remote Desktop setting.",
                evidence, "Check the Remote Desktop setting in Windows or ask your administrator.", "remote");
        return new("rdp", "Remote Desktop", nla.Value == false ? "attention" : "review",
            nla.Value == false ? "Remote Desktop is on without an early sign-in check."
            : "Remote Desktop is enabled. This setting alone cannot show whether anyone can reach it.",
            evidence, "If unused, turn it off. If needed, require Network Level Authentication and limit who can sign in.", "remote");
    }

    static string OnOff(bool? value) => value switch { true => "on", false => "off", _ => "unknown" };

    internal static PostureCheck Assistance(Switch invite) =>
        new("assistance", "Remote Assistance invitations", invite.Value switch { true => "review", false => "ok", _ => "unknown" },
            invite.Value switch
            {
                true => "You can invite someone to help. An invitation setting does not indicate an active session.",
                false => "Windows Remote Assistance invitations are off.",
                _ => "Windows did not report the invitation setting."
            },
            $"Invitations {OnOff(invite.Value)} ({invite.Origin}) · Other support apps have separate controls.",
            invite.Value == false ? "Only accept support that you arranged yourself."
                : "Review Remote Assistance under System Properties → Remote. Only invite someone you contacted yourself.");

    internal static PostureCheck Management(bool? running) =>
        new("winrm", "Remote management", running switch { true => "review", false => "ok", _ => "unknown" },
            running switch
            {
                true => "The Windows remote management service is running. Work tools may rely on it.",
                false => "The Windows remote management service is stopped.",
                _ => "Windows could not confirm the service state."
            },
            $"WinRM service {OnOff(running)} · Remote access also depends on a listener, firewall rules and permissions.",
            running == false ? "No change needed for this service."
                : "Ask whoever manages this PC whether they use WinRM before changing its settings.");

    internal static PostureCheck FileSharing(bool? enabled) =>
        new("smb1", "Legacy file sharing", enabled switch { true => "attention", false => "ok", _ => "unknown" },
            enabled switch
            {
                true => "Windows is configured to accept an outdated file-sharing protocol.",
                false => "The old SMB1 server protocol is disabled.",
                _ => "Windows did not confirm whether the SMB1 server protocol is enabled."
            },
            $"SMB1 server {OnOff(enabled)} · This covers incoming file sharing only.",
            enabled == false ? "Keep SMB1 off. Use current file-sharing protocols."
                : "Review SMB 1.0/CIFS Server in Windows Features. Check older devices for compatibility before removing it.");

    internal static PostureCheck Restart(bool? pending) =>
        new("restart", "Update restart", pending switch { true => "review", false => "ok", _ => "unknown" },
            pending switch
            {
                true => "Windows needs a restart to finish updating.",
                false => "Windows Update reports no pending restart.",
                _ => "Windows Update did not return a restart status."
            },
            "Local Windows Update status · Available patches were not checked.",
            pending == true ? "Save your work and schedule a restart at a convenient time."
                : "Check Windows Update for available security fixes.", "update");
}
