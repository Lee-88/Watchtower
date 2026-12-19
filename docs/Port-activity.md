# Inbound monitoring in Watchtower 1.4

Open **Monitor → Port activity**. Read **Visibility** to see which adapters and logs are available. Select a source address to compare its reports or choose a busy port to filter the service table. Use **Pop out** to watch it separately. A public IP lookup is optional and sends that IP to the registration service only when selected.

## Did someone get in?

- **Hits** are selected packets arriving at an address on this PC. Some reach closed ports. Retransmissions and ordinary UDP replies can appear here.
- **Blocks** are Windows reports. One request may appear under both hits and blocks. Zero blocks can mean that auditing is off.
- **In** and **Out** are newly sampled TCP attempts or sessions. **Live** counts open TCP sessions, including those already present on launch. Service names are guesses based on ports. Outgoing connections remain visible for context. Local program names and outbound port sweeps do not generate scan alerts.
- **Connected** counts newly observed established incoming TCP sessions. A connection does not prove a login or compromise. **Sign-ins** come from Windows and can include legitimate file sharing. Check **Remote access** for the account and time. Multiple people can share an IP, and packet sources can be spoofed.

The chart shows overlapping reports. Counts must not be added together to estimate unique attacks. Hatched bars precede launch. The busiest ports show relative report volume, not certainty of a threat.

## Alert thresholds

Watchtower flags one source reaching six different local ports in one minute or twelve over fifteen minutes. Twenty block reports on common access ports in one minute also flag. Five failed remote sign-ins in two minutes are flagged separately. The same source has a five-minute cooldown for each pattern family. A successful network or remote sign-in observed within five minutes after a sweep triggers critical review. This timing does not establish causation. Check whether the address belongs to an authorised device, management tool or scanner.

The companion displays alerts without writing to the existing recorder's journal. Popup preferences still apply. On handover, new findings enter the shared journal with your existing retention settings. Only live results are kept in the port view. It holds at most 15 minutes, 16,384 observations, 2,048 peer windows and 48 patterns. It shows up to 48 sources, 32 example ports per source and 128 busy service groups. Overload can cause missing observations.

## Coverage

When an accessible [Npcap installation](https://npcap.com/guide/) is present, Watchtower uses non-promiscuous Ethernet capture for IP addresses on this PC. It filters TCP opening requests, certain unusual flags and unicast UDP below port 49152. Only a short packet prefix is available to this reader. Watchtower extracts header metadata without logging packet contents. Interfaces refresh about every 30 seconds. Adapter changes, packet loss, VLAN tags, IPv6 extension headers, non-Ethernet adapters and unsupported traffic can leave gaps. VPNs and virtual adapters can report duplicates. This is not a whole-network sensor. Traffic stopped by a router upstream cannot be seen here.

Socket sampling continues without Npcap. Windows Security events 5152 and 5157 can add inbound blocks, and 4624 and 4625 can add remote logon results. Windows controls audit policy. On English Windows an administrator can inspect the settings with this read-only query.

    auditpol.exe /get "/subcategory:Filtering Platform Connection,Filtering Platform Packet Drop,Logon"

Packet auditing can produce many records. Watchtower leaves Windows policy unchanged. A readable log alone cannot verify auditing. Windows controls its log retention separately.

## Optional signature alerts

Watchtower does not install Suricata or inspect application payloads. If you maintain a local Suricata sensor, configure an alert-only [EVE JSON](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) file named **suricata-alerts.json** in **%LOCALAPPDATA%\Watchtower** for this user. Use a trusted local writer. Keep payload and packet logging off and rotate that external file separately. The file is outside Watchtower retention.

Watchtower starts at the end when it attaches or detects replacement. It reads newly appended JSON lines for TCP or UDP alerts with remote sources and local destinations, with a maximum of 64 KiB per line and 128 KiB per poll. It groups repeated signatures on a source and port for a minute. The alert time is the time read. Malformed, oversized, rotated and backlogged events can be missed. Attached means only that the file was accessible. It cannot verify engine health, rules or authorship. A signature match warrants investigation. It cannot establish success. No tool can reliably infer the remote program from port activity alone.
