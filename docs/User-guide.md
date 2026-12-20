# Watchtower user guide

## Find help

Choose **Documentation** below **Controls** to open the [chapter index](../Documentation/README.md). Press **F1** for help with your current page, or choose **Documentation** inside Controls for the [settings reference](../Documentation/controls.md). Search across chapters with **Ctrl + K**. The guide opens maximised. Scroll through all chapters without expanding anything, or jump to a heading from the chapter outline. Back restores your previous reading position. The guide works without internet access. Run `Watchtower.exe --documentation` to open just the reader, even if the dashboard is already running.

## Go back

Use the arrow at the top left of the page, your mouse Back button or **Alt + Left**. Each window remembers its recent views and filters until you close it. Back closes an open details panel first. In **Cookie monitor → Watching**, click **Cookie monitor** in the header to return to your previous list. Returning does not restore a deletion selection.

## Cookie monitor

Open **Monitor → Cookie monitor**. Select a source under **Browser coverage** to inspect its cookies or see why it is unavailable. Select a cookie to review its likely purpose and expiry. Use **Watch changes** to flag a return, or **Remove cookie** to start a confirmed removal.

Hover over a row to select multiple cookies. **Select all** covers the current page only. **Cancel** clears the selection. Review the selected cookies before confirming because removal can sign you out or reset privacy choices. See [Cookie monitoring and live setup](Cookies.md) and [Terms and safety notes](Terms.md).

## Port activity

Open **Monitor → Port activity** and select **Pop out** for a dedicated window. Choose a service to see sample programs and peer addresses. The chart groups inbound observations in 30-second bars. Local tool names and outbound sweeps no longer trigger port-scan alerts. Select an inbound source to see the ports and any observed connections or network sign-ins. Blank hatched time precedes launch. Service names are suggestions based on port numbers, including FTP on 21 and HTTP on 80. Any program can use these ports.

The screen is local and passive. It cannot identify a remote program, prove a compromise, prevent a connection, or monitor the entire LAN. Review a flag against expected activity and inspect **Remote access** for successful sign-ins. See [coverage and detection rules](Port-activity.md).

## Start here

1. Watchtower uses the installed [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/). Use a standard account for day-to-day viewing.
2. Read **Sensor health**. An active indicator means that source is reporting. A limited, off, delayed or error indicator identifies a gap. No open alerts means the recorded evidence has no unreviewed high or critical findings.
3. In **Controls**, verify the folder list. The initial selection includes available local Documents, Desktop and Downloads folders. Keyboard activity, detailed transfer collection and automatic launch at sign-in are off initially. Select **Save preferences** after editing.
4. Select **Pop out** on any page to put it in a separate window. Use the pin to keep a window in front. With all desired windows visible, select the columns icon in the top bar to save their pages, sizes, positions and pins. Up to 15 windows can share one monitor process. **Controls → Desktop windows → Reset** restores the single-window default on the next launch.
5. **Pause** freezes the current display while the background sensors continue. The diagonal inward arrows send the main dashboard to the notification area. Double-click the shield to restore it. Closing the main window or choosing **Exit this version** stops that copy. Without another open release to take over, monitoring stops.

For continuous use, enable **Start at sign-in** and leave the PC awake and the session signed in. Automatic launch starts with standard privileges. Collection stops at sign-out, on shutdown or if the app exits. Sleep, collector failures and heavy load can leave gaps. This desktop build does not install a privileged service. Consider physical privacy before leaving account names or paths on a visible monitor.

## Check a drive or unexpected restart

Open **Monitor → Hardware health**. If a save failed or Windows keeps reporting storage errors, save new work to a different physical drive and check your backup first. The [hardware guide](Hardware.md) explains when to stop using a drive and how to check a USB connection once your files are safe.

Start with the last hour and all devices. Compare the time of the problem with the last 24 hours or up to seven days. Choose a current drive to narrow the list. Switch back to all devices to see faults without a known drive. **Check again** updates Windows reports and device details without testing the disk. **Copy summary** copies the whole snapshot, including items outside your filters. Review it before sharing.

## Check remote monitoring

Select **Remote access → Check coverage**. Windows Security and Remote sessions are listed separately. Each live feed can work with standard log permissions even if a query for the system audit settings needs additional permission. The main page warns about interrupted feeds, lost records and confirmed gaps. An empty table means no matching recorded remote activity.

The panel shows recent policy changes and a sample of available event times. Local sign-ins can appear in this diagnostic. **Verify settings once** is optional. It asks before running a Windows administrator check, reads four settings, and leaves Watchtower running with its existing permissions. Declining the check has no effect on collection. The current version supports English Windows audit reports. See [Windows auditing](Windows-auditing.md).

## Review local defences

1. **Defence centre** checks inbound firewall defaults, Remote Desktop, Remote Assistance invitations, Windows remote management, legacy SMB1 sharing, restart status and two Microsoft Defender indicators. Select a row to see the evidence and suggested next step. Green checks describe those settings only. **Pending Windows updates** reads Windows' saved results. They can be stale or incomplete. Opening Windows Settings is your choice.
2. **Port review** shows which apps are waiting for connections. Start with **Remote access & sharing** in the dropdown. Click a row to check its owner, scope and matching inbound port rules for the current network profiles. A service may appear several times for different addresses. A local listener alone cannot establish internet reachability, a login or an intrusion. The app sends no probes to other devices.
3. **Advisories → Refresh catalog** asks before downloading public [CISA advisories](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Search the saved list for Windows, your browser or your router model. **New in latest update** compares CVE identifiers with the preceding downloaded revision. The first download is the starting point. You can also send a single CVE number to [NIST](https://nvd.nist.gov/developers/vulnerabilities) for severity and status. Check which versions the publisher says are affected. These tools cannot verify every installed app or device. No product inventory or recorded activity is sent with these requests.

**Save comparison** is optional. Review the network TCP listeners first, then save a reference to compare with future sessions. Without a saved reference, each session uses the first complete reading. A new listener appears after two complete readings. The reference keeps fingerprints of the port, address family, binding scope and owner path or name. It does not grant access or authenticate an executable. Changing an address within the same scope, replacing a file in place, short sessions and UDP changes can escape this comparison. Check **Connections** for current activity.

## Keep monitoring during an upgrade

Launch the new version in its own folder on a reliable drive. Leave the older one running. **Companion** means the earlier release still writes shared history, runs its sensors and controls preferences. Check **Sensor health** in that window for its own collection status. The companion opens on **Port activity**. It checks hardware reports and Windows log subscriptions independently, reads shared history and shows new listeners in **Port review**.

The companion shows recent hardware warnings without sending a popup for the initial check. It can notify you of new hardware incidents according to its alert settings. While an older release records, these companion findings stay outside the shared journal. Once this version takes over, it records new incidents. Earlier companion warnings are not backfilled.

When the earlier release exits, the companion automatically takes over the shared history and reloads preferences. Allow a few seconds for the change. A gap in sampling or event delivery is possible. Check **Event journal** for **Monitoring handed over**. Only one writer runs at a time. Use one companion at a time so you know which release will take over. If you use **Start at sign-in**, select it in the new version after handover to point Windows at that copy.

**Low resource mode** is on by default. The recorder continues sampling around every two seconds. Busy pages redraw about every four seconds, quieter pages less often. Hiding or minimizing a window reduces display work. **Defence centre** estimates this version's CPU across all logical processors and private committed memory including available WebView2 helpers. Each open release and pop-out adds overhead.

## Review an observation

- **Overview** shows current receive and send rates, established TCP sockets, unreviewed alerts and recent events. Interface and socket snapshots run roughly every two seconds. Chart range controls change the plotted history. The headline metrics remain live.
- **Connections** can separate browsers, other programs, local sockets, listening ports, UDP bindings and flagged peers. Select any row for process ID, path when available and both endpoints. A loopback or same-machine connection is marked Local. A listening port is not an established connection. TCP direction is inferred from connection state, listeners and port numbers. Very short connections can fall between polls. UDP bindings alone have no peer information.
- **Traffic history** supports the last 5 minutes through 30 days, with an optional historical end time. Hover for values and timestamps. The first hour has detailed samples, followed by minute summaries. Longer windows group multiple samples. Rates are averages for the observed intervals. Missing optional readings appear as unavailable. Counts of browser connections work without tracing.
- **Packet counts** uses Windows interface counters for unicast and non-unicast traffic. The first snapshot sets the baseline. Select a time row to open the **Transfer catalog** filtered to the corresponding period. Hardware adapters are preferred to reduce double counting. See Sensor health for fallback behavior.
- **Transfer catalog** is optional and requires an administrator session. Windows [TCP](https://learn.microsoft.com/windows/win32/etw/tcpip) and [UDP](https://learn.microsoft.com/windows/win32/etw/udpip) tracing provides process, direction, endpoints, byte totals, event counts and last event time. Operations are grouped by flow every two seconds. ETW and adapter counters measure different layers. They can disagree due to aggregation, offload, loopback, virtual interfaces and dropped events. The app stores no packet bodies, browsing URLs, message contents, TLS keys or decrypted web requests. It does not produce raw PCAP files.
- **Browser traffic** uses the names of processes associated with observed transfers. Names can be spoofed and short-lived owners can disappear. Browsers do not bypass network risk rules. An application embedding a browser can appear under another process. Treat browser byte totals as estimates.
- **Keyboard activity** optionally counts seconds containing keyboard device notifications. Watchtower requests only the [Windows device header](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getrawinputdata), without keystroke values, text or a foreground application. Holding a key can produce repeat activity. Mouse use, remote sessions and secure desktops affect coverage. Activity and silence cannot establish who was present.
- **Remote access**, **File activity** and **Event journal** can be searched by time, address, event ID, process and path. **Export page** writes up to 150 filtered records as JSON. **Network devices** shows local adapters and cached neighbors without scanning the LAN. The cache is incomplete and can contain old entries.

## Understand alerts

| Signal | What to verify |
| --- | --- |
| Storage failure, repeated storage warnings or serious hardware error | Save work elsewhere, verify a backup and review **Hardware health**. The event count alone cannot tell you whether files were lost. |
| Unlisted inbound peer on a common remote service port | Check the actual process, local port, remote address and Windows sign-in events. Port numbers alone cannot identify the service. |
| Attempts on six distinct local ports from one peer in 60 seconds | Check for RPC, synchronization or approved management activity. Includes observed TCP attempts and inbound blocks. The same peer has a five-minute cooldown. |
| Remote interactive logon, administrative share access or repeated failures | Compare the account, device and time with expected remote support and file sharing. A successful sign-in after a failure burst can involve different accounts using one IP. |
| Outbound Windows file sharing to a public address or a Spamhaus DROP match | Check the process path and destination. Confirm the feed date and network allocation. A reputation match can warrant investigation without proving an intrusion. |
| Rapid document renames or deletions | Verify backups, bulk moves and synchronization jobs. Inspect affected files and Defender protection history. |
| Security log cleared, administrator added, Defender detection or remediation failure | Check the Windows event and approved maintenance. Review Defender's subsequent action and current protection state. |

**Alerts** retains both open and reviewed findings from the recorder. **Quiet mode** defaults to critical popups only. High findings remain visible in Alerts. Turn quiet mode off to include high popups or turn Desktop alerts off to keep all findings inside the app. Popups leave sensitive details in the dashboard and do not take keyboard focus. Dismissing a popup leaves the record open. Marking reviewed changes only Watchtower's local record. Test the notification under **Controls → Desktop windows**.

Use an exact trusted IP only after verifying the source. Trust reduces selected remote-access heuristics. It leaves evidence, Defender and the threat list in place. Address reassignment, VPNs and shared connections can change what an IP represents.

If you confirm unexpected remote control, disconnect the PC from the network, note the time and event IDs and preserve relevant evidence. Use a separate trusted device to review account sessions and secure affected accounts. For a suspected compromise, use Windows Security or a qualified incident responder. A dashboard on a compromised host can be tampered with.

## Access and privacy

File changes and audited file reads are different sources. Ordinary folder notifications can show creation, writes, renames and deletions without identifying an account. For read evidence, Windows needs an accessible Security log, a matching success audit policy and a matching auditing entry on the selected object. See [Windows auditing](Windows-auditing.md) for a small-folder test and how to reverse it.

For normal monitoring and the optional one-time audit check, leave Watchtower running as a standard user. The app never elevates itself. If you choose to run the whole application elevated for separate features, first verify the source and package and keep the entire folder in a location protected against modification by ordinary accounts. Close all standard copies first. Avoid mixing privilege levels between releases. This is an unsigned local build.

The app stores history in **%LOCALAPPDATA%\Watchtower**. SQLite records can include account names, file paths, addresses and process names. They are readable by the account and administrators. They are neither encrypted by Watchtower nor tamper-proof. Use Windows account and disk protections appropriate for this information.

- Retention is 1–30 days, initially 30. Cleanup runs at startup and approximately once a minute while running. Reducing retention requires confirmation. The application cannot purge files while it is closed.
- The main database has a 512 MiB ceiling at the default page size. It reuses free pages and starts reclaiming space before the limit. The trim targets are 400,000 transfer rows, approximately 90,000 ordinary events and 10,000 priority alerts. Unreviewed critical alerts take priority. Busy hosts can have less history. The write-ahead log, WebView2 profile, exported files and Windows event logs have separate lifetimes and sizes.
- There is no network-facing dashboard server. The UI is embedded and restricts web navigation. **Look up IP registration** uses IANA and a regional registry only for the selected public IP. Private and special ranges are rejected locally. Data providers receive normal connection metadata. IP registration describes the network allocation. The country field does not establish a person's location.
- **Controls** lets you request threat-list downloads, a component version check and Microsoft Defender signature updates. Watchtower does not automatically install new application code. The saved comparison, downloaded catalog, settings and layouts persist separately from activity history. More details are in the [maintenance guide](Maintenance.md).

If you enabled live cookies, choose **Disconnect all browsers** and remove the add-on from each browser before uninstalling. To uninstall, disable sign-in launch in Controls, save, exit and remove the application folder. Remove the account's Watchtower data directory only if you intend to discard history and preferences. Remove any exported copies separately.
