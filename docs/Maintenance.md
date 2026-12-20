# Maintain Watchtower

## Update the documentation

Edit the matching Markdown page in `Documentation`. Each filename is the dashboard view ID followed by `.md`. Keep a single heading and short introduction. Use second-level headings for topics and third-level headings for detailed explanations. Separate paragraphs and lists with blank lines. The reader supports bold text, inline code, links to sibling chapters, simple lists and single-paragraph tips starting with `> `. A tip starting with `> **Caution**` receives warning styling. Avoid raw HTML, tables and external links in chapter text.

For a new view update the view list in the desktop, `Web/menu.js` and the Markdown index, then add a chapter. Build.ps1 checks menu coverage and generates the standalone reader. The desktop reads embedded resources so modifying a local Markdown file does not change an installed app. Do not hand-edit generated assets. Run desktop verification before packaging and check both the offline index and GitHub links.

## Cookie monitor

Review **Browser coverage** after browser updates. A locked or unsupported profile limits visibility. Check watched privacy choices directly with the relevant service. Use **Get tracker list** or **Refresh list** to update the optional domain data manually. See the [cookie guide](Cookies.md) for retention, extension permissions and removal safeguards.

Run `node Tests/CookieWorker.js` to test the add-on against simulated Firefox and Chromium APIs. The saved removal tests use temporary databases. Keep real profiles, exports, local watchlists and downloaded lists out of release archives.

## Routine checks

Open **Sensor health** daily in the recording copy. Check last observations, audit access, adapter coverage, Defender state, signatures and firewall profile status. Protection checks run about every five minutes or on request under **Defence centre → Check again**. Windows event log subscriptions retry failed channels. Check any queue or tracing loss warnings before relying on chart totals.

**Port review** reads enabled inbound TCP and UDP rules for active profiles on demand, with a two-minute cache. It shows explicit numbered ports and short ranges. Broad rules, app identity, interface and address restrictions, policy precedence, router forwarding, VPNs and upstream filtering affect actual access. See [Windows firewall rules](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules) and [Microsoft's SMB traffic guidance](https://learn.microsoft.com/windows-server/storage/file-server/smb-secure-traffic). Review sharing requirements before making changes. **Pending Windows updates** uses the [offline Windows Update search](https://learn.microsoft.com/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-get_online) for unhidden, uninstalled software. It displays up to 50 titles. Hidden updates, drivers, third-party apps and firmware need separate checks.

**Advisories** has two manual actions. Refresh downloads the [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) over HTTPS. A validated local copy keeps product names, CVE identifiers, dates and basic classifications. A failed refresh preserves the last good copy. Refresh weekly or after a relevant security bulletin. Only CVE identifiers newly present in the next downloaded revision count as new. Edits to old entries can also be important. Category and impact labels are broad estimates. **Look up** sends one CVE number to the [NVD API](https://nvd.nist.gov/developers/vulnerabilities) and displays selected metadata without caching the response. These providers see the connection IP. This product uses the NVD API but is not endorsed or certified by the NVD.

**Controls → Online resources** provides separate, explicit actions.

| Action | External source and behavior |
| --- | --- |
| Get lists | Downloads the IPv4 and IPv6 [Spamhaus DROP lists](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) over HTTPS. Review the [DROP terms](https://www.spamhaus.org/blocklists/drop-fair-use-policy/) before use. Credit belongs to The Spamhaus Project. Source timestamps and copyright strings are kept with the cache. Matching is local. Refresh daily if you use the feed. Requests are limited after a successful fetch. Matching stops when the older source timestamp exceeds 48 hours. |
| Update | Requests a security-intelligence update from the installed [Microsoft Defender command-line client](https://learn.microsoft.com/defender-endpoint/command-line-arguments-microsoft-defender-antivirus) after confirmation. Requires an active Defender installation and administrator access. The code checks the tool's location, file security and signature before running it. Windows controls its own servicing and update sources. A standard account can use **Windows Security → Virus & threat protection → Protection updates** where permitted. |
| Check | Reads Microsoft's [.NET release index](https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json) and NuGet's [search service](https://learn.microsoft.com/nuget/api/search-query-service-resource) at azuresearch-usnc.nuget.org. Compares the included .NET runtime and four directly referenced libraries against stable versions within their existing major release. Does not check every indirect dependency, install software or send installed versions. An unavailable source means status is unknown. |

For a selected public address, the **Look up IP registration** button uses the [IANA IPv4](https://data.iana.org/rdap/ipv4.json) or [IPv6](https://data.iana.org/rdap/ipv6.json) bootstrap data to choose a regional registry. Only fixed HTTPS registry origins are allowed. A successful reply is cached in memory for up to six hours. The app performs no bulk lookups. Windows, WebView2, Defender and the build tools have their own network behavior.

## Hardware monitoring

Open **Monitor → Hardware health** for [drive safety steps and Windows event meanings](Hardware.md). **Sensor health → Hardware events** describes the log reader. An active reader can still be reporting serious drive problems.

- Every 12 seconds, Watchtower checks the newest System log record and reads changes. **Check again** also requests a fresh device list. Automatic inventory runs about every five minutes, with a one-minute retry on failure. Windows device links supply disk numbers and simple drive letters. Partition diagnostic event 1006 can supply the last reported model, connection and size since boot. Complex mappings, limited permissions and log rollover can leave blanks. Watchtower skips serial numbers and never opens the monitored disks to test them.
- The in-memory history covers the shorter of seven days or your retention preference. The reader keeps up to 32,768 matching events, takes up to 4,096 matches per incremental check and displays up to 192 groups. Large bursts can make results partial. If the System log becomes unavailable, previous results may remain visible. Check the last successful time. Windows manages its own logs separately.
- A **critical** alert needs one Disk 7 or 154, NTFS 55 or 140, or WHEA 18, 20 or 46 event in the last 15 minutes. A **high** alert needs at least three other storage reports with the same source, event number and disk or volume in that window. Unknown targets can combine unrelated reports. Only recognised storage providers count for 129. NTFS 98 checks reporting no required action are skipped. Kernel-Power 41 and other monitored WHEA events provide context.
- Within a running copy, repeated alerts for the same storage target are suppressed until an hour after its last qualifying report. Serious WHEA reports share one group for this purpose. A critical alert can still follow a high one. The warning can disappear when the 15-minute window passes, even when a drive still needs attention.
- The companion displays hardware warnings immediately after its first successful check and suppresses initial popups. New incidents can trigger notifications according to its settings. Only the recorder writes the shared journal. Taking over does not import incidents that the companion already reported. Use the hardware view to review the available Windows history.

To verify safely, use generated events in tests. Check source and event combinations, repeated warnings, critical escalation, time limits, unknown drives and companion handover. Never induce a fault on a live disk. Keep source, build outputs and the running monitor on reliable storage.

## Build and update

This workspace includes the C# source, HTML, CSS, JavaScript, dependency lockfiles, native icon and tests. The portable application folder is an output of the build. Keep source and build tools separate from the active application. The app is self-contained except for WebView2. Servicing .NET on the computer does not replace the runtime bundled inside this executable.

Use PowerShell on Windows x64 in the source directory. Increment Version in Watchtower.csproj for each release. Publish into a new folder, keep the old folder intact and run the new executable alongside the old one. Test database and settings compatibility before changing any schema. Keep a previous known-good package for rollback.

~~~powershell
.\Build.ps1
~~~

The script expects a local .NET 10 SDK in .tools or on PATH. If necessary, the following explicit option downloads Microsoft's current .NET 10 x64 SDK into .tools and checks the SHA-512 hash from the official release metadata before extraction. It does not install the SDK system-wide.

~~~powershell
.\Build.ps1 -GetSdk -CheckUpdates
~~~

Build.ps1 uses a locked NuGet restore, lists known package vulnerabilities including transitive dependencies, runs the release tests, publishes **dist\Watchtower-1.5.1** and creates **dist\Watchtower-1.5.1-win-x64.zip** for this release. It also produces SHA256SUMS.txt for the unpacked application. Compare checksums with a trusted copy. Local checksums alone do not authenticate the publisher.

Audit coverage tests exercise subscription errors, incomplete settings, mock policy reports and log samples. They never request elevation. To validate the optional Windows approval path manually, compare its four time-stamped results with a separate approved auditpol /get query in an English Windows test environment. Check that cancellation leaves event collection active.

The application project treats NuGet's known vulnerability warnings NU1901–NU1904 as errors. An unreachable audit source means the result is unknown. Verify source availability before releasing. When updating dependencies, inspect the upstream security and compatibility notes, edit the explicit PackageReference versions in Watchtower.csproj and regenerate the lockfiles. Replace the SDK path below if using the versioned directory from -GetSdk.

~~~powershell
$dotnet = '.\.tools\dotnet\dotnet.exe'
& $dotnet restore Tests\Tests.csproj --force-evaluate
& $dotnet package list --project Watchtower.csproj --vulnerable --include-transitive
.\Build.ps1 -VerifyDesktop
~~~

Review both lockfile changes before distributing the build. A new SDK may also require a new Microsoft.NET.ILLink.Tasks lock entry. The desktop verification uses an isolated profile and simulated previous recorder. It checks automatic handover, navigation, pop-outs, saved layouts, the packet filter and an alert preview. It reads live data. Enable WATCHTOWER_SAVE_PREVIEWS=1 only if you need sensitive screenshots in **artifacts**. Keep test results private and delete them after review. They are excluded from release packages. Embedded icons come from Lucide Static 1.94.0. License information is in THIRD-PARTY.txt.

Normal tests cover Windows interface comparisons, loopback socket ownership, generated event records, local temporary file changes, ETW aggregation and limits, retention, data pressure, recovery, registry and feed validation, version parsing and updater signature rejection. Tests use separate temporary databases. The following optional test environment variables each accept the value 1.

- WATCHTOWER_CHECK_LOCAL_DEFENDER verifies local WMI results and installed updater signatures offline.
- WATCHTOWER_CHECK_PUBLIC_VERSIONS exercises Microsoft and NuGet public metadata endpoints.
- WATCHTOWER_KEV_LIVE downloads the CISA catalog into temporary storage. WATCHTOWER_NVD_LIVE checks a fixed public example with NIST.
- WATCHTOWER_INTEL_LIVE downloads the two official lists to temporary storage and resolves the fixed public test address 1.1.1.1. Respect the provider's request frequency. Do not repeatedly run this option.

## Diagnostics and recovery

- A single process owns monitor.lock. Separate dashboard locks and WebView profiles allow one dashboard per release. A companion checks for handover about every two seconds and warns if history stops advancing. Never delete the lock to force a switch. Use the versioned notification area shield to reopen a hidden instance. If settings prevent startup, close all copies and keep a private copy of settings.json before moving it aside. Layout positions are in layout.json. Removing just that file resets the window layout.
- High volume can exceed the separate event queues or the transfer buffer. Check the event queue, folder monitoring and transfer catalog health. Restrict watched folders and audit scope. The ETW reader accepts up to 512 distinct flow groups per polling cycle.
- A stopped or unavailable trace never authorizes taking over another trace. A forced process termination can leave **Watchtower.Network.Transfers** active. Check for another copy first. Restart Windows at a suitable time if the orphaned session persists.
- If a database error persists, exit and preserve the entire local data directory before repairing anything. Keep the SQLite database, WAL and SHM files together. Recovery must not overwrite your only copy of the evidence.
- To validate privileged collection, test with an authorized Windows administrator on a trusted system. Confirm the Security channel and file policy using the [audit guide](Windows-auditing.md). Enable the transfer catalog and compare a known browser download with a transfer row and the browser chart. Confirm tracing stops when disabled. Do not infer readiness from simulated tests alone.

The source has automated tests and a live desktop smoke check. It has not received an independent penetration test, a long-running reliability certification or a formal security accreditation.
