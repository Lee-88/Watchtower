# Controls

Use this page to choose what Watchtower records and when it interrupts you. If you have just installed it, start with the defaults and check Sensor health before turning on more collection.

## Set up a quiet everyday monitor

1. Leave **Desktop alerts**, **Quiet mode** and **Low resource mode** on. This keeps critical warnings visible without showing a pop-up for every high alert.
2. Check **Monitored folders**. Remove locations you do not want watched. Leave **Trusted source addresses** empty unless you know exactly which device belongs there.
3. Decide whether to start at sign-in. Leave the optional transfer and keyboard sensors off until you have a question they can answer.
4. Choose **Save preferences**. Check [Sensor health](health.md) for what is actually running.

Switches, history days, folders and trusted addresses are edits until you save. Leaving the page can discard unsaved changes. **Documentation** opens help in a separate window so you can keep those edits in view. Online actions, layout reset and the alert preview have their own buttons and do not wait for Save.

> **If Save is greyed out** an earlier copy may still own the recorder. Click **Companion** in the top bar. Keep the earlier version open until the new one is ready. The recording copy is the one that can save shared settings.

## Monitoring switches

Here’s when to use each setting, how it works and what to check afterwards.

### TCP and UDP transfer catalog

**Off by default.** Choose this to investigate which program moved data during a spike. Watchtower uses Event Tracing for Windows (ETW), a Windows reporting service. It groups send and receive reports by program, direction and network addresses. It does not save message contents.

An administrator session is required. A standard sign-in launch may leave this sensor unavailable even if the switch is on. Review the [Transfer catalog](transfers.md) chapter before changing how you run the app. Turning it off stops future collection. Previous records follow the history policy.

### Keyboard activity

**Off by default.** Counts seconds in which keyboard activity was detected on this desktop. Ten keys in one second can count as one active second. No typed text, key codes or application names are saved by this sensor.

Use it to compare periods of typing with [Traffic history](traffic.md). Watching a video, using a mouse or reading can all look idle. Get permission from other people who use this desktop before enabling it.

### Desktop alerts and Quiet mode

**Both on by default.** Desktop alerts controls the separate notification window. Quiet mode limits those interruptions to critical events. Turn Quiet mode off if you also want high alerts on the desktop. Turning Desktop alerts off prevents those pop-ups even if Quiet mode is off.

Find recorded findings in [Alerts](alerts.md). Dismissing a notification leaves its record open. A test notification checks the window appearance only.

### Low resource mode

**On by default.** Visible charts refresh less frequently. Background collection keeps its own schedule. Leave this on for an always-on display. Turn it off if you need a quicker visual response. Opening many detached views can still increase memory use.

### Start at sign-in

**Off on a fresh setup.** Windows opens this copy under your account at sign-in with standard privileges. The saved command points to the executable in its current folder. It does not start a system service before login.

Keep the extracted folder together. After moving or upgrading, confirm the new copy is recording, then select this option there and save again. The entry is named **Watchtower** under `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`. Use Controls to manage it.

## History limit and disk space

Choose **1 to 30 days**. The default is 30. Saving a shorter period can permanently remove older records after confirmation. Export important filtered pages first. Increasing the number later cannot bring records back.

The main database has a 512 MiB limit at its normal page size. Busy systems can lose older entries sooner. Watchtower keeps detailed samples for about an hour, then uses minute totals for longer trends. Routine cleanup runs at startup and about once a minute while recording. It cannot clean up while closed.

### Why the folder can be larger than the limit

The database reuses space, so deleting records may not immediately shrink the file. The temporary write log, web view, exported reports, saved settings, watchlist and downloaded references have separate storage. Windows also keeps its own event logs. The history setting does not clear those files or delete browser cookies.

## Monitored folders

New installations start with the local **Documents**, **Desktop** and **Downloads** folders that Watchtower can find. Select **Add folder**, choose a local folder and save. Its subfolders are included. Choose a folder’s remove control and save to stop watching it. Removing a folder here leaves your files on disk.

Up to 32 local folders are supported. Network shares are excluded. Avoid watching an entire drive. A browser cache or a busy build folder can produce so many changes that useful events get buried. The app excludes its own data folder.

> **Try it** with a small folder you own. Create a disposable text file and rename it. Find the change in [File activity](files.md). Seeing who read a file requires separate Windows auditing.

## Trusted source addresses

Trust reduces selected remote-access alerts. It never opens a firewall port, authorises a sign-in or makes an address safe. It does not remove historic evidence.

Enter one exact IPv4 or IPv6 address per line, up to 128. Do not enter website names, ranges or wildcards. Check the address against the device itself or your router before saving. A home router can give yesterday’s address to a different device.

### When to remove trust

Remove a line and save if a device leaves the household, an address changes or you cannot identify its owner. Several people may share the same public address. Investigate a noisy warning before deciding to trust its source.

## Online resources

These buttons make separate requests. They do not require you to save other edits first. Services can see ordinary connection information such as your public IP. A failed lookup means the result is unknown.

### Spamhaus DROP · Get lists

Downloads IPv4 and IPv6 lists of networks identified by The Spamhaus Project. Matching happens on this PC. Watchtower does not upload your connection list. A match is a reason to investigate the local program and time.

Matching stops when the older source is more than 48 hours old. Refresh manually if you want to keep using it. A recent download can be rate limited. Check the DROP usage terms in the maintenance reference before using the feed.

### Microsoft Defender · Update

After confirmation Watchtower asks the installed Microsoft Defender client to update its security information. This action requires an administrator and an active Defender installation. Windows controls the update source. It does not run a full malware scan.

For an ordinary account, open **Windows Security → Virus & threat protection → Protection updates** where available. Check the reported age under Sensor health after updating.

### Component versions · Check

Checks Microsoft and NuGet for newer stable versions in the same major release as the bundled .NET runtime and four directly referenced libraries. Your activity history and installed version numbers are not uploaded. The check installs nothing and cannot assess every dependency.

The portable build includes its own runtime. Updating a separate .NET installation does not replace the copy in Watchtower. Check the project’s release notes for a newer build.

### Other online actions

[Advisories](advisories.md) can fetch the CISA catalog or send a selected CVE number to NIST. [Connections](connections.md) can send a public IP to its regional registry. [Cookie monitor](cookies.md) can fetch the optional Disconnect list. Each action has a separate purpose. The documentation viewer works offline.

## Local storage and file guide

Controls shows the data folder for your Windows account. To find it in File Explorer, enter `%LOCALAPPDATA%\Watchtower` in the address bar. The folder containing **Watchtower.exe** is separate. Treat your local data folder as private.

### History and temporary files

- `activity.sqlite` stores samples, events, alerts and optional transfer records. They may contain addresses, account names and file paths. Watchtower does not encrypt this database.
- `activity.sqlite-wal` holds recent database writes. `activity.sqlite-shm` helps coordinate access. Never delete either to free space while the app runs.
- `monitor.lock` and versioned dashboard lock files coordinate running copies. Forcing a handover by removing them can interrupt monitoring.
- `WebView-…` folders hold local display runtime data. These are separate from the browser profiles listed by Cookie monitor.

### Preferences, layout and comparison files

- `settings.json` keeps saved monitoring choices, trusted addresses and folder paths.
- `layout.json` stores the dashboard views and their positions, sizes and pin states.
- `port-reference.json` holds your saved listener comparison. Replace it only after reviewing changes in [Port review](ports.md).
- `spamhaus.json` and `cisa-advisories.json` are downloaded reference data. Their freshness is separate from activity retention.

### Browser and optional alert files

- `cookie-watch-v4.json` keeps hashed cookie identifiers, watch choices and observation times. Hashes are not encryption. Older watchlists can be imported. Clearing activity history does not reset a watchlist.
- `cookie-catalog.json` stores the optional tracker list. Browser messaging registration files connect approved extensions to the local app. Use the disconnect control before uninstalling.
- `suricata-alerts.json` is an optional alert file supplied by a separate sensor. Its owner must rotate it. Watchtower does not install that sensor.
- Exported reports live where you chose to save them. Keep them private and delete them separately when no longer needed.

## Desktop windows and upgrades

**Preview alert → Test** shows a sample notification without recording a real incident. **Restore the default layout → Reset** clears the saved layout for the next launch. It leaves monitoring preferences and history in place.

### Arrange a second monitor

On a dashboard choose **Pop out**, move the window and use the pin if it should stay above other windows. Use the columns icon to save the open views. Restore minimised windows before saving. The guide itself is a separate reader and is left out of saved layouts.

### Replace or remove Watchtower

Extract the next release into a different folder. Start it while the original is running. Once the companion is ready, exit the older copy from its tray icon. Check the [Event journal](journal.md) for handover and review sign-in startup. Brief gaps are possible.

Before uninstalling, turn off sign-in startup and save, disconnect optional live browser access and remove the extension. Exit all copies before removing the program folder. Preserve a private backup of the whole data directory if you need the history. Removing the data directory discards your records and preferences. Exports remain separate.

[Documentation](README.md) · [Sensor health](health.md) · [Cookie monitor](cookies.md)
