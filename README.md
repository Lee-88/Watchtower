![Watchtower](banner.jpeg)

# Watchtower

Watchtower is a desktop monitor for Windows x64. It brings browser cookies, network traffic, inbound port activity, Windows security events and drive health into one dashboard. Open individual views in separate windows to follow live activity while you work.

**[Download for Windows x64](https://github.com/Lee-88/Watchtower/releases/latest)** · [Documentation](Documentation/README.md) · [User guide](docs/User-guide.md) · [Release history](https://github.com/Lee-88/Watchtower/releases)

## New in 1.5.1 · In-app documentation

Choose **Documentation** below **Controls** to search the offline guide, or press **F1** for help with the current screen. You can also [read the guide on GitHub](Documentation/README.md).

## Cookie monitor

Open **Monitor → Cookie monitor** to see which supported browser profiles are available. Choose a profile to review sites, likely cookie purposes, privacy impact and expiry. Select an unavailable profile for an explanation.

- **Watch a cookie** to see when it changes, disappears or returns. Use **Watching** to revisit your list and the Back arrow to return to your previous view.
- **Review before removing**. Choose one cookie, or hover over a row and tick several. **Select all** applies to the current page. Removing cookies can sign you out or reset an opt-out. This cannot be undone.
- **Choose how to connect**. Saved profiles work without an add-on. Close the browser when asked before removing saved cookies. An optional browser extension adds live updates and removal while browsing.

Impact ratings are estimates. Watchtower does not block cookies or verify your consent status. Read the [cookie guide](docs/Cookies.md) for supported profiles, permissions and limits.

## Quick start

1. Open the [latest release](https://github.com/Lee-88/Watchtower/releases/latest). Under **Assets**, download the file ending in **-win-x64.zip**.
2. Right-click the ZIP and choose **Extract All**. Keep the extracted files together in a permanent folder.
3. Launch **Watchtower.exe** from that folder using your standard Windows account.
4. Open **Sensor health** to check which sources are active. For automatic startup, enable **Controls → Start at sign-in** and save your preferences.

The portable build includes .NET 10 and requires the [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/). Monitoring runs while the app is open and the PC is awake.

Upgrading from an earlier version? Extract 1.5.1 to a separate folder and follow the [recorder handover guide](docs/User-guide.md#keep-monitoring-during-an-upgrade).

Version 1.5.1 is unsigned. Windows may show an unknown publisher warning. To verify your download, open PowerShell in the download folder and compare the result with the SHA-256 value in the release notes. If the values differ, do not run the file.

```powershell
Get-FileHash .\Watchtower-1.5.1-win-x64.zip -Algorithm SHA256
```

## What you can investigate

| Question | Where to look |
| --- | --- |
| Which tracking cookies have returned? | **[Cookie monitor](docs/Cookies.md)** groups records by browser and site, estimates privacy impact and flags changes to watched cookies. |
| Which apps are connecting to the internet? | **Connections** shows processes and endpoints. **Traffic history** shows how network usage changes over time. |
| Is a remote address trying several ports? | **Port activity** groups inbound observations by source and service. Select a source to inspect the ports involved. |
| Did a connection lead to a sign-in? | Compare **Remote access** with the source address and time of the connection. |
| Which files changed? | **File activity** shows changes in selected folders. Recording file reads requires additional Windows auditing. |
| Why did a drive stop responding? | **Hardware health** groups Windows storage errors, retries and connection resets by time and device. |

Watchtower observes the PC it runs on. It cannot see every device on the network or identify which tool a remote host used. An alert is a starting point for investigation. Check the underlying events and sensor coverage before drawing conclusions.

## Privacy and permissions

Watchtower stores history locally in `%LOCALAPPDATA%\Watchtower`. Records can include account names, addresses, process names and file paths. Watchtower does not encrypt this database. Review exported reports before sharing them.

Cookie monitoring checks supported profile files for metadata. Site and cookie names can reveal activity. The optional extension receives browser cookie objects and sends only metadata to Watchtower on this PC. The optional Disconnect tracker list downloads on request. Matching takes place locally.

Keyboard activity and detailed transfer monitoring are off by default. Optional keyboard monitoring counts active seconds without recording key values. Some Windows event logs require additional permissions. See [Windows auditing](docs/Windows-auditing.md) for setup and verification.

## Build from source

From the repository root, run the following in PowerShell on Windows x64 with the .NET 10 SDK installed.

```powershell
.\Build.ps1 -VerifyDesktop
```

The script restores dependencies, runs the tests and desktop verification, and writes the portable build to `dist`. Use `-GetSdk` to download a verified SDK into the project folder if needed.

## Documentation

- [Cookie monitoring, removal and optional live access](docs/Cookies.md)
- [User guide and alert interpretation](docs/User-guide.md)
- [Port activity and detection limits](docs/Port-activity.md)
- [Storage errors and hardware diagnostics](docs/Hardware.md)
- [Maintenance and updates](docs/Maintenance.md)
- [Third-party notices](THIRD-PARTY.txt)

## Licence and limitations

Watchtower’s original code, browser add-on and documentation are available under the [MIT licence](LICENSE). Keep the copyright and permission notice with copies or substantial portions. Artwork, third-party components and optional data feeds are covered separately.

Read the [terms and safety notes](docs/Terms.md) before use. Only monitor devices and browser profiles you are authorised to manage. Keep independent backups. Watchtower can miss events or produce false alarms and cannot guarantee protection or recovery.
