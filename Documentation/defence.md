# Defence centre

Use this page to find Windows settings worth checking. The aim is to understand what this PC currently allows before changing anything.

## Read a protection check

Select a row under **Protection checks**. Read the observation, why it matters and the suggested next step. Look at the time of the last check. **Check again** requests a fresh reading. Normal background checks run about every five minutes.

Green applies to the particular test. A warning may describe something you deliberately use. If a check is unavailable, Windows may have withheld a setting or the required component may be absent.

## What Windows is reporting

### Firewall and network profiles

Watchtower checks incoming defaults for Windows Firewall. Public, Private and Domain are different sets of rules. The active profile depends on the network Windows recognises. An exception may still allow a program through.

Use [Port review](ports.md) to see which programs are waiting for connections. Changing network classification affects other programs too. Check why a rule exists before changing it.

### Remote access and file sharing

**Remote Desktop** allows an interactive desktop session when configured and permitted. **Remote Assistance** supports help invitations. **Windows Remote Management** supports administration. **SMB1** is an older file-sharing component.

A setting being enabled tells you about availability. For actual recorded sessions look in [Remote access](remote.md). If an employer or support provider manages the computer, check with them before changing these services.

### Microsoft Defender and restart status

Review the exact Defender indicators shown. Compare them with Windows Security and [Sensor health](health.md). Another security product may be managing protection. A pending restart means Windows has work to finish. Save your work before restarting.

## Review and update

Use the Windows settings buttons to open the relevant Windows page. Watchtower leaves the decision to you. **Pending Windows updates** uses the local Windows Update cache. Its results depend on when Windows last checked.

### A result says no updates

Open Windows Update for the current status. Cached results may be old, limited to 50 entries or omit drivers, hidden items and third-party products. For published problems in a browser or another product see [Advisories](advisories.md).

## Live on this PC

The small chart gives context while you check settings. A busy network during an update is common. For process and time detail, use [Connections](connections.md) and [Traffic history](traffic.md). The resource figures refer to Watchtower as labelled on the screen.

[Documentation](README.md) · [Port review](ports.md)
