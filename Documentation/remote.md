# Remote access

Use this timeline to distinguish an attempted connection, a Windows sign-in and a remote desktop session. They are separate stages and you may only see some of them.

## Check a time you are worried about

Set **From** and **To** around the time. Start with **All levels** and open a record. Compare the account, event number, remote address and time with any support sessions, shared drives, printers or backups you recognise.

If an address is available, search for it in [Event journal](journal.md). Compare [Port activity](pulse.md) if the activity is recent. A network sign-in can occur without anyone seeing your desktop.

## Read the Windows event numbers

### Sign-in succeeded or failed

**4624** is a successful sign-in. **4625** is a failed attempt. Where recorded, type 3 means a network sign-in such as accessing a share. Type 10 is a remote interactive sign-in, often Remote Desktop. Check the account and source together.

A string of failures followed by a success deserves attention. Several devices can share one address and the accounts can differ. Windows Remote Desktop session records can add useful context independently of the Security log.

### File and printer sharing

**5140** records access to a network share. **5145** concerns a permission check for a specific item in a share. An access check alone cannot tell you whether somebody opened and copied a file. Check [File activity](files.md) for available object access evidence.

## Why the page can be empty

Select **Check coverage**. Read the Windows Security and Remote sessions rows separately. Clear text, date and level filters with **Reset**. Consider whether the event happened outside retained history.

### Live but unverified

Windows can allow the program to receive events while restricting who can inspect the settings that create those events. **Verify settings once** requests approval to read four audit settings. The check supports English Windows audit reports. It does not change policy or permanently elevate Watchtower.

A policy reading tells you the setting at that time. It does not prove an event was recorded yesterday. **Access denied** for the log itself means a gap in that feed. Review the audit guide before changing permissions.

## If you recognise the source

For a known backup or support PC, investigate its normal schedule before trusting an address. If appropriate, add only its verified exact address in [Controls](controls.md). Trust can reduce some warnings. It does not give anyone permission to connect.

[Documentation](README.md) · [Alerts](alerts.md) · [Sensor health](health.md)
