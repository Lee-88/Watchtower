# Alerts

This is the recorder’s list of high and critical findings. If a notification has just appeared, begin with the time, source and evidence rather than the colour of the warning.

## Review an alert

1. Choose **Unreviewed** or search for an address, event or process. Use the date boxes if you know when it happened.
2. Open the row. Read **Observed**, **Source** and the available account, process, path and address details. Compare them with what was happening at the time.
3. Follow the relevant screen or search [Event journal](journal.md) for the minutes before and after it. Save the current page privately if you need a record.
4. Choose **Mark reviewed** once you have investigated. Find it again under **Reviewed** while it remains in history.

Reviewing changes the local journal. It does not fix a drive, remove a threat, close a connection or change Windows. If the button is unavailable in a companion, use the recording copy.

## Understand severity and notification behaviour

**High** deserves investigation. **Critical** gets priority because delay may matter. The labels describe Watchtower’s assessment of a report. Duplicate suppression can group repeated activity. Counts do not tell you how many people or files were affected.

### A pop-up disappeared

**Dismiss** closes the notification. The finding can still be open in the journal. Quiet mode shows only critical notifications. High findings remain here. Use **Controls → Desktop windows → Test** to preview a notification. The preview does not create a real alert.

## Decide where to check next

### Windows Defender or account changes

Open Windows Security and compare **Protection history** with the time and affected item. A detection and its subsequent removal are different events. Check the recorded outcome. An unfamiliar command can also come from an approved program. Do not allow a flagged item just to silence an alert.

For a new administrator, cleared log or remote sign-in, verify who was expected to be making changes. If you confirm unauthorised access in progress, disconnect the affected PC from the network and use a separate trusted device to seek help.

### Network patterns

Check the actual program and the addresses on both ends. Compare [Port activity](pulse.md) with [Remote access](remote.md). A pattern can come from an approved administrator or a shared network. A reputation match needs context.

### Storage errors or rapid file changes

For a failed write, save work elsewhere and check [Hardware health](hardware.md). For a burst of renames or deletions, check [File activity](files.md), sync tasks and recent bulk changes. Preserve your backup before trying to repair anything.

[Documentation](README.md) · [Sensor health](health.md)
