# Event journal

The journal is the place to put separate clues in time order. It holds selected events collected by Watchtower. Windows has additional records in its own logs.

## Rebuild a short timeline

1. Set **From** a few minutes before the event and **To** a few minutes after it. Start with **All levels**.
2. Search for one useful detail, such as a process name, part of a path, an event number or an address.
3. Open a row and check its observed time, source and details. Clear the search to see what else happened around it.
4. Use **Older** and **Newer** to move through pages. Use **Reset** to return to the default view.

> **Example** A burst of file changes, a network upload and a backup program starting at the same time give you something specific to check in the backup program’s own history.

## Read the levels

**Info** gives routine context. **Notice** highlights a change or something to check. **High** and **Critical** are prioritised in [Alerts](alerts.md). A reviewed finding can still appear in the timeline.

### Why times or counts differ

A monitor can observe an event after Windows produced it. Repeated reports may be grouped or suppressed. The process may have closed by the time you inspect it. Time filters use local time. Check for changes to the PC clock, sleep and recorder handover.

## Export a useful record

**Export page** saves up to 150 records from the current filtered page as JSON, a structured text file. For more records, move to another page and export to a new filename. Avoid posting raw exports on public issue trackers.

### Retention and gaps

The days setting and storage limits can shorten the available history. Exported files have their own lifetime. Check [Sensor health](health.md) for the oldest retained data and any collection errors. The hardware screen can show recent sampling gaps. [Controls](controls.md) explains how the database and temporary files work.

[Documentation](README.md) · [Remote access](remote.md)
