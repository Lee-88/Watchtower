# Traffic history

Compare how much data moved, which part may have come from browsers and whether there was keyboard activity around the same time.

## Choose a time window

Choose **5 min**, **1 hour**, **24 hours**, **7 days** or **30 days**. The chart normally rolls forward. Set **Window ending** to look back at a particular time. Select **Now** to follow current activity again.

Hover over the charts to read a particular interval. Wider ranges group samples together. A short burst can look much smaller in a daily view. Missing samples can follow sleep, an upgrade or a recording gap.

## Compare the four charts

### Network throughput

Windows adapter counters measure received and sent data. The chart shows average rates for the sampled interval. Totals below show amounts. **KiB/s** means 1,024 bytes per second. A download at 1 MiB/s for ten seconds moves about 10 MiB.

### Browser traffic

This chart uses the optional TCP and UDP transfer catalog and browser process names. Short-lived programs, embedded browsers and missed events can change the estimate. A blank chart can mean the transfer sensor was off. It cannot show which exact page or tab used the bytes.

### Keyboard activity

The optional keyboard sensor counts active seconds per interval. Typing repeatedly during one second still contributes one second. Holding a key can produce repeated activity. Mouse use, reading, watching video and some remote sessions can all produce little activity here.

### Established TCP

Compare the average number of established connections from all programs with browser processes. A busy browser can open many mostly idle connections. Counts work even when browser byte measurement is off.

## Investigate activity while you were away

1. Set the end time just after the spike. Narrow the range until you can identify the busiest minutes.
2. Compare upload and download. Look for matching times in [Transfer catalog](transfers.md) and [Event journal](journal.md).
3. Check scheduled backups, update services and cloud synchronisation. An upload during a quiet keyboard period cannot prove remote control.

> **Tip** If the optional charts show dashes, check [Sensor health](health.md). Turning a sensor on today cannot recreate yesterday’s missing readings.

[Documentation](README.md) · [Packet counts](packets.md)
