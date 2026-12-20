# Packet counts

A packet is one unit of network traffic. The number of packets tells you how often data moved. The byte total tells you how much moved.

## Read the graph and table

Choose a time range and, for earlier activity, set **Window ending**. Select **Now** to resume the rolling view. **Packets per second** compares inbound and outbound rates. The **Interval catalog** shows counts and bytes for recorded periods.

**Sampled** tells you how much time was observed. Compare rates if rows cover different durations. The first reading sets a starting point. A dash means the value was unavailable.

> **Example** Two hundred packets in ten seconds is twenty packets per second. A ten-second call and a file download can have similar packet counts and very different byte totals.

## Follow an interval

Select a table row to open [Transfer catalog](transfers.md) for that period. Use Back to restore your previous range. **Browser bytes** and **Keyboard active** depend on optional sensors. Older packet totals can exist even when detailed transfer rows were never recorded or have expired.

## What is counted

Windows interface counters include traffic aimed at one device and traffic meant for several devices. Watchtower prefers physical adapters to reduce duplicate counting. A VPN, virtual adapter or network change can still alter what is visible.

### Why there is no packet to open

The table stores totals. It has no message bodies, passwords or raw packet files. For incoming attempts and Windows blocks use [Port activity](pulse.md). For amounts over time use [Traffic history](traffic.md).

[Documentation](README.md) · [Sensor health](health.md)
