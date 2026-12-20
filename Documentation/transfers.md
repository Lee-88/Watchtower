# Transfer catalog

Find the programs that sent or received data during a particular period. This optional feature records connection details and byte counts. It cannot reconstruct a web page, message or downloaded file.

## Enable collection only when you need it

In [Controls](controls.md) enable **TCP and UDP transfer catalog** and choose **Save preferences**. Windows requires an administrator session for this trace. Check [Sensor health](health.md) for the result. The usual standard account is enough for many other screens.

If you need elevated collection, first verify the package and keep the whole folder protected against modification by other accounts. Close standard copies before changing privilege levels. A sign-in launch normally runs with standard privileges.

## Read a transfer record

Search by process, PID, IP or port and set **From** and **To**. Select a row to inspect its local and remote endpoints, direction, protocol, transfer time, bytes and number of events. **Export page** writes only the current filtered page.

### What one row represents

Event Tracing for Windows reports send and receive operations. Watchtower groups similar operations by process, addresses, ports, protocol and direction roughly every two seconds. A single download can produce several rows. The event count is not a packet count.

### Why totals can disagree

A network adapter measures traffic at a different point. Local traffic, VPNs, buffering, network hardware and dropped trace events can all affect the comparison. The app limits how many groups it can process per cycle to protect the rest of the monitor.

## If the table is empty

Clear filters, check the time and confirm the sensor was running then. A newly enabled trace can only record future activity. Try selecting an interval in [Packet counts](packets.md). On a busy machine check for loss messages before treating partial results as a complete list.

> **Privacy** An export can reveal where a program connected and when. Watchtower does not save packet bodies, decrypted requests or browsing URLs in this catalog. Still review the file before sharing it.

[Documentation](README.md) · [Connections](connections.md) · [Traffic history](traffic.md)
