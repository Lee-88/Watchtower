# Connections

Use this page to see which programs currently have network connections or are waiting for traffic. It is a changing snapshot, so a short connection may be gone by the time you look.

## Find the program

Start with **Established** to see active TCP connections. Search by program, process ID (PID), IP address or port. Select a row for the executable path where Windows provides it, the two endpoints, state and first observation.

**All sockets** includes listeners and bindings. **Browsers** and **Non-browser TCP** separate likely browser activity by program name. A browser can make many connections for a single tab. The browser label never exempts a connection from risk checks.

### When the owner is missing

The process may already have exited or Windows may restrict access to its details. Process IDs can be reused. Compare the time and executable path before linking two records to the same application.

## Understand the two ends

**Local** means the address and port on this computer. **Remote** means the other end, which can be on your own network. **Same computer** covers local communication. **Likely inbound** and **Likely outbound** use clues from socket state, listeners and port numbers. The direction can be uncertain.

> **Example** A browser using a high local port to reach remote port 443 is a common web connection. It does not mean the PC is accepting visitors on port 443.

### TCP listeners and UDP bindings

Windows supplies these readings through its network tables. **TCP listeners** are waiting for new connections. A **UDP binding** reserves a local port but may have no fixed remote address. Use [Port review](ports.md) for listening scope and firewall context.

## Investigate a flagged peer

Filter by **Flagged peers**, then check the process, address and observation time. Use **Event history** to look for earlier activity. Check whether any optional reputation data is current in [Sensor health](health.md).

### Look up IP registration

For eligible public addresses, **Look up IP registration** uses IANA’s registry directory to find the regional provider and sends that address to the provider. Results can be reused in memory for up to six hours. Private or special addresses are not sent for public lookup.

The organisation may operate hosting or a shared network. The country field describes registration. Neither identifies the person at the keyboard or proves where they are.

[Documentation](README.md) · [Port activity](pulse.md) · [Event journal](journal.md)
