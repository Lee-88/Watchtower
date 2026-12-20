# Port review

A listener is a program waiting for a possible connection. Use this inventory to see which program owns a port, where it listens and what has changed.

## Find a listener

Start with **Network TCP**. Search for a port number, app or service. Open a row to see the program, local address, common use and any matching inbound rules.

- **New TCP listeners** shows changes against your comparison.
- **Remote access & sharing** narrows the list to common services worth checking.
- **This PC only** shows local listeners used by programs running together on this computer.
- **UDP bindings** lists programs that have reserved a UDP address and port. UDP does not maintain a TCP-style connection.
- **All endpoints** combines the available categories.

## Understand listening scope

A loopback address such as `127.0.0.1` or `::1` normally serves programs on this PC. An address belonging to one adapter narrows the listening location. A wildcard such as `0.0.0.0` or `::` can include several interfaces.

> **Example** Seeing 445 listed can simply mean Windows is ready for file sharing. Check scope, firewall rules and recorded connections before concluding that someone accessed a file.

### Firewall rules naming a port

The page looks at enabled inbound rules for current profiles and matches explicit ports or short ranges. A listed rule can have additional conditions. Application rules, wider ranges, network profiles, router settings and VPNs can all change reachability. **None listed** is not a guarantee that traffic cannot get through.

## Make a useful comparison

1. Check the current list while your usual apps are running. Investigate unfamiliar entries first.
2. Choose **Save comparison** after you recognise the listeners. This replaces the saved reference.
3. Return after installing or updating software and select **New TCP listeners**. An unfamiliar change can be a new service installed with a legitimate update.

Without a saved reference, the first complete reading in this session is used. Changes require two readings. Comparisons pause when a reading is incomplete. The reference concerns TCP listeners and is stored separately from the activity history.

## Where to go next

For recent arrivals, open [Port activity](pulse.md). For actual open connections use [Connections](connections.md). Check [Defence centre](defence.md) before changing firewall or sharing settings. Watchtower does not send a probe to test reachability.

[Documentation](README.md) · [Controls](controls.md)
