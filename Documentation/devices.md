# Network devices

Use this screen to understand how your PC is connected and which nearby addresses Windows remembers. It does not scan the whole network.

## Active adapters

An adapter is a network connection such as Wi-Fi, a cable connection or a virtual connection created by a VPN. Check which adapter is active, its local addresses and the speed Windows reports. The link speed is not a measurement of your internet download speed.

If an address looks different from yesterday, check whether you changed network, switched on a VPN or reconnected to the router. One adapter can have several addresses at once.

## Read the neighbour cache

Windows keeps a short address book so it can deliver traffic on a local network. Watchtower reads Windows’ IPv4 and IPv6 neighbour information. **Neighbor cache** is the name on the screen.

- **IP address** is a network address Windows has recorded.
- **Hardware address** is the local link identifier, often called a MAC address. Devices can change or randomise it.
- **State** indicates what Windows currently knows about reaching that address.
- **Adapter** shows which connection the observation belongs to.

### Reachable, stale or incomplete

A recently reachable entry has recent confirmation. A stale entry can simply be old. An incomplete entry means Windows may still be trying to learn the address. Multiple addresses can belong to one device. The row count is not a count of people.

## An unfamiliar device appears

Compare the address, adapter and time with your router’s connected-device list and your own phones, TVs, printers and smart equipment. A guest device may appear under a temporary address. A missing device may simply have had no recent reason to communicate with this PC.

For a suspected connection to an app on this machine, check [Connections](connections.md). For a possible sign-in, check [Remote access](remote.md). Avoid identifying a person by a hardware address alone.

[Documentation](README.md) · [Port activity](pulse.md)
