# Port activity

Use this page to answer “What has been arriving at this PC in the last 15 minutes?” Start with Visibility, then look at the source, the ports involved and whether Windows saw a sign-in.

## Read the service table

Search for a service or a number. For example, try **443** for common secure web traffic. Use **All**, **Live**, **Hits**, **In**, **Out** or **Blocked** to narrow the table. Select a service for sample programs and peers. Use the page buttons for more groups.

- **Live** counts open TCP sessions, including sessions already present at launch.
- **Hits** counts selected incoming packets reaching this PC. They can reach closed ports too.
- **In** and **Out** represent newly sampled TCP attempts or sessions in each direction.
- **Blocked** counts reports from Windows. A blocked packet can also appear as a hit.

> **Example** Twelve hits and twelve blocks might describe the same twelve packets. Adding all the columns will overstate what happened.

## Explore the chart and incoming sources

The chart groups reports into 30-second periods. Hatched time is before monitoring began. Select a busy port to filter the service list. **Busiest inbound ports** compares volume. A tall bar says something was busy. It does not measure how dangerous it was.

Choose an address in **Inbound sources** to see its ports and recent reports. **Connected** means an incoming TCP connection became established. **Sign-ins** are separate Windows events. Compare the account and time in [Remote access](remote.md).

### What service names mean

HTTP often uses 80, HTTPS 443 and FTP 21. Windows file sharing often uses 445 and Remote Desktop 3389. UDP on 443 can be ordinary modern web browsing. Programs can use a different port. Select **Listening ports** to see what is actually waiting on this PC.

## Patterns to review

Watchtower groups reports by source. It flags six distinct local ports within a minute or twelve within fifteen minutes. Twenty blocks on common access ports in a minute or five failed remote sign-ins in two minutes can also raise a pattern. Repeated patterns from the same source have a five-minute cooldown per family.

### When to take a closer look

A successful network or remote sign-in observed within five minutes after a sweep triggers critical review. Check for an expected administrator, shared printer or another device using a shared address. Timing alone cannot identify the person or the software used.

Running a local testing tool by name does not trigger a scan warning. Watchtower evaluates the incoming evidence. It does not automatically block traffic. Check [Alerts](alerts.md) for recorded findings.

## Visibility and missing reports

Open **How detection works** or **Check coverage**. Windows socket readings provide TCP information. An accessible Npcap installation adds selected packet headers. Windows Security events 5152 and 5157 can supply block reports when auditing is available. A zero can mean the source was unavailable.

### Limits and optional alerts

Traffic stopped by your router never reaches the PC. Short attempts, some adapters and busy periods can leave gaps. The live view keeps a bounded recent window, so a flood can displace older reports.

If you already use Suricata, Watchtower can follow new entries in an optional local alert-only file. It does not install a separate detection engine. The included port activity reference explains file placement and rotation.

[Documentation](README.md) · [Port review](ports.md) · [Sensor health](health.md)
