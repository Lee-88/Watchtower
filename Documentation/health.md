# Sensor health

Check this screen whenever a page looks unexpectedly quiet. It tells you what Watchtower could read during this session and where the gaps are.

## Read the coverage count

The numerator counts active sensors. The total includes optional sources, so a lower number can be normal. Read the explanation beside each row instead of aiming for every light to be green.

- **Active** means the source is working for the stated check.
- **Info** or **Listening** gives context or indicates a waiting subscription. Some evidence still depends on Windows settings.
- **Limited** means part of a source is unavailable or some observations may have been lost.
- **Off** often means an optional feature has not been enabled.
- **Error** needs attention. Read the detail and time before deciding what to change.

## Local monitor and storage

Check the host name, monitoring uptime and **History from**. Uptime is how long this monitor has been running. The local database and WAL figure includes recent writes waiting to be merged into the main file.

### CPU and private memory

CPU is a recent estimate of processing work. Private memory is memory used by the processes being measured. An initial reading may be missing. Look at the trend when extra windows are open. Close unused pop-outs or use Low resource mode before disabling collection.

## Find the sensor behind a missing result

### Networking

Link counters feed the traffic and packet charts. Neighbours feed [Network devices](devices.md). Connections come from Windows socket information. [Port activity](pulse.md) also has its own Visibility panel. Browser byte counts need the transfer trace, even when browser connections are visible.

### Windows events and folders

Windows Security, Remote sessions, the Defender log and the System log have separate access requirements. Folder changes can work without detailed read auditing. Use **Check coverage** to see recent observations and **Verify settings once** for an optional policy check. See [File activity](files.md) for the difference.

### Protection and optional sources

Defender status, signatures and firewall profiles describe Windows protection settings. A live Defender event feed is different from real-time protection being enabled. Spamhaus needs a current list. Keyboard activity is opt-in. For locked browser profiles select a source in [Cookie monitor](cookies.md).

### Event queue and local history

The queue holds events briefly before the recorder stores them. A warning about dropped records means some evidence may be missing. Check available disk space and [Hardware health](hardware.md). If local history stops advancing, preserve the data folder privately before investigating.

## What to check before changing permissions

1. Make sure the display is live, clear filters and check that the right version owns the recorder.
2. Read the specific sensor message. A disabled feature and a denied Windows log need different responses.
3. Check [Controls](controls.md) for saved options. Prefer the ordinary account for day-to-day work. If one policy reading needs approval, use the one-time check.
4. Wait for the next reading. A recovered sensor cannot recreate everything missed during an interruption.

[Documentation](README.md) · [Event journal](journal.md)
