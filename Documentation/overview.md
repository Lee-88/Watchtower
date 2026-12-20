# Overview

Start here when something feels unusual. The dashboard shows what this computer is doing now and gives you a few useful places to look next.

## Read the four numbers

- **Download** is data arriving on the monitored network adapters. Streaming, synchronising files and installing updates can all raise it.
- **Upload** is data leaving. A video call or a cloud backup can use a lot of it.
- **Active TCP** counts established connections. A single browser tab can make several. This is not a count of people using your computer.
- **Open alerts** counts recorded high and critical findings awaiting review. Select it to read what Windows or Watchtower actually observed.

Select a number to open its detailed view. A brief burst can be normal. Look for a repeated change you cannot explain.

## Follow a spike

1. Choose **5 min** to study a recent burst or a wider time range for context. The range affects the history chart. Live rows can change while you read.
2. Hover over **Network throughput** to compare the time and direction. The green and blue lines represent download and upload.
3. Check **Connections by app** and **Live connections**. The ring counts connections. A program with one connection can transfer more than a browser with twenty.
4. Check [Traffic history](traffic.md) and [Transfer catalog](transfers.md) if collection was enabled at that time. Look for activity at the same time in the [Event journal](journal.md).

> **Example** You finish work and the upload line rises. A backup program appears in the transfer records. Check its scheduled backup time before assuming a remote user was involved.

## Read the activity feed and coverage

**Activity feed** shows recent events. Open one for details or use **Journal** to search further back. A banner at the top may point to a critical alert, a sensor problem, a drive warning or an incoming traffic pattern.

Select **Sensor coverage** at the bottom left for a breakdown. An optional sensor being off is normal. If a reading seems too quiet, check [Sensor health](health.md) before treating a blank chart as a result.

## Use the top bar

### Find your way back

The sidebar button hides or reveals the menu. Use the Back arrow, your mouse Back button or **Alt + Left** to retrace recent views in this window. Back closes an open detail first. Click a highlighted breadcrumb after applying a filter to return to your previous view.

Press **F1** for the current chapter. Choose **Documentation** under Controls for the full index. Search the guide with **Ctrl + K**. Closing the guide leaves the dashboard alone.

### Pause, pin and hide

Pause freezes this display while the recorder continues. Resume before judging a live reading. Pin keeps the window above other windows. The minimise-to-tray control hides the dashboard. Double-click the Watchtower shield in the notification area to restore it.

Closing the main dashboard exits that copy. Closing a detached page only closes that window. A pinned panel can reveal sensitive information on a shared screen.

### Pop out and save a layout

Open a page and choose **Pop out**. Move the detached view to another display. Try Hardware health on one screen and Traffic history on another. Use the columns icon to save the visible windows and their positions. **Controls → Restore the default layout** clears the saved arrangement for next time.

[Documentation](README.md) · [Controls](controls.md) · [Sensor health](health.md)
