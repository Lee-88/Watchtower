# Hardware health

Windows keeps a surprisingly good diary of disk trouble. It could be a little better at knocking on the door when something important lands in it.

## A save failed or a drive warning appeared

1. Check the **last reported** time and the drive name. A warning on launch may describe an earlier event.
2. Save new work to a different physical drive. A second folder or drive letter can still be on the same hardware.
3. Check whether you have a readable backup. If the only copy is on a drive that clicks, freezes or disappears, stop using it and consider professional recovery before trying repairs.

> **Caution** A repair or full scan can put more load on a failing drive. Protect the files first. Watchtower reads Windows reports and device information. **Check again** does not write a test file or repair anything.

## Find the affected device and time

Choose **All hardware** first. Compare **1 hour**, **24 hours** and **7 days**. In **Reports over time**, select a bar to inspect a busy period. The totals, recent reports and busiest interval count reports. One failed save can produce many reports.

Select a drive to narrow the view. Match the model, size, connection type and time as well as the letter. Windows may reuse disk numbers. **PC & unassigned events** includes reports that could not confidently be tied to a drive.

### A new USB drive shows errors

A cable, hub, power supply, enclosure, controller or the drive itself can interrupt communication. The age and brand alone do not settle it. Once important files are safe, compare reports before and after one change at a time. Keep the seller’s purchase and warranty details handy.

## Understand What happened

Open a row for evidence. The source and event number go together. Watchtower groups similar Windows System log reports so a burst is easier to read.

### A reset, retry or failed operation

A controller reset such as **129** means Windows tried to restore communication. **Disk 153** means it retried a request. **Disk 154** means a request failed. **NTFS 140** concerns a failed write to the file system’s transaction log. Repeated failures or an actual failed save call for prompt attention.

### A hardware report or unexpected shutdown

Windows Hardware Error Architecture (WHEA) records errors reported through the hardware and operating system. Read whether Windows corrected an error. A power or unexpected shutdown record tells you the previous session ended abnormally. It may not explain why.

## Watch for changes and recording gaps

**Mark time** sets a temporary marker for all hardware in this window. Wait for a successful refresh. **Clear mark** removes the marker, leaving the reports untouched. Closing the window also clears it.

**Recording history** shows completed gaps longer than 15 seconds in the last hour. Sleep, a restart or recorder handover can interrupt Watchtower while Windows retains its own reports. Two events close in time can be related without one having caused the other.

### Share a report privately

**Copy summary** includes the whole snapshot, even rows hidden by your filters. Drive serial numbers are omitted. Check the clipboard contents for device details and timestamps before sharing.

[Documentation](README.md) · [Event journal](journal.md) · [Sensor health](health.md)
