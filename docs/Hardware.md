# Hardware health

Watchtower reads the Windows System log and the current device list. It never writes test files or repairs a drive as part of this check. A quiet log cannot guarantee a healthy drive.

## If a save failed or errors keep appearing

1. **Stop saving to that drive.** Use **Save As** to save open work to a different physical drive. A second folder or partition on the same disk can fail with it.
2. **Check your backup.** Open important files from the backup copy. If the affected drive holds your only copy and it clicks repeatedly, freezes, disappears or keeps reporting errors, stop using it and contact a data recovery specialist before trying again. [Seagate’s first steps after data loss](https://www.seagate.com/files/www-content/services-software/en-us/docs/data-loss-faq-tp-638-1-1206us.pdf) explain how to avoid further damage.
3. **Protect the originals.** Avoid stress tests, full scans, formatting, initialising and repair tools such as CHKDSK while the only copy is at risk. [Seagate recommends backing up before repairs](https://www.seagate.com/support/kb/seagate-usb-external-drive-diagnostics-006153en/).

## Find out when it happened

1. Open **Monitor → Hardware health**. Start with all devices over the last hour. Compare the newest report with the time of a failed save or restart. Switch to 24 hours or up to seven days to look for earlier incidents. Shorter retention settings and missing Windows records can limit history.
2. Choose a current drive to narrow the list. Windows can reuse disk numbers and letters. The model, size and connection reflect the last details Windows reported. A missing model means details were unavailable. Keep all devices visible when a drive disappeared or the report names only a controller.
3. Use **Check again** for updated reports and device details. This rechecks Windows records without opening files on the drive. If Windows reports are unavailable, check the last successful update before relying on the numbers.
4. **Copy summary** puts the whole snapshot on your clipboard, even when filters hide some items. It omits drive serial numbers. Review the device details and times before sharing with support.
5. Under **Watch for changes**, use **Mark time** to watch for newer events across all hardware in this window. It only sets a time marker in memory. Wait for the next successful check. Use **Clear mark** to remove it. The marker disappears when the window closes.

## Why a warning appears

**Recording history** shows completed gaps over 15 seconds between Watchtower samples during the last hour. If there are gaps, the button shows their count. Compare the times with hardware reports. Sleep, a restart or a change of recorder can interrupt sampling. Windows can keep logging events during a Watchtower gap. Missing samples cannot establish the cause or the amount of data affected.

A serious disk, file system or hardware error can trigger a critical warning on the next check. Three matching storage warnings in 15 minutes can raise a high alert. Watchtower checks roughly every 12 seconds and limits repeat notifications. A warning can clear after 15 minutes without a new error. **A quiet period cannot confirm a repair.** Check your backups before relying on the drive.

If you see **Companion**, the previous release is still recording. You can see recent hardware warnings here even when the shared journal has no entry. The companion skips popups on its first check. New incidents can trigger popups according to your settings. See [maintenance](Maintenance.md) for the exact rules.

## Understanding the messages

Match the **source and event number** together. One failed save may trigger many events. The count alone cannot show whether any files were lost.

| Source and number | What Windows observed |
| --- | --- |
| Disk 7 | A bad block, meaning part of the disk could not be used reliably. Protect the data first. |
| Disk 11 or 15 | The controller reported a problem (11) or the device was not ready (15). The drive, its power or its connection may be involved. |
| [Disk 51](https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/event-id-51-information) | A transfer encountered an error. Even ordinary file access can appear as a “paging” operation. |
| [Storage 129 or Disk 153](https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors) | A request took too long. Windows issued a reset (129) or retried the operation (153). Repeated delays deserve attention. |
| [Disk 154](https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/disk-event-id-154) | A read or write failed with a hardware error. The message alone cannot identify which part failed. |
| Disk 157 | The drive disappeared unexpectedly. Check whether someone unplugged it at that time. |
| [NTFS 55, 98 or 140](https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors) | Windows reported file system damage (55), a volume needing attention (98) or trouble saving file system changes (140). Watchtower skips routine healthy checks. |
| [WHEA-Logger](https://learn.microsoft.com/en-us/windows-hardware/drivers/whea/hardware-errors-and-error-sources) | Hardware reported a fault. Check which component is named and whether it recovered. Seek support for recurring or uncorrected faults. |
| [Kernel-Power 41](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart) | The previous shutdown was incomplete. A crash, freeze or loss of power can cause this. Check earlier events for clues. |

## Checking a USB drive after your files are safe

Close files and safely eject the drive before disconnecting it. Check the supplied power adapter if fitted. Try a direct USB port without a hub, then a known good compatible data cable. Change one thing at a time and note the time so you can spot **new** errors. If they return, stop relying on the drive and contact the manufacturer with the event numbers and times. [Seagate’s USB guide](https://www.seagate.com/support/kb/usb-external-troubleshooter-003581en/) covers connection and power checks. The [SanDisk Professional G-DRIVE manual](https://documents.westerndigital.com/content/dam/doc-library/en_us/assets/public/sandisk-pro/product/external-drives/g-drive/user-manual-sandisk-pro-g-drive.pdf) shows the supplied connections and how to disconnect the drive.
