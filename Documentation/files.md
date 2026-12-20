# File activity

A file being changed and a file being read leave different kinds of evidence. Start by deciding which question you want to answer.

## What changed in a folder?

Choose a small local folder under **Controls → Monitored folders**, save and check **Folder changes** in [Sensor health](health.md). Subfolders are included. Make a temporary file, rename it and search for its name here.

Windows folder notifications report creation, changes, renames and deletions. One save can write a temporary file, rename it and replace the original. Several records for one action are quite ordinary.

> **Tip** If you see many changes together, check the time against a sync program, backup, software update or bulk move. Look at a few representative paths before drawing conclusions.

## Who opened a file?

Select **Check coverage**. For Windows to identify a read, all the relevant pieces must line up.

1. Watchtower needs access to the Windows Security log.
2. Windows needs to audit the relevant file system access.
3. An auditing entry on the folder or file must cover the account and action.
4. Include the folder in Watchtower’s monitored locations and check for a new event.

### What event 4663 means

Windows can record the account, process, file path and access rights used. The same right may mean reading a file or listing a folder. A search indexer, preview pane or antivirus can read a file without a person opening it.

**Listening** means Watchtower is ready for applicable events. A folder change alone may have no account or process attached. The optional **Verify settings once** check does not add auditing entries to your folders.

## Decide what to monitor

Start with a sensitive folder you own. The included Windows auditing guide explains setup and reversal. Test changes with a disposable document first. Auditing every read on an entire drive can create a very large Security log and push out other records.

### If something is missing

Check the time, filters, monitored folder and account. Watchtower excludes its own data folder. Windows can drop notifications during very busy periods. A read that was never audited cannot be recovered by enabling auditing later.

Use **Export page** for the current filtered records. Remember that paths can include names of clients, private projects or accounts.

[Documentation](README.md) · [Controls](controls.md) · [Event journal](journal.md)
