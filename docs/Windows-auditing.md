# Windows event and file coverage

Watchtower reads local Windows logs and watches selected folders. It leaves audit policy, file permissions, log sizes and retention settings in Windows unchanged. The app's retention limit applies only to its own history.

During an upgrade, check **Sensor health** in the version currently recording. A companion independently listens to the two remote activity feeds and displays history from the other release. Its checks describe access from the companion's Windows session. **Listening** for file reads means the Windows Security subscription can receive event 4663. Individual folders still need matching auditing entries. Use the small-folder test below to confirm a specific read.

## Check coverage

**Remote access**, **File activity** and **Sensor health** each have a **Check coverage** button. Reading a Windows log and [querying the system audit policy](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-auditquerysystempolicy) are separate permissions. When Windows restricts the policy query, the panel explains this without treating a working subscription as a failure. A live subscription cannot guarantee that Windows generates every possible event.

- **Event feeds** shows the two subscription states. Disabled channels, lost access, decoding errors and interrupted subscriptions still warrant review.
- **Latest changes** reads up to 128 [event 4719](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4719) records in 24 hours and shows the latest change per monitored category. Once this release is the recorder, it also journals new relevant changes and flags removal of monitored audit settings. A change record cannot establish the full current configuration.
- **Latest event samples** checks the previous six hours for sign-ins, share activity and object access. Only identifiers and timestamps are shown. These examples include local sign-ins and objects outside monitored folders. Absence of a matching event does not establish that auditing is off. Windows log rotation can shorten these periods.
- **Verify settings once** is optional. It requires explicit confirmation in Watchtower and may trigger a Windows administrator prompt. Only expect Windows PowerShell after requesting this check. The app checks the protected system paths and Microsoft signatures of Windows PowerShell and auditpol. The fixed command uses [auditpol /get](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get) to read four settings. It writes no report files, requests no permanent rights and does not change Windows policy. Only four results return via the process exit code. Unrecognized or incomplete English reports are rejected. The time-stamped reading is used for up to 15 minutes in memory. A live policy change, Security log clearing or subscription interruption invalidates it sooner. Refresh the panel for a new view.
- The normal monitoring target is successful and failed logons, successful and failed share access, failed detailed share checks and successful File System auditing. Individual folder audit entries are outside this policy check.

## Interpret the evidence

| Source | What to look for |
| --- | --- |
| Remote sessions | Terminal Services events 21, 24 and 25 with a source IP show sign-ins, disconnects and reconnections. Local console records without an IP are skipped. |
| Windows Security | [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) and [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) record successful and failed logons. Type 10 is remote interactive. Type 3 can be routine network access. Events 4778 and 4779 add RDP reconnects and disconnects. |
| Network shares | [5140](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5140) records an initial share access attempt. [5145](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5145) records a share permission check. A granted check alone cannot prove someone read a file. These events can cover any share on the host. |
| Folder changes | Windows reports creates, writes, renames and deletions within selected folders. These notifications cannot identify the process or account. High activity can overflow the watcher buffer. Check for monitoring gaps. |
| File access audit | [4663](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663) can identify the account, process, path and rights used within selected folders. The same access bit means reading a file or listing a directory. App data is excluded. |
| Defender and system | [Defender events](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) include detections, actions and protection changes. Other signals include service installations, scheduled tasks, administrator group additions and clearing of the Security log. |

On startup, each available channel looks back six hours at up to 128 matching records. File changes, 4663 and 5145 start live. Multiple Windows events can describe the same session. Missing records can reflect unavailable logs, policy settings or gaps in collection.

An IP outside your trust list means the address is unfamiliar to the rules. Check the time, account, device and any approved support or sync activity. Five failed logons from one IP in two minutes trigger a high alert. A subsequent success in that window can involve another account behind the same IP. Thirty distinct document renames or deletions in 15 seconds also trigger review, including legitimate bulk moves.

## Enable file-read evidence for a test folder

1. Check **Windows Security** and **File access audit** in Watchtower. If access is denied, the Windows account needs permission to read the Security log. A trusted administrator can verify the log in Event Viewer under **Windows Logs → Security**. On a managed machine, ask the administrator before changing policy.
2. Create a small local NTFS test folder and select it in Watchtower. Avoid auditing a whole drive or browser cache. A high event rate can quickly overwrite older Windows Security entries.
3. Record the existing [File System policy](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-file-system). An administrator can inspect it with this read-only [auditpol query](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get).

   ~~~powershell
   auditpol.exe /get '/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}'
   ~~~

4. If successful file access is disabled and you want to enable it, open **Local Security Policy** where available. Under **Advanced Audit Policy Configuration → System Audit Policies → Object Access**, choose **Audit File System** and enable **Success**. This affects all objects with matching audit entries on this PC. If that editor is unavailable, consult Microsoft's [auditpol settings](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-set) for the same subcategory.
5. In File Explorer, open the folder's **Properties → Security → Advanced → Auditing**. Choose **Continue** if shown. [Add an auditing entry](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/apply-a-basic-audit-policy-on-a-file-or-folder) for your test account, choose **Success**, apply it to files in this folder, and use advanced permissions to select only **List folder / read data**. Leave access permissions unchanged. Only selected accounts and objects with matching audit entries are covered.
6. Create a small text file and open it with Notepad. Check for 4663 with that file path and the data-read right in Event Viewer and Watchtower. A change notification alone does not validate read coverage. If missing, check the principal, inherited audit entry, selected path, effective policy and log access. Policy status refreshes about once a minute.
7. To undo the test, remove just the auditing entry you added and restore your previous File System policy if you changed it. Do not clear the Security log.
