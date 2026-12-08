## Microsoft Defender for Endpoint

The case holds Defender for Endpoint records: advanced
hunting tables (`mde-<Table>.jsonl`) and Defender's alerts.
Rows with a Windows twin are read as that twin, so
`chainsaw_hunt` and `auth_summary` work on them:

| Defender table, ActionType | Read as |
|---|---|
| DeviceProcessEvents ProcessCreated | Sysmon 1 |
| DeviceNetworkEvents Connection*, Inbound* | Sysmon 3 |
| DeviceNetworkEvents DnsConnectionInspected | Sysmon 22 |
| DeviceFileEvents Created/Modified/Renamed, Deleted | Sysmon 11, 23 |
| DeviceRegistryEvents | Sysmon 12, 13 |
| DeviceLogonEvents LogonSuccess, LogonFailed | 4624, 4625 |
| DeviceEvents ServiceInstalled, ScheduledTask*, UserAccount*, AntivirusDetection | 7045, 4698/4702, 4720/4732, Defender 1116 |

- **Cite the Defender record,** not the twin: its table,
  ActionType (MdeTable, MdeAction in the event), device,
  account and time. Say "Defender logged", not "Sysmon
  logged": there is no Sysmon on these devices.
- **Defender's alerts** (`mde_summary`) are Microsoft's own
  detections: a lead to confirm in the events, with its
  evidence (process, file, user, device). A "[Test Alert]"
  is the onboarding test, setup and not an attack.
- **Blocked is evidence too.** An AntivirusDetection, an ASR
  or exploit-guard block, or a tampering attempt shows what
  an attacker tried and what stopped it. Report what ran
  before the block and whether anything got past it.
- **Remote sessions:** `IsInitiatingProcessRemoteSession`
  with the remote device name and address shows a process
  ran in an RDP session from another machine. An admin's own
  RDP is routine; say whose and from where.
- **MDE samples.** Defender does not log every event Sysmon
  would (connections and file events are deduplicated and
  capped). Absence of a row is weak evidence that something
  did not happen: say so in Gaps.
- **Hash and signer** fields (SHA256, signature status,
  OriginalFileName) are on each process: a renamed Windows
  binary shows as a FolderPath name that differs from its
  OriginalFileName.
