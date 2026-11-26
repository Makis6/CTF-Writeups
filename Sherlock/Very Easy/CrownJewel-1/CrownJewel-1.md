<img src="Images/CrownJewel-1%20-%20logo.png" width="240">

# Timeline

|Timestamp (UTC)|Event|Source|
|---|---|---|
|2024-05-14 03:42:16|Volume Shadow Copy service entered the running state|`SYSTEM.evtx`|
|~2024-05-14 03:42:16|Local groups `Administrators` and `Backup Operators` enumerated by the Volume Shadow Copy process (PID 4496) using the machine account `DC01$`|`SECURITY.evtx` (Event ID 4799)|
|~2024-05-14 03:42:16|Shadow copy snapshot mounted with the Volume GUID `{06c4a997-cca8-11ed-a90f-000c295644f9}`|Event logs|
|2024-05-14 03:44:22|`Ntds.dit` created on disk in `C:\Users\Administrator\Documents\backup_sync_Dc\`|`$MFT`|
|2024-05-14 03:44:42|`SYSTEM` registry hive (17563648 bytes) created in the same directory|`$MFT`|

# Table of Contents

- [Timeline](#timeline)
- [Introduction](#introduction)
    - [Scenario](#scenario)
    - [Artefacts](#artefacts)
- [Tasks](#tasks)
    - [Task 1](#task-1)
    - [Task 2](#task-2)
    - [Task 3](#task-3)
    - [Task 4](#task-4)
    - [Task 5](#task-5)
    - [Task 6](#task-6)
    - [Task 7](#task-7)
- [Indicators of Compromise](#indicators-of-compromise)
- [MITRE ATT&CK](#mitre-attck)
- [Remediation](#remediation)

---

# Introduction

## Scenario

> Forela's domain controller is under attack. The Domain Administrator account is believed to be compromised, and it is suspected that the threat actor dumped the NTDS.dit database on the DC. We just received an alert of vssadmin being used on the DC, since this is not part of the routine schedule we have good reason to believe that the attacker abused this LOLBIN utility to get the Domain environment's crown jewel. Perform some analysis on provided artifacts for a quick triage and if possible kick the attacker as early as possible.

## Artefacts

We started the Sherlock with the `CrownJewel1.zip` file. It contained triage artifacts collected from the domain controller: the `Microsoft-Windows-NTFS.evtx`, `SECURITY.evtx` and `SYSTEM.evtx` event logs, and the `$MFT` of the `C` volume.

# Tasks

## Task 1

**Attackers can abuse the vssadmin utility to create volume shadow snapshots and then extract sensitive files like NTDS.dit to bypass security mechanisms. Identify the time when the Volume Shadow Copy service entered a running state.**

We started by parsing the three event logs with EvtxECmd. The NTFS log was converted first, then `SECURITY.evtx` and `SYSTEM.evtx` were converted with an explicit output name so that the resulting CSV files could be told apart.

```
C:\Tools\EvtxECmd\EvtxeCmd>.\EvtxECmd.exe -f C:\Users\Makis\Desktop\Artifacts\Microsoft-Windows-NTFS.evtx --csv C:\Users\Makis\Desktop\Artifacts
```

```
C:\Tools\EvtxECmd\EvtxeCmd>.\EvtxECmd.exe -f C:\Users\Makis\Desktop\Artifacts\SECURITY.evtx --csv C:\Users\Makis\Desktop\Artifacts --csvf Security.csv
```

```
C:\Tools\EvtxECmd\EvtxeCmd>.\EvtxECmd.exe -f C:\Users\Makis\Desktop\Artifacts\SYSTEM.evtx --csv C:\Users\Makis\Desktop\Artifacts --csvf System.csv
```

We then imported the three CSV files into Timeline Explorer to work from a single timeline. In the System log, the Service Control Manager event (Event ID **7036**) showed the Volume Shadow Copy service entering the running state on 2024-05-14 at 03:42:16 (UTC).

![CrownJewel-1 - task 1](Images/CrownJewel-1%20-%20task%201.png)

**ANSWER:** `2024-05-14 03:42:16`

## Task 2

**When a volume shadow snapshot is created, the Volume shadow copy service validates the privileges using the Machine account and enumerates User groups. Find the two user groups the volume shadow copy process queries and the machine account that did it.**

To answer this, we looked for Event ID 4799 in the Security log. This event is logged when the membership of a security-enabled local group is enumerated, which is what happens when the Volume Shadow Copy process checks privileges for a snapshot. The events showed that the process queried the `Administrators` and `Backup Operators` groups, and that the enumeration was performed by the machine account `DC01$`.

![CrownJewel-1 - task 2](Images/CrownJewel-1%20-%20task%202.png)

**ANSWER:** `Administrators, Backup Operators, DC01$`

## Task 3

**Identify the Process ID (in Decimal) of the volume shadow copy service process.**

The process ID was available in the same 4799 events as in the previous task, in the Payload Data 4 column. It was shown in hexadecimal as `0x1190`, which converts to `4496` in decimal.

**ANSWER:** `4496`

## Task 4

**Find the assigned Volume ID/GUID value to the Shadow copy snapshot when it was mounted.**

We went back to the timeline and looked at the events logged around the time of the attack, at `2024-05-14 03:42:16`. They showed the shadow copy snapshot being mounted, along with the Volume GUID assigned to it.

![CrownJewel-1 - task 4](Images/CrownJewel-1%20-%20task%204.png)

**ANSWER:** `{06c4a997-cca8-11ed-a90f-000c295644f9}`

## Task 5

**Identify the full path of the dumped NTDS database on disk.**

The event logs only showed the snapshot being created, so we turned to the `$MFT` to find where the database had been copied. We parsed it with MFTECmd and searched the resulting CSV for the string `ntds.dit`. Besides the original database, one entry was located in a folder named `backup_sync_Dc` inside the Administrator's Documents folder, which is where the attacker staged the dump.

```
C:\Tools\MFTECmd>.\MFTECmd.exe -f C:\Users\Makis\Desktop\Artifacts\C\$MFT --csv C:\Users\Makis\Desktop\Artifacts --csvf MFT.csv
```

![CrownJewel-1 - task 6](Images/CrownJewel-1%20-%20task%206.png)

**ANSWER:** `C:\Users\Administrator\Documents\backup_sync_Dc\Ntds.dit`

## Task 6

**When was newly dumped ntds.dit created on disk?**

The same `$MFT` entry gave us the answer. Its creation timestamp showed that the dumped `Ntds.dit` was created on disk on 2024-05-14 at 03:44:22, about two minutes after the Volume Shadow Copy service started.

**ANSWER:** `2024-05-14 03:44:22`

## Task 7

**A registry hive was also dumped alongside the NTDS database. Which registry hive was dumped and what is its file size in bytes?**

We looked at the other files in the `backup_sync_Dc` directory. Next to `Ntds.dit` was a copy of the `SYSTEM` registry hive, created at `2024-05-14 03:44:42`, 20 seconds after the database. The attacker needed this hive because it holds the boot key used to decrypt the password hashes stored in `ntds.dit` offline. The file was 17563648 bytes.

![CrownJewel-1 - task 7](Images/CrownJewel-1%20-%20task%207.png)

**ANSWER:** `SYSTEM, 17563648`

# Indicators of Compromise

|Type|Indicator|Context|
|---|---|---|
|Utility|`vssadmin.exe`|LOLBIN abused to create the volume shadow snapshot, outside the routine schedule|
|Volume GUID|`{06c4a997-cca8-11ed-a90f-000c295644f9}`|Shadow copy snapshot used to read the locked `ntds.dit`|
|Directory|`C:\Users\Administrator\Documents\backup_sync_Dc\`|Staging directory created by the attacker|
|File path|`C:\Users\Administrator\Documents\backup_sync_Dc\Ntds.dit`|Dumped Active Directory database|
|File|`SYSTEM` (17563648 bytes)|Registry hive dumped next to `Ntds.dit`, holds the boot key needed to decrypt it|
|Account|`Administrator`|Domain Administrator account suspected to be compromised, used to stage the dump|

# MITRE ATT&CK

|Tactic|Technique|ID|Evidence|
|---|---|---|---|
|Initial Access / Privilege Escalation|Valid Accounts: Domain Accounts|T1078.002|The Domain Administrator account was used on the domain controller|
|Credential Access|OS Credential Dumping: NTDS|T1003.003|`vssadmin` was abused to create a shadow copy, and `Ntds.dit` and the `SYSTEM` hive were copied from it|
|Collection|Data Staged: Local Data Staging|T1074.001|The dumped files were staged in `C:\Users\Administrator\Documents\backup_sync_Dc\`|

# Remediation

|Priority|Action|Rationale|
|---|---|---|
|Immediate|Isolate the domain controller and disable or reset the compromised Domain Administrator account|Cut the attacker's access as early as possible|
|Immediate|Securely remove `backup_sync_Dc` and the dumped `Ntds.dit` and `SYSTEM` files|Prevent the staged data from being exfiltrated or reused|
|High|Reset the `krbtgt` password twice, then reset the passwords of all privileged and service accounts|`ntds.dit` contains every domain hash, so all of them must be treated as compromised|
|High|Review Domain Administrator logons and activity around 2024-05-14 03:42|Find how the account was compromised and any other systems the attacker touched|
|Medium|Alert on `vssadmin` execution and on Volume Shadow Copy service starts on domain controllers outside the backup schedule|The activity was only noticed through an alert on `vssadmin`|
|Medium|Restrict membership of `Backup Operators` and `Administrators` and apply tiered administration|Reduce the number of accounts that can create a snapshot of the domain controller|

<div align="center">
  <img src="Images/CrownJewel-1%20-%20solved.png" width="600" alt="CrownJewel-1 has been Pwned">
</div>
