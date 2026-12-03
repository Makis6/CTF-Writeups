<img src="Images/PhantomCheck%20-%20logo.png" width="240">

# Timeline

|Timestamp|Event|Task|
|---|---|---|
|2025-04-09 09:19:09|WMI enumeration of manufacturer and model through `Win32_ComputerSystem`|Task 1|
|2025-04-09 09:19:10|Second WMI enumeration of manufacturer and model through `Win32_ComputerSystem`|Task 1|
|2025-04-09 09:20:11|WMI query `SELECT * FROM MSAcpi_ThermalZoneTemperature` to read the machine temperature|Task 2|
|2025-04-09 09:20:53|PowerShell script defining and running the `Check-VM` function (event 4104)|Task 3|
|2025-04-09 09:20:57|Script output `This is a ...` for `Hyper-V` and `VMware`|Task 6|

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
- [Indicators of Compromise](#indicators-of-compromise)
- [MITRE ATT&CK](#mitre-attck)
- [Remediation](#remediation)

---

# Introduction

## Scenario

> Talion suspects that the threat actor carried out anti-virtualization checks to avoid detection in sandboxed environments. Your task is to analyze the event logs and identify the specific techniques used for virtualization detection. Byte Doctor requires evidence of the registry checks or processes the attacker executed to perform these checks.

## Artefacts

We started the Sherlock with the `PhantomCheck.zip` file. It contained the files `Windows-Powershell-Operational.evtx` and `Microsoft-Windows-Powershell.evtx`.

# Tasks

## Task 1

**Which WMI class did the attacker use to retrieve model and manufacturer information for virtualization detection?**

We first converted the two `.evtx` files into a single CSV with EvtxECmd, so that we could open them in Timeline Explorer.

```
.\EvtxECmd.exe -d C:\Users\Makis\Desktop\PhantomCheck --csv C:\Users\Makis\Desktop\PhantomCheck --csvf PhantomCheck.csv
```

We then searched for the string `Win32`. This revealed the attacker enumerating the manufacturer and the model of the machine, and the WMI class that was called. It happened at `2025-04-09 09:19:09` and `2025-04-09 09:19:10`.

![PhantomCheck - Task 1](Images/PhantomCheck%20-%20Task%201.png)

**ANSWER:** `Win32_ComputerSystem`

## Task 2

**Which WMI query did the attacker execute to retrieve the current temperature value of the machine?**

We searched for the string `Temperature`. This revealed the query executed by the attacker at `2025-04-09 09:20:11`. A sandbox or a VM often exposes no thermal zone, which makes this query a useful anti-virtualization check.

![PhantomCheck - task 2](Images/PhantomCheck%20-%20task%202.png)

**ANSWER:** `SELECT * FROM MSAcpi_ThermalZoneTemperature`

## Task 3

**The attacker loaded a PowerShell script to detect virtualization. What is the function name of the script?**

We filtered for events `4104` (Script Block Logging) with a date after `2025-04-09 09:20:11`. We identified the function `Check-VM`. The script was run at `2025-04-09 09:20:53`.

![PhantomCheck - task 3](Images/PhantomCheck%20-%20task%203.png)

**ANSWER:** `Check-VM`

## Task 4

**Which registry key did the above script query to retrieve service details for virtualization detection?**

Opening the script revealed the queried registry key. The script used it to look for services that belong to a hypervisor.

![PhantomCheck - task 4](Images/PhantomCheck%20-%20task%204.png)

**ANSWER:** `HKLM:\SYSTEM\ControlSet001\Services`

## Task 5

**The VM detection script can also identify VirtualBox. Which processes is it comparing to determine if the system is running VirtualBox?**

In the same script, we found the VirtualBox detection. It compared the running processes against two VirtualBox guest processes.

![PhantomCheck - task 5](Images/PhantomCheck%20-%20task%205.png)

**ANSWER:** `vboxservice.exe, vboxtray.exe`

## Task 6

**The VM detection script prints any detection with the prefix 'This is a'. Which two virtualization platforms did the script detect?**

We filtered for events after `2025-04-09 09:20:53` and searched for the string `This is a`, the prefix the script was designed to print. The script returned its result at `2025-04-09 09:20:57`, four seconds after it was run. It detected `Hyper-V` and `VMware`.

![PhantomCheck - task 6](Images/PhantomCheck%20-%20task%206.png)

**ANSWER:** `Hyper-V, VMware`

# Indicators of Compromise

| Type                | Value                                         | Description                                          |
| ------------------- | --------------------------------------------- | ---------------------------------------------------- |
| PowerShell function | `Check-VM`                                    | Anti-virtualization script, logged in event 4104     |
| WMI query           | `SELECT * FROM MSAcpi_ThermalZoneTemperature` | Machine temperature read to detect a sandbox or a VM |

# MITRE ATT&CK

|Tactic|Technique|ID|Evidence|
|---|---|---|---|
|Defense Evasion, Discovery|Virtualization/Sandbox Evasion: System Checks|T1497.001|WMI model/manufacturer and temperature queries, `Check-VM` registry/process checks|
|Execution|Windows Management Instrumentation|T1047|`Win32_ComputerSystem` and `MSAcpi_ThermalZoneTemperature` queries|
|Execution|Command and Scripting Interpreter: PowerShell|T1059.001|`Check-VM` script block (event 4104)|
|Discovery|System Information Discovery|T1082|Manufacturer and model retrieval through `Win32_ComputerSystem`|
|Discovery|Query Registry|T1012|Query of `HKLM:\SYSTEM\ControlSet001\Services`|
|Discovery|Process Discovery|T1057|Comparison with `vboxservice.exe` and `vboxtray.exe`|

# Remediation

|Area|Action|
|---|---|
|Logging|Keep PowerShell Script Block Logging and Module Logging enabled, and forward them to the SIEM|
|Detection|Alert on `Win32_ComputerSystem` and `MSAcpi_ThermalZoneTemperature` queries coming from the same host in a short time|
|Detection|Alert on 4104 events containing VM artifacts such as `vboxservice.exe`, `vboxtray.exe` or the `This is a` detection output|
|Execution control|Restrict PowerShell with Constrained Language Mode, AppLocker or WDAC for non-admin users|
|Sandbox hardening|Remove hypervisor artifacts from analysis VMs (guest tools services and processes, SMBIOS manufacturer and model, ACPI thermal zone)|
|Incident response|Investigate the host that ran `Check-VM`, since the actor may have continued with a payload that only runs outside of sandboxes|

<div align="center">
  <img src="Images/PhantomCheck%20-%20solved.png" width="600" alt="PhantomCheck has been Pwned">
</div>
