<img src="Images/Dream%20Job-1%20-%20logo.png" width="240">

# Table of Contents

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
    - [Task 8](#task-8)
    - [Task 9](#task-9)
    - [Task 10](#task-10)
    - [Task 11](#task-11)
    - [Task 12](#task-12)
    - [Task 13](#task-13)
    - [Task 14](#task-14)
- [IOCs](#iocs)
- [Detection](#detection)
- [MITRE ATT&CK](#mitre-attck)
- [Remediation](#remediation)

---

# Introduction

This Sherlock was a threat intelligence exercise. No logs or disk images were provided: we only had three file hashes, and we had to pivot between **VirusTotal** and the **MITRE ATT&CK** knowledge base to profile the **Operation Dream Job** campaign, its operator, its tooling and the samples linked to it.

## Scenario

> You are a junior threat intelligence analyst at a Cybersecurity firm. You have been tasked with investigating a Cyber espionage campaign known as Operation Dream Job. The goal is to gather crucial information about this operation.

## Artefacts

We started the Sherlock with the `DreamJob1.zip` file. It contained a file called `IOCs.txt`.

# Tasks

## Task 1

**Who conducted Operation Dream Job?**

The file `IOCs.txt` contained three SHA256 hashes.

```
1. 7bb93be636b332d0a142ff11aedb5bf0ff56deabba3aa02520c85bd99258406f
2. adce894e3ce69c9822da57196707c7a15acee11319ccc963b84d83c23c3ea802
3. 0160375e19e606d06f672be6e43f70fa70093d2a30031affd2929a5c446d07c1
```

We submitted each hash to VirusTotal. All three were flagged as malicious by a large number of engines.

![Dream Job-1 -Task 1 - Virus Total 1](Images/Dream%20Job-1%20-Task%201%20-%20Virus%20Total%201.png)

![Dream Job-1 - Task 1 - Virus Total 2](Images/Dream%20Job-1%20-%20Task%201%20-%20Virus%20Total%202.png)

![Dream Job-1 - Task 1 - Virus Total 3](Images/Dream%20Job-1%20-%20Task%201%20-%20Virus%20Total%203.png)

In the **Names** section of the first hash, we found the file names under which the sample had been submitted.

![Dream Job-1 - Task 1](Images/Dream%20Job-1%20-%20Task%201.png)

A quick Google search on these names led us to the MITRE ATT&CK page of the malware **DRATzarus** (S0694), which attributed it to the **Lazarus Group**, a North Korean state-sponsored threat group.

https://attack.mitre.org/software/S0694/

**ANSWER:** `Lazarus Group`

## Task 2

**When was this operation first observed?**

From the DRATzarus page, we followed the link to the **Operation Dream Job** campaign page (C0022).

https://attack.mitre.org/campaigns/C0022/

![Dream Job-1 - Task 3 1](Images/Dream%20Job-1%20-%20Task%203%201.png)

The campaign summary indicated that the operation was first seen in September 2019.

**ANSWER:** `September 2019`

## Task 3

**There are 2 campaigns associated with Operation Dream Job. One is `Operation North Star`, what is the other?**

The answer was on the same campaign page (C0022), in the **Associated Campaigns** section.

![Dream Job-1 - Task 3](Images/Dream%20Job-1%20-%20Task%203.png)

**ANSWER:** `Operation Interception`

## Task 4

**During Operation Dream Job, there were the two system binaries used for proxy execution. One was `Regsvr32`, what was the other?**

Still on the campaign page, under **System Binary Proxy Execution** (T1218), two sub-techniques were listed: `Regsvr32` (T1218.010) and `Rundll32` (T1218.011). The adversary used Rundll32 to run a malicious DLL disguised as a thumbnail file.

![Dream Job-1 - Task 4](Images/Dream%20Job-1%20-%20Task%204.png)

**ANSWER:** `Rundll32`

## Task 5

**What lateral movement technique did the adversary use?**

The only technique of the campaign mapped to the **Lateral Movement** tactic was **Internal Spearphishing**: once inside a compromised organisation, the group sent phishing messages to other employees from the compromised accounts.

![Dream Job-1 - Task 5](Images/Dream%20Job-1%20-%20Task%205.png)

**ANSWER:** `Internal Spearphishing`

## Task 6

**What is the technique ID for the previous answer?**

The technique ID was visible in the previous capture.

**ANSWER:** `T1534`

## Task 7

**What Remote Access Trojan did the Lazarus Group use in Operation Dream Job?**

In the **Software** section of the campaign page, we found **DRATzarus**, the custom RAT we had already identified in Task 1.

![Dream Job-1 - Task 7](Images/Dream%20Job-1%20-%20Task%207.png)

**ANSWER:** `DRATzarus`

## Task 8

**What technique did the malware use for execution?**

On the DRATzarus page (S0694), the only technique mapped to the **Execution** tactic was **Native API** (T1106): the malware called Windows API functions directly.

![Dream Job-1 - Task 8](Images/Dream%20Job-1%20-%20Task%208.png)

**ANSWER:** `Native API`

## Task 9

**What technique did the malware use to avoid detection in a sandbox?**

DRATzarus listed two evasion techniques: **Debugger Evasion** (T1622), using `IsDebuggerPresent`, and **Virtualization/Sandbox Evasion: Time Based Checks** (T1497.003). Only the second one targets sandboxes: the malware uses timing functions to detect that it runs in an analysis environment.

![Dream Job-1 - Task 9](Images/Dream%20Job-1%20-%20Task%209.png)

**ANSWER:** `Time Based Checks`

## Task 10

**To answer the remaining questions, utilize VirusTotal and refer to the IOCs.txt file. What is the name associated with the first hash provided in the IOC file?**

The name was displayed at the top of the VirusTotal report of the first hash (first capture of Task 1). The malware masqueraded as the legitimate Internet Explorer binary.

**ANSWER:** `iexplore.exe`

## Task 11

**When was the file associated with the second hash in the IOC first created?**

In the **Details** tab of the second hash, the **History** section gave the **Creation Time** of the file.

![Dream Job-1 - Task 11](Images/Dream%20Job-1%20-%20Task%2011.png)

**ANSWER:** `2020-05-12 19:26:17`

## Task 12

**What is the name of the parent execution file associated with the second hash in the IOC?**

In the **Relations** tab of the second hash, the **Execution Parents** section showed that the sample was delivered inside an ISO image. The name imitated an internal document of BAE Systems, a defence contractor, which matched the campaign's targeting of the aerospace and defence sector.

![Dream Job-1 - Task 12](Images/Dream%20Job-1%20-%20Task%2012.png)

**ANSWER:** `BAE_HPC_SE.iso`

## Task 13

**Examine the third hash provided. What is the file name likely used in the campaign that aligns with the adversary's known tactics?**

The name was displayed at the top of the VirusTotal report of the third hash (third capture of Task 1). It was a lure document posing as a confidential salary offer from Lockheed Martin, which fit the fake job offer theme of the operation.

**ANSWER:** `Salary_Lockheed_Martin_job_opportunities_confidential.doc`

## Task 14

**Which malicious URL in the contacted URLs is used to fetch a secondary .docx file?**

In the **Relations** tab of the third hash, the **Contacted URLs** section listed a URL ending in `.docx`. The lure document downloaded this second-stage document from the attacker's infrastructure, a behaviour consistent with **Template Injection** (T1221).

![Dream Job-1 - Task 14](Images/Dream%20Job-1%20-%20Task%2014.png)

**ANSWER:** `https://markettrendingcenter.com/lk_job_oppor.docx`

# IOCs

|Type|Value|Description|
|---|---|---|
|SHA256|`7bb93be636b332d0a142ff11aedb5bf0ff56deabba3aa02520c85bd99258406f`|Sample named `iexplore.exe`, masquerading as Internet Explorer (DRATzarus)|
|SHA256|`adce894e3ce69c9822da57196707c7a15acee11319ccc963b84d83c23c3ea802`|Payload created on 2020-05-12 19:26:17, delivered inside `BAE_HPC_SE.iso`|
|SHA256|`0160375e19e606d06f672be6e43f70fa70093d2a30031affd2929a5c446d07c1`|Lure document `Salary_Lockheed_Martin_job_opportunities_confidential.doc`|
|File name|`BAE_HPC_SE.iso`|ISO image used as delivery container for the second sample|
|File name|`Salary_Lockheed_Martin_job_opportunities_confidential.doc`|Fake job offer lure document|
|Domain|`markettrendingcenter.com`|Attacker infrastructure hosting the second-stage document|
|URL|`https://markettrendingcenter.com/lk_job_oppor.docx`|Second-stage `.docx` fetched by the lure document|

# Detection

|Data source|What to look for|Related technique|
|---|---|---|
|EDR / AV|Any of the three SHA256 hashes above on disk or in memory|—|
|DNS / Proxy logs|Resolution of or HTTP(S) requests to `markettrendingcenter.com`|T1221|
|Process creation (Sysmon EID 1 / 4688)|`iexplore.exe` running from a path other than `C:\Program Files\Internet Explorer\`|T1036.005|
|Process creation|`rundll32.exe` or `regsvr32.exe` loading a DLL from a user-writable folder or with a non-DLL extension (e.g. thumbnail/image file)|T1218.010, T1218.011|
|Process creation|Office application (`winword.exe`) spawning a child process or a LOLBin|T1204.002|
|Network (Sysmon EID 3)|`winword.exe` downloading a remote `.docx` / `.dotm` template from an external domain|T1221|
|File / mount events|ISO image mounted from the Downloads folder or an e-mail attachment, followed by execution from the mounted drive|T1204.002|
|Mail / collaboration logs|Job offer messages containing attachments or links sent between internal accounts|T1534|

# MITRE ATT&CK

|Tactic|Technique|ID|Observation|
|---|---|---|---|
|Initial Access|Phishing: Spearphishing via Service|T1566.003|Fake job offers sent to targets on LinkedIn|
|Initial Access|Phishing: Spearphishing Attachment|T1566.001|Malicious attachments such as the Lockheed Martin lure document|
|Initial Access|Phishing: Spearphishing Link|T1566.002|OneDrive links disguised as job offers|
|Execution|User Execution: Malicious File|T1204.002|Victims opened the "dream job" documents and the ISO payload|
|Execution|Native API|T1106|DRATzarus called Windows API functions directly|
|Defense Evasion|Template Injection|T1221|The lure fetched `lk_job_oppor.docx` from `markettrendingcenter.com`|
|Defense Evasion|System Binary Proxy Execution: Regsvr32|T1218.010|Regsvr32 used to execute malware|
|Defense Evasion|System Binary Proxy Execution: Rundll32|T1218.011|Rundll32 used to run a DLL disguised as a thumbnail file|
|Defense Evasion|Masquerading: Match Legitimate Resource Name or Location|T1036.005|Sample named `iexplore.exe`|
|Defense Evasion|Virtualization/Sandbox Evasion: Time Based Checks|T1497.003|Timing functions used to detect sandboxes|
|Defense Evasion|Debugger Evasion|T1622|`IsDebuggerPresent` used to detect debuggers|
|Lateral Movement|Internal Spearphishing|T1534|Phishing messages sent from inside the compromised organisation|

# Remediation

|Action|Description|Priority|
|---|---|---|
|Block the IOCs|Add the three hashes to the EDR blocklist and block `markettrendingcenter.com` at DNS and proxy level|High|
|Hunt retroactively|Search EDR, proxy and DNS logs for the IOCs and the behaviours listed in Detection; isolate any matching host|High|
|Reset compromised accounts|Reset credentials of any account used to send internal job offer messages and review its mailbox rules|High|
|Restrict ISO mounting|Block ISO/IMG files at the mail gateway and disable automatic mounting for standard users|Medium|
|Harden Office|Enable ASR rules blocking Office child processes and Win32 API calls from macros; block remote template loading from the Internet|Medium|
|Control LOLBins|Use WDAC or AppLocker to restrict `rundll32.exe` and `regsvr32.exe` to signed DLLs from trusted paths|Medium|
|Awareness training|Train staff, especially in engineering and defence roles, to recognise fake recruiters on LinkedIn and unsolicited job offer files|Medium|

<div align="center">
  <img src="Images/Dream%20Job-1%20-%20solved.png" width="600" alt="Dream Job-1 has been Pwned">
</div>