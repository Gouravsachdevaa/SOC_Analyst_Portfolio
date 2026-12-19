<div align="center">

# 🔐 LAB 05 — LSASS MEMORY DUMP: MIMIKATZ CREDENTIAL ACCESS

### svc_backup RDP → CMD → Mimikatz → LSASS Dump → C:\Temp\lsass.dmp

[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-FF6600?style=for-the-badge&logo=mitre&logoColor=white)](https://attack.mitre.org/)
[![T1003.001](https://img.shields.io/badge/T1003.001-LSASS%20Memory-E01E2A?style=for-the-badge&logoColor=white)](https://attack.mitre.org/techniques/T1003/001/)
[![Sysmon](https://img.shields.io/badge/Telemetry-Sysmon-1F6FEB?style=for-the-badge&logoColor=white)]()
[![Status](https://img.shields.io/badge/Status-Contained%20%26%20Eradicated-2EA043?style=for-the-badge&logoColor=white)]()

**Analyst:** Gourav Kumar · **Programme:** GraySentinel DSOU — Blue Team Training
**Date:** 24 December 2026 · **Environment:** WIN-SRV01 · Sysmon · Windows Security Logs

> ⚠️ **Synthetic Lab Data** — No production or client data. No real systems targeted.

</div>

---

## 🎯 Mission Brief

<table>
<tr>
<td width="50%">

**🔴 Verdict**
`TRUE POSITIVE — MALICIOUS`

**📊 Severity**
`CRITICAL`

**⏱️ Time to Dump**
`~5 minutes after RDP`

</td>
<td width="50%">

**🖥️ Affected Asset**
`WIN-SRV01`

**👤 Account**
`svc_backup` (compromised from Lab 04)

**🗂️ Evidence File**
`C:\Temp\lsass.dmp`

</td>
</tr>
</table>

---

## 📋 Executive Summary

> The `svc_backup` account compromised in **Lab 04** moved from initial access to **credential access**. Via RDP, the attacker opened **CMD** and executed **Mimikatz** to access **LSASS memory** — the process on every Windows host that stores **plaintext passwords, NTLM hashes, and Kerberos tickets** for every account that has authenticated since last reboot. The memory dump was written to **`C:\Temp\lsass.dmp`**.
>
> **Why this is critical:** a full LSASS dump means **every credential cached on WIN-SRV01 is now in attacker hands**. This is the pivotal escalation point — the attacker is not just on one host anymore; they have the material to move to **every host that trusted this one**.
>
> **Containment:** svc_backup disabled and password reset → WIN-SRV01 isolated → dump file preserved for forensics then deleted from the host → lateral movement hunt via 4624 Type 3 after 03:05:20 → forced password reset on **every account** logged into WIN-SRV01.
> **Eradication:** verified via Sysmon and Security log queries — no further LSASS access, no further dump file, no successful lateral movement.

---

## 🧬 Attack Chain — Kill Chain Visualization

```
┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐
│  PREVIOUS   │──▶│  EXECUTION  │──▶│  CREDENTIAL │──▶│  EXPOSURE   │──▶│  PREP FOR   │
│  ACCESS     │   │  VIA CMD    │   │  ACCESS     │   │             │   │  LATERAL    │
│  (Lab 04)   │   │             │   │  03:05:20   │   │  lsass.dmp  │   │  MOVEMENT   │
│  svc_backup │   │  cmd.exe    │   │  T1003.001  │   │  cached     │   │  T1021      │
│  RDP 03:00  │   │  T1059.003  │   │             │   │             │   │  (attempted)│
└─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘
      │                 │                 │                 │                 │
      ▼                 ▼                 ▼                 ▼                 ▼
  Lab 04 state     cmd.exe spawns    Mimikatz reads    lsass.dmp on      Hunt 4624
  svc_backup       mimikatz.exe      LSASS memory      C:\Temp\          Type 3 after
  valid account    with params       (T1003.001)       (14 MB)           03:05:20
```

---

## 🕒 Incident Timeline

| ⏰ Time | 🔢 Source | 📝 Description | 🎯 ATT&CK |
| :--- | :---: | :--- | :--- |
| `03:00:04` | `4624` | RDP logon — svc_backup, LogonType 10 (from Lab 04) | `T1078` Valid Accounts |
| `03:05:15` | `4688` | `cmd.exe` spawned by svc_backup (RDP session) | `T1059.003` Windows Command Shell |
| `03:05:18` | `4688` | `mimikatz.exe` executed via CMD — `sekurlsa::logonpasswords` / `lsadump` | `T1003.001` LSASS Memory |
| `03:05:20` | `Sysmon 10` | `mimikatz.exe` accessed `lsass.exe` — GrantedAccess `0x1010` (read) | `T1003.001` LSASS Memory |
| `03:05:21` | `Sysmon 11` | File created: `C:\Temp\lsass.dmp` (~14 MB) | `T1003.001` LSASS Memory |
| `03:05:35` | Detection | Sysmon EID 10 alert on `lsass.exe` access from non-security process | — |

**Attack narrative:** Using valid credentials from the previous day's brute force, the attacker escalated from "access" to "credential access" — dumping the entire LSASS process memory to extract every password and Kerberos ticket cached on WIN-SRV01. This is the moment the incident becomes a **domain compromise** in the making.

---

## 🔍 Detection & Investigation

### 🔎 Query 1 — LSASS Memory Access (Sysmon Event 10)

```spl
index=sysmon EventCode=10 TargetImage="*lsass.exe"
| where NOT match(SourceImage, "(?i)(crowdstrike|sentinelone|mssense|csfalcon|wininit|services\.exe|taskmgr)")
| table _time, host, SourceImage, TargetImage, GrantedAccess, SourceUser
| sort -_time
```

**Expected result:** `SourceImage = C:\Windows\Temp\mimikatz.exe`, `TargetImage = C:\Windows\System32\lsass.exe`, `GrantedAccess = 0x1010`.

> **💡 Finding:** Sysmon Event 10 records every process that opens a handle to another process. **`lsass.exe` opened by anything other than known security software** is the highest-fidelity indicator for credential dumping — the granted access mask is the second field to read.

**GrantedAccess interpretation:**
- `0x1010` — read memory (classic LSASS dump)
- `0x1410` — read + query (Mimikatz's actual mask)
- `0x1fffff` — full access (dump tools)

---

### 🔎 Query 2 — Mimikatz Execution (Process Creation)

```spl
index=wineventlog EventCode=4688
| where match(CommandLine, "(?i)(mimikatz|sekurlsa|lsadump|privilege::debug|token::elevate)")
    OR match(New_Process_Name, "(?i)mimikatz")
| table _time, Computer, SubjectUserName, New_Process_Name, CommandLine
```

**Expected result:** `SubjectUserName = svc_backup`, `New_Process_Name = mimikatz.exe`, `CommandLine = mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords"`.

> **💡 Finding:** `mimikatz.exe` is one of the most signatured tools in the industry — but **renamed copies or DLL-side-loading variants** (e.g., `Invoke-Mimikatz`, `MiniDump`, `procdump.exe`) may bypass the naive keyword. The **LSASS access event (Query 1) is more reliable** because it doesn't depend on the tool name.

---

### 🔎 Query 3 — The Dump File (Sysmon Event 11)

```spl
index=sysmon EventCode=11
| where TargetFilename="C:\\Temp\\lsass.dmp" OR match(TargetFilename, "(?i)lsass")
| table _time, host, Image, TargetFilename, User
```

**Expected result:** `Image = C:\Windows\Temp\mimikatz.exe`, `TargetFilename = C:\Temp\lsass.dmp`, `User = WIN-SRV01\svc_backup`.

> **💡 Finding:** `lsass.dmp` is a forensic artifact of its own. Its presence confirms the dump was written to disk — not just done in-memory. **The file size (~14 MB) matches a full LSASS dump**; in-memory attacks would leave no file, but they'd still leave Sysmon EID 10 evidence.

---

### 🔎 Query 4 — Post-Dump Lateral Movement Hunt

```spl
index=wineventlog EventCode=4624 Logon_Type=3
| where _time > strptime("2026-12-14 03:05:20", "%Y-%m-%d %H:%M:%S")
| stats count by Account_Name, Source_Network_Address, Computer
| where count > 0
| sort -count
```

**Expected result:** **No results** — no lateral movement observed after the LSASS dump. (If results appear, the attacker used the stolen credentials.)

> **💡 Finding:** After a LSASS dump, the attacker's next move is **using** the stolen hashes and tickets. 4624 Type 3 (network logon) after the dump timestamp is the primary evidence of lateral movement. This query is mandatory — a negative result proves the containment worked.

---

### 🔎 Query 5 — Mimikatz File on Disk

```spl
index=sysmon EventCode=11
| where match(TargetFilename, "(?i)(mimikatz|mimi|kiwi|lsass\.dmp)")
| stats count by TargetFilename, host
| sort -count
```

**Expected result:** `mimikatz.exe` on WIN-SRV01 — likely dropped by the attacker or downloaded during the session.

> **💡 Finding:** Whether `mimikatz.exe` was dropped via download cradle, paste, or copied from a share, its **existence on disk is proof the tool was run**. Even a renamed copy leaves signatures in the file path or hash.

---

## 🛡️ Containment & Eradication

<table>
<tr>
<th>✅ Containment Action</th>
<th>🔧 Method</th>
<th>📊 Result</th>
</tr>
<tr>
<td>Disable svc_backup + reset password</td>
<td><code>Disable-ADAccount -Identity svc_backup</code> + password reset</td>
<td>✅ Attacker cannot re-authenticate</td>
</tr>
<tr>
<td>Isolate WIN-SRV01</td>
<td>Network quarantine / VLAN isolation</td>
<td>✅ Lateral movement prevented while forensics preserved</td>
</tr>
<tr>
<td>Preserve forensic copy, then delete dump</td>
<td>Copy <code>C:\Temp\lsass.dmp</code> to forensic share with hash; then <code>Remove-Item</code></td>
<td>✅ Evidence preserved; dump file no longer in attacker-accessible location</td>
</tr>
<tr>
<td>Hunt 4624 Type 3 after 03:05:20</td>
<td>Query all network logons post-dump</td>
<td>✅ No lateral movement confirmed</td>
</tr>
<tr>
<td>Force password reset on all accounts logged into WIN-SRV01</td>
<td>Identify all interactive/network logons to WIN-SRV01 → force reset</td>
<td>✅ All potentially exposed credentials invalidated</td>
</tr>
</table>

### ✅ Eradication Verification

```spl
index=sysmon EventCode=10 TargetImage="*lsass.exe"      # Result: 0 new events
index=sysmon EventCode=11 TargetFilename="*lsass*"       # Result: 0 new dump files
index=wineventlog EventCode=4624 Logon_Type=3            # Result: 0 lateral movement
```

> 🟢 **Eradication confirmed** — zero further LSASS access, zero new dump files, zero lateral movement.

---

## 🧠 Detection Engineering — Sigma Rule

```yaml
title: LSASS Memory Dump via Mimikatz (RDP + CMD Chain)
id: gs-dsou-lab05-2026
status: experimental
description: >
  Detects credential dumping via LSASS memory access. Correlates
  process creation (mimikatz.exe or suspicious lsass access) with
  Sysmon Event 10 (process access to lsass.exe) and Sysmon Event 11
  (dump file creation on disk). Fires on the LSASS access even if the
  attacker renames the tool.
author: Gourav Kumar
date: 2026-12-24
tags:
  - attack.credential_access   # T1003.001 LSASS Memory
  - attack.execution            # T1059.003 Windows Command Shell
  - attack.lateral_movement     # T1021 Remote Services (attempted)
logsource:
  product: windows
detection:
  lsass_access:
    EventID: 10   # Sysmon Event 10 — process access
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'
      - '0x1410'
      - '0x1fffff'
  mimikatz_exec:
    EventID: 1    # Sysmon Event 1 — process creation
    Image|contains:
      - 'mimikatz'
      - 'procdump'
      - 'taskmgr'
      - 'comsvcs'
    CommandLine|contains:
      - 'sekurlsa'
      - 'lsadump'
      - 'privilege::debug'
      - 'MiniDump'
  dump_file:
    EventID: 11   # Sysmon Event 11 — file create
    TargetFilename|contains: 'lsass.dmp'
  timeframe: 5m
  condition: lsass_access or (mimikatz_exec and dump_file)
falsepositives:
  - Legitimate security tools accessing LSASS (EDR, antivirus, backup)
  - Authorized forensic dumps (verify change ticket)
level: critical
```

**📁 Full rule file:** [`detections/sigma-lsass-mimikatz.yml`](./detections/sigma-lsass-mimikatz.yml)

---

## 🧭 Containment Decision Analysis

Two actions were **incorrect**. Both are the same principle applied to detection and log preservation.

<table>
<tr>
<th>❌ Distractor Action</th>
<th>💡 Why It's Wrong</th>
</tr>
<tr>
<td><code>Delete Sysmon logs to prevent future alerting</code></td>
<td><strong>Never delete logs during an active incident.</strong> Sysmon is your **only** forensic record of what the attacker did on the host — every process, every file, every network connection. Deleting it destroys the investigation, and it may violate log retention requirements (CERT-In 180-day mandate, ISO 27001 A.12.4.1). "Prevent future alerting" is a symptom of a noisy rule — the fix is rule tuning, not log deletion.</td>
</tr>
<tr>
<td><code>Disable the analytics rule that fired</code></td>
<td><strong>Never disable the detection that caught the incident.</strong> The rule fired correctly — it caught a true positive. Disabling it says "the detection is wrong" when it's actually working exactly as designed. Worse, disabling it means the same technique replayed tomorrow produces zero alerts. Tune thresholds, add exceptions for known tools — never disable.</td>
</tr>
</table>

**The principle:** Containment actions must be **proportional, targeted, and reversible** — and they must never compromise **evidence** or **detection**.

---

## ⚠️ Special Consideration — Why "All Accounts" Reset Is Required

Unlike Labs 01-04, where containment was account-scoped (disable svc_backup, reset svc_backup password), Lab 05 requires **a forced password reset on every account that logged into WIN-SRV01**. Here's the reasoning:

**LSASS memory stores credentials for EVERY account that authenticated since the last reboot.** That means:

| Account | What's in LSASS |
| :--- | :--- |
| `svc_backup` | Plaintext password + Kerberos TGT |
| `Administrator` | Plaintext password + NTLM hash |
| Any interactive user | Kerberos TGT + NTLM hash |
| Any service account | Plaintext or hash, depending on config |
| Any cached domain credential | NTLM hash (for offline logon) |

**When `lsass.dmp` was written, all of these were captured.** The attacker now has the material to authenticate as **any of these accounts** — even accounts that never appeared in the logs.

**Response:**
1. **Force password reset on every account that authenticated to WIN-SRV01 in the last 30 days** (the practical window for cached credentials).
2. **For domain accounts, use `krbtgt` reset** if you suspect Golden Ticket creation (previous stage of the kill chain).
3. **Rotate Kerberos keys** — every TGT issued before the containment moment should be considered compromised.

This is why the containment action list includes "**Force password reset on ALL accounts that were logged into WIN-SRV01**" — it's not just about svc_backup. **Every credential in LSASS is now suspect.**

---

## 🏆 Key Takeaways

<table>
<tr>
<td width="33%">

**🧠 LSASS = Credential Goldmine**

LSASS stores plaintext passwords, NTLM hashes, and Kerberos tickets for every account that has authenticated since last reboot. Dumping it is the **fastest path from "user access" to "domain compromise"** — every credential the attacker needs to move laterally is now in one file.

</td>
<td width="33%">

**🔍 Sysmon EID 10 Is the Signal**

Process access to `lsass.exe` from any non-security binary is the highest-fidelity indicator — **tool-name independent**. Renaming mimikatz doesn't help if you're detecting the LSASS access itself. `GrantedAccess 0x1010` or `0x1410` is the specific mask to alert on.

</td>
<td width="33%">

**🔑 Dump = All-Credentials-Compromised**

A single `/etc/shadow` read (Lab 03) or a single `lsass.dmp` (Lab 05) means **every credential on that host is now attacker-accessible**. The response is **not** just "reset the account that did it" — it's "reset every account that could have been in memory."

</td>
</tr>
</table>

---

<div align="center">

### 📊 Lab Metrics

| 🎯 Techniques Mapped | 🔍 Queries Written | 🛡️ Containment Actions | ❌ Distractors Rejected |
| :---: | :---: | :---: | :---: |
| **3** | **5** | **5** | **2** |

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic; no real systems were targeted.*
*Queries and Sigma rules are original work.*

**🔗 [Queries](./queries/queries.md) · [Sigma Rule](./detections/sigma-lsass-mimikatz.yml) · [Containment Analysis](./containment-analysis.md) · [Back to Portfolio](../../../README.md)**

</div>
