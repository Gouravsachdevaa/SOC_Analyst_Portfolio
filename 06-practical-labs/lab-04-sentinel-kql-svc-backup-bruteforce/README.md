<div align="center">

# 🔐 LAB 04 — SENTINEL KQL CORRELATION: SERVICE ACCOUNT RDP BRUTE FORCE

### 3× 4625 → 1× 4624 (LogonType 10) → 4688 Encoded PowerShell → Domain Enumeration

[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-FF6600?style=for-the-badge&logo=mitre&logoColor=white)](https://attack.mitre.org/)
[![Microsoft Sentinel](https://img.shields.io/badge/SIEM-Microsoft%20Sentinel-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white)](https://azure.microsoft.com/products/microsoft-sentinel)
[![KQL](https://img.shields.io/badge/Query-KQL-1F6FEB?style=for-the-badge&logoColor=white)]()
[![Status](https://img.shields.io/badge/Status-Contained%20%26%20Eradicated-2EA043?style=for-the-badge&logoColor=white)]()

**Analyst:** Gourav Kumar · **Programme:** GraySentinel DSOU — Blue Team Training · **Case:** SOC-004
**Date:** 22 December 2026 · **Environment:** WIN-SRV01 · Microsoft Sentinel · SecurityEvent table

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
`HIGH`

**⏱️ Time to Compromise**
`< 3 seconds`

</td>
<td width="50%">

**🖥️ Affected Asset**
`WIN-SRV01`

**👤 Compromised Account**
`svc_backup` (service account)

**🌐 Source IP**
`10.0.0.5`

</td>
</tr>
</table>

---

## 📋 Executive Summary

> A service account **`svc_backup`** on **WIN-SRV01** authenticated via RDP (**LogonType 10**) from **10.0.0.5** at **03:00:04 UTC** — off-hours — after **3 failed password attempts (Event 4625)** in a 3-second burst. Within **3 seconds of the successful logon**, `svc_backup` spawned **encoded PowerShell** (`-EncodedCommand`) and executed **`net.exe user /domain`** — domain enumeration, a classic lateral-movement precursor.
>
> A Sentinel analytics rule fired at **03:05:00 UTC** correlating the failures with the success. **Triage verdict:** Suspicious — escalate and investigate. **Containment:** svc_backup disabled → password reset and sessions revoked → source IP blocked → host isolated → all 4688 process events from svc_backup reviewed.
>
> **Same attack pattern as Lab 03, now observed through Microsoft Sentinel / KQL.** The temporal join correlation is the pivoting evidence: the success did not just happen — it happened **after** the failures, from the **same IP**, against the **same account**, on the **same host**.

---

## 🧬 Attack Chain — Kill Chain Visualization

```
┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐
│  BRUTE      │──▶│  VALID      │──▶│  OBFUSCATED │──▶│  DOMAIN     │──▶│  PREP FOR   │
│  FORCE      │   │  ACCOUNT    │   │  EXECUTION  │   │  RECON      │   │  LATERAL    │
│  03:00:01-3 │   │  03:00:04   │   │  03:00:07   │   │  03:00:08   │   │  MOVE       │
│  T1110.001  │   │  T1078      │   │  T1059.001  │   │  T1087.002  │   │  (T1021)    │
│             │   │             │   │             │   │             │   │             │
└─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘
      │                 │                 │                 │                 │
      ▼                 ▼                 ▼                 ▼                 ▼
  4625 × 3         4624 success      4688 pwsh         4688 net.exe       (not reached
  svc_backup       LogonType 10      -EncodedCommand   user /domain       — contained)
  from 10.0.0.5    RDP at 3 AM       SQBFAFgA…         domain enum
```

---

## 🕒 Incident Timeline

| ⏰ Time (UTC) | 🔢 Event ID | 📝 Description | 🎯 ATT&CK |
| :--- | :---: | :--- | :--- |
| `03:00:01` | `4625` | Failed logon #1 — svc_backup, 10.0.0.5, LogonType 10 | `T1110.001` Password Guessing |
| `03:00:02` | `4625` | Failed logon #2 — same source | `T1110.001` Password Guessing |
| `03:00:03` | `4625` | Failed logon #3 — same source | `T1110.001` Password Guessing |
| `03:00:04` | `4624` | **Successful logon** — svc_backup, LogonType 10 (RDP) | `T1078` Valid Accounts |
| `03:00:05` | `4688` | `whoami.exe` — low-signal recon | — |
| `03:00:06` | `4688` | `ipconfig.exe /all` — low-signal recon | — |
| `03:00:07` | `4688` | **`powershell.exe -EncodedCommand SQBFAFgA…`** | `T1059.001` PowerShell |
| `03:00:08` | `4688` | **`net.exe user /domain`** — domain enumeration | `T1087.002` Domain Account Discovery |
| `03:00:09` | `4688` | `dir.exe C:\` — low-signal recon | — |
| `03:05:00` | Sentinel rule | Analytics rule fires: brute-force correlation | — |

**Attack narrative:** Failed password guess × 3 → valid credentials accepted via RDP → encoded PowerShell execution → domain enumeration → poised for lateral movement. Contained before the last stage.

---

## 🔍 Detection & Investigation (KQL)

### 🔎 Query 1 — Filter EventID 4625 (Failed Logons)

```kql
SecurityEvent
| where EventID == 4625
| where TimeGenerated > ago(24h)
| project TimeGenerated, Computer, TargetUserName, IpAddress, LogonType
```

| TimeGenerated | Computer | TargetUserName | IpAddress | LogonType |
| :--- | :--- | :--- | :--- | :---: |
| 2026-12-13 03:00:01 | WIN-SRV01 | svc_backup | 10.0.0.5 | 10 |
| 2026-12-13 03:00:02 | WIN-SRV01 | svc_backup | 10.0.0.5 | 10 |
| 2026-12-13 03:00:03 | WIN-SRV01 | svc_backup | 10.0.0.5 | 10 |

> **💡 Finding:** Three failed logons for `svc_backup` from `10.0.0.5` on `WIN-SRV01` in a 3-second burst — automated credential guessing, not human typing.

---

### 🔎 Query 2 — Summarize Failures per User + IP

```kql
SecurityEvent
| where EventID == 4625
| where TimeGenerated > ago(24h)
| summarize FailCount = count(), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated)
    by IpAddress, TargetUserName, Computer
| where FailCount >= 3
| order by FailCount desc
```

| Computer | TargetUserName | IpAddress | FailCount | FirstFail | LastFail |
| :--- | :--- | :--- | :---: | :--- | :--- |
| WIN-SRV01 | svc_backup | 10.0.0.5 | **3** | 03:00:01 | 03:00:03 |

> **💡 Finding:** Aggregation confirms the burst is tight — three failures within 2 seconds from a single source. `FailCount >= 3` is the threshold; anything below is likely a typo or transient noise.

---

### 🔎 Query 3 — Filter EventID 4624 (Successful Logons, LogonType 3/10)

```kql
SecurityEvent
| where EventID == 4624
| where LogonType in (3, 10)
| where TimeGenerated > ago(24h)
| project TimeGenerated, Computer, TargetUserName, IpAddress, LogonType
```

| TimeGenerated | Computer | TargetUserName | IpAddress | LogonType |
| :--- | :--- | :--- | :--- | :---: |
| 2026-12-13 03:00:04 | WIN-SRV01 | svc_backup | 10.0.0.5 | **10 (RDP)** |

> **💡 Finding:** `svc_backup` authenticated successfully via RDP — 1 second after the last failure, from the same IP. **A service account logging in via RDP is a compromise until proven otherwise** — service accounts should not be usable for interactive logon.

---

## 🔗 Correlation — The Heart of This Lab

**Goal:** Prove the success happened *after* the failures, from the same IP, against the same account, on the same host.

### Approach 1 — Temporal Join (explicit, readable)

```kql
let Failures = SecurityEvent
| where EventID == 4625
| where LogonType in (3, 10)
| summarize FailCount=count(), FirstFail=min(TimeGenerated), LastFail=max(TimeGenerated)
    by Computer, IpAddress, TargetUserName
| where FailCount >= 3;
let Successes = SecurityEvent
| where EventID == 4624
| where LogonType in (3, 10)
| project SuccessTime=TimeGenerated, Computer, IpAddress, TargetUserName, LogonType;
Failures
| join kind=inner Successes on Computer, IpAddress, TargetUserName
| where SuccessTime >= LastFail and SuccessTime <= LastFail + 30m
| project Computer, Account=TargetUserName, IpAddress, FailCount,
    FirstFail, LastFail, FirstSuccess=SuccessTime, LogonType
```

**Result:**

| Computer | Account | IpAddress | FailCount | FirstFail | LastFail | FirstSuccess | LogonType |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- | :---: |
| WIN-SRV01 | svc_backup | 10.0.0.5 | 3 | 03:00:01 | 03:00:03 | 03:00:04 | 10 (RDP) |

### Approach 2 — Single Query with `countif()` (faster, production-ready)

```kql
SecurityEvent
| where EventID in (4624, 4625)
| where LogonType in (3, 10)
| summarize
    Failed = countif(EventID == 4625),
    Succeeded = countif(EventID == 4624),
    LastFail = maxif(TimeGenerated, EventID == 4625),
    FirstSuccess = minif(TimeGenerated, EventID == 4624)
    by Computer, IpAddress, TargetUserName
| where Failed >= 3 and Succeeded >= 1 and FirstSuccess > LastFail
```

> **💡 Interview tip:** The `join` approach is more readable and easier to explain. The `countif()` approach is faster — one pass over the data, no join. **Mention both** when asked to write a brute-force-success correlation. It shows you understand performance tradeoffs, not just syntax.

### What the correlation proves

- **Same IP** (`10.0.0.5`) generated both the failures and the success → not a misconfigured service from another host.
- **Same account** (`svc_backup`) → the target was a specific service account, not random spraying.
- **Same host** (`WIN-SRV01`) → single target, not spraying across the environment.
- **Success immediately after failures** → brute force confirmed. Not coincidence, not a scheduled job, not a typo-then-correct.

---

## 🔬 Post-Login Analysis — Separating Signal from Noise

After the successful logon, five 4688 process events fired. **Only two matter.**

| Time | Command | Verdict | Why |
| :--- | :--- | :---: | :--- |
| `03:00:05` | `whoami.exe` | ⚪ Noise | Context check — every login runs this |
| `03:00:06` | `ipconfig.exe /all` | ⚪ Noise | Basic network enumeration |
| `03:00:07` | **`powershell.exe -EncodedCommand SQBFAFgA…`** | 🔴 **CRITICAL** | Obfuscated execution — `T1059.001` |
| `03:00:08` | **`net.exe user /domain`** | 🔴 **CRITICAL** | Domain account enumeration — `T1087.002` |
| `03:00:09` | `dir.exe C:\` | ⚪ Noise | Basic local recon |

> **💡 Why only two are critical:** `whoami`, `ipconfig`, and `dir` are common post-login commands with low signal — thousands of legitimate processes run them every day. **Encoded PowerShell** and **domain user enumeration** are TTPs, not noise — they indicate intent, not just presence. **Isolating the two signal-bearing events from the three noisy ones is the entire post-login analysis.**

**Why `SQBFAFgA` matters:** Base64 decoding `SQBFAFgA` gives `IEX ` — the start of a PowerShell download cradle (`IEX (New-Object Net.WebClient).DownloadString(...)`). This is a live infection chain, not a red team artifact.

---

## 🛡️ Containment & Eradication

<table>
<tr>
<th>✅ Containment Action</th>
<th>🔧 Method</th>
<th>📊 Result</th>
</tr>
<tr>
<td>Disable svc_backup account</td>
<td><code>Disable-ADAccount -Identity svc_backup</code></td>
<td>✅ Attacker cannot re-authenticate</td>
</tr>
<tr>
<td>Reset password & revoke sessions</td>
<td>Password reset + <code>Revoke-AzureADUserAllRefreshToken</code> (if hybrid) + kill active logon sessions</td>
<td>✅ Stolen creds & live sessions invalidated</td>
</tr>
<tr>
<td>Block 10.0.0.5 at firewall / IPS</td>
<td>Perimeter block + deny rule</td>
<td>✅ Source IP blocked from re-entry</td>
</tr>
<tr>
<td>Isolate WIN-SRV01 for forensics</td>
<td>Network quarantine + EDR containment</td>
<td>✅ Lateral movement prevented</td>
</tr>
<tr>
<td>Audit all 4688 events for svc_backup</td>
<td>Full process-tree review in that window</td>
<td>✅ Complete post-login activity captured</td>
</tr>
</table>

### ✅ Eradication Verification

```kql
SecurityEvent | where TimeGenerated > ago(1h) | where TargetUserName == "svc_backup"
| summarize count() by EventID
// Result: 0 new 4624/4625 events — no re-authentication

SecurityEvent | where EventID == 4688 | where TimeGenerated > ago(1h)
| where SubjectUserName == "svc_backup"
// Result: 0 new process events — no further execution
```

> 🟢 **Eradication confirmed** — zero further authentication attempts and zero further process events from `svc_backup` after containment.

---

## 🧠 Detection Engineering — Sigma Rule

```yaml
title: Service Account RDP Brute Force Success + Encoded PowerShell
id: gs-dsou-lab04-2026
status: experimental
description: >
  Detects a Windows brute-force-to-compromise chain: repeated failed logons
  against a service account, followed by a successful RDP logon (LogonType 10),
  followed by encoded PowerShell execution and domain enumeration. Correlates
  Windows Security events in a 10-minute window.
author: Gourav Kumar
date: 2026-12-22
tags:
  - attack.credential_access   # T1110.001 Password Guessing
  - attack.initial_access      # T1078 Valid Accounts
  - attack.execution           # T1059.001 PowerShell
  - attack.discovery           # T1087.002 Domain Account Discovery
logsource:
  product: windows
  service: security
detection:
  failed_logon:
    EventID: 4625
    TargetUserName|startswith: 'svc_'
    LogonType: 10
  successful_logon:
    EventID: 4624
    TargetUserName|startswith: 'svc_'
    LogonType: 10
  encoded_powershell:
    EventID: 4688
    CommandLine|contains: '-EncodedCommand'
  domain_enum:
    EventID: 4688
    CommandLine|contains: 'net.exe user /domain'
  timeframe: 10m
  condition: failed_logon | count() > 3 and successful_logon and encoded_powershell and domain_enum
falsepositives:
  - Legitimate service account authentication via RDP (should not exist — audit)
  - Authorized RDP use by a service account (verify change ticket)
  - Legitimate automation using encoded PowerShell (verify parent process and scripts)
level: critical
```

**📁 Full rule file:** [`detections/sigma-svc-backup-rdp-bruteforce.yml`](./detections/sigma-svc-backup-rdp-bruteforce.yml)

---

## 🧭 Containment Decision Analysis

Two actions were **incorrect**. Both are the same principle applied to a different log.

<table>
<tr>
<th>❌ Distractor Action</th>
<th>💡 Why It's Wrong</th>
</tr>
<tr>
<td><code>Delete SecurityEvent logs to reduce noise</code></td>
<td><strong>Never delete security logs during an active incident.</strong> SecurityEvent is your forensic record — it holds the 4625s, the 4624, and the 4688s you need for evidence, for the incident report, and for verification. Deleting it destroys evidence and may violate regulatory retention requirements (CERT-In 180-day log retention, ISO 27001 A.12.4.1). Reduce noise by tuning alert thresholds, not by destroying evidence.</td>
</tr>
<tr>
<td><code>Disable the Sentinel analytics rule</code></td>
<td><strong>Never disable the rule that caught the incident.</strong> The rule fired correctly — the alert is a true positive. Disabling it tells the attacker to replay the same attack with zero detection. It also creates a detection blind spot for every subsequent attempt. Noise reduction is rule-tuning (add exceptions, adjust thresholds), never rule-disabling.</td>
</tr>
</table>

**The principle:** Containment actions must be **proportional, targeted, and reversible** — and they must never compromise the evidence or the detection that found the incident.

---

## 🏆 Key Takeaways

<table>
<tr>
<td width="33%">

**🚪 Service Accounts Do Not RDP**

A service account authenticating via LogonType 10 (RDP) is a compromise until proven otherwise. Interactive logons belong to humans. Service accounts should authenticate via non-interactive methods (SYSTEM context, service account managed via Group Managed Service Account, or SSH keys on Linux).

</td>
<td width="33%">

**🔗 Correlation Is the Evidence**

3× 4625 alone = noise. 1× 4624 alone = someone logging in. **4625 × 3 → 4624 within seconds, from the same IP** = brute force succeeded. Correlation is what turns a couple of unremarkable events into an incident.

</td>
<td width="33%">

**🎯 Signal vs. Noise in 4688**

Not every suspicious-looking command is critical. `whoami`, `ipconfig`, and `dir` are noise — encoded PowerShell and domain enumeration are signal. **Isolating the 2 from the 3 is the analysis.**

</td>
</tr>
</table>

---

<div align="center">

### 📊 Lab Metrics

| 🎯 Techniques Mapped | 🔍 KQL Queries Written | 🛡️ Containment Actions | ❌ Distractors Rejected |
| :---: | :---: | :---: | :---: |
| **4** | **5** (3 filter + 2 correlation) | **5** | **2** |

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic; no real systems were targeted.*
*Queries and Sigma rules are original work.*

**🔗 [KQL Queries](./queries/kql-queries.md) · [Sigma Rule](./detections/sigma-svc-backup-rdp-bruteforce.yml) · [Containment Analysis](./containment-analysis.md) · [Back to Portfolio](../../../README.md)**

</div>
