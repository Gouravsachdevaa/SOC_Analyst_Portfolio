<div align="center">

# 🔐 LAB 01 — BRUTE FORCE TO DOMAIN COMPROMISE

### Full Attack Chain Investigation & Detection Engineering

[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-FF6600?style=for-the-badge&logo=mitre&logoColor=white)](https://attack.mitre.org/)
[![Splunk](https://img.shields.io/badge/SIEM-Splunk-000000?style=for-the-badge&logo=splunk&logoColor=white)](https://www.splunk.com/)
[![Sigma](https://img.shields.io/badge/Detection-Sigma-4B0082?style=for-the-badge&logoColor=white)](https://github.com/SigmaHQ/sigma)
[![Status](https://img.shields.io/badge/Status-Contained%20%26%20Eradicated-2EA043?style=for-the-badge&logoColor=white)]()

**Analyst:** Gourav Kumar · **Programme:** GraySentinel DSOU — Blue Team Training
**Date:** 16 December 2026 · **Environment:** WORKSTATION-01 (192.168.56.102)

> ⚠️ **Synthetic Lab Data** — No production or client data. No real systems targeted.

</div>

---

## 🎯 Mission Brief

<table>
<tr>
<td width="50%">

**🔴 Verdict**
`TRUE POSITIVE — MALICIOUS`

**📊 Final Severity**
`HIGH`

**⏱️ Time to Compromise**
`< 14 minutes`

</td>
<td width="50%">

**🖥️ Affected Asset**
`WORKSTATION-01`
`192.168.56.102`

**👤 Compromised Accounts**
`FakeUser` → `labuser`

**🌐 Source IP**
`127.0.0.1`

</td>
</tr>
</table>

---

## 📋 Executive Summary

> A brute-force authentication attempt against `FakeUser` on **WORKSTATION-01** escalated into a full local compromise within 14 minutes. Ten failed logons (**Event 4625**) triggered a Splunk correlation rule. Pivoting through SIEM telemetry revealed the attacker created a backdoor account (**`labuser`**, Event 4720), authenticated with it (**Event 4624**), escalated privileges to local Administrators (**Event 4732**), and established persistence via a SYSTEM-level scheduled task (**`WindowsUpdateCheck`**, Event 4698).
>
> **Containment:** account disabled → admin rights removed → scheduled task deleted.
> **Eradication:** verified via SIEM — zero subsequent 4720 / 4698 / 7045 events.

---

## 🧬 Attack Chain — Kill Chain Visualization

```
┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐
│  RECON      │──▶│  BRUTE      │──▶│  FOOTHOLD   │──▶│  PRIV ESC   │──▶│  PERSIST    │
│  09:05:12   │   │  FORCE      │   │  09:12:30   │   │  09:15:22   │   │  09:18:45   │
│  T1087.001  │   │  09:07:00   │   │  T1136.001  │   │  T1098      │   │  T1053.005  │
│             │   │  T1110.001  │   │             │   │             │   │             │
└─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘
     net user       4625 ×10          4720 labuser      4732 admin        4698 task
     net localgroup                   4624 login        4688 powershell   WindowsUpdateCheck
```

---

## 🕒 Incident Timeline

| ⏰ Time | 🔢 Event ID | 📝 Description | 🎯 ATT&CK |
| :--- | :---: | :--- | :--- |
| `09:05:12` | `4688` | `net user` — local account enumeration | `T1087.001` Account Discovery |
| `09:05:16` | `4688` | `net localgroup` — group reconnaissance | `T1087.001` Account Discovery |
| `09:07:00` | `4625 ×10` | FakeUser — 10 failed logons in <3 minutes | `T1110.001` Password Guessing |
| `09:12:30` | `4720` | `labuser` account created by Administrator | `T1136.001` Create Local Account |
| `09:12:55` | `4624` Type 3 | `labuser` network logon from 127.0.0.1 | `T1078` Valid Accounts |
| `09:14:02` | `4624` Type 2 | `labuser` interactive logon from 192.168.56.101 | `T1078` Valid Accounts |
| `09:15:22` | `4732` | `labuser` added to local Administrators | `T1098` Account Manipulation |
| `09:18:04` | `4688` | `powershell -EncodedCommand` execution | `T1059.001` PowerShell |
| `09:18:45` | `4698` | Scheduled task `WindowsUpdateCheck` (SYSTEM, hourly) | `T1053.005` Scheduled Task |

---

## 🔍 Detection & Investigation

### 🔎 Query 1 — Failed Logon Storm

```spl
index=* EventCode=4625
| stats count by Account_Name, Source_Network_Address, Logon_Type
```

| Account_Name | Source IP | Logon Type | Count |
| :--- | :--- | :---: | :---: |
| 🔴 **FakeUser** | 127.0.0.1 | 3 | **10** |
| ⚪ Administrator | 127.0.0.1 | 3 | 1 |

> **💡 Finding:** 10 failed logons from a single source in ~3 minutes — a burst of automated login attempts. Single source rules out distributed brute force.

---

### 🔎 Query 2 — Account Creation (Foothold)

```spl
index=* EventCode=4720
| table _time, Account_Name, TargetUserName, Action
```

| Time | Account | Target | Action |
| :--- | :--- | :--- | :--- |
| `09:12:30` | Administrator | 🔴 **labuser** | account created |

> **💡 Finding:** `labuser` created **5 minutes after** the failed logon storm. Timeline proximity turns a routine account creation into a high-confidence indicator.

---

### 🔎 Query 3 — Successful Logon (Attacker Presence)

```spl
index=* EventCode=4624
| search Account_Name=labuser
| table _time, Account_Name, Logon_Type, Source_Network_Address
```

| Time | Account | Logon Type | Source IP |
| :--- | :--- | :---: | :--- |
| `09:12:55` | labuser | 3 (Network) | 127.0.0.1 |
| `09:14:02` | labuser | 2 (Interactive) | 192.168.56.101 |

> **💡 Finding:** Two logons in 2 minutes — network first, then interactive from a different IP. The attacker is inside and moving.

---

### 🔎 Query 4 — Privilege Escalation & Persistence

```spl
index=* (EventCode=4732 OR EventCode=4698 OR EventCode=4688)
| search Account_Name=labuser OR New_Process_Name="*powershell*"
| table _time, EventCode, Account_Name, CommandLine, TargetUserName
```

> **💡 Finding:** `labuser` → Administrators (4732) → encoded PowerShell (4688) → SYSTEM scheduled task `WindowsUpdateCheck` (4698). Standard priv-esc → persistence sequence.

---

## 🛡️ Containment & Eradication

<table>
<tr>
<th>✅ Containment Action</th>
<th>🔧 Command</th>
<th>📊 Result</th>
</tr>
<tr>
<td>Disable compromised account</td>
<td><code>net user labuser /active:no</code></td>
<td>✅ Login prevented</td>
</tr>
<tr>
<td>Remove from Administrators</td>
<td><code>net localgroup administrators labuser /delete</code></td>
<td>✅ Admin rights removed</td>
</tr>
<tr>
<td>Delete persistence task</td>
<td><code>schtasks /delete /tn "WindowsUpdateCheck" /f</code></td>
<td>✅ Task deleted</td>
</tr>
</table>

### ✅ Eradication Verification

```spl
index=* EventCode=4720 | stats count     # Result: 0 events — no new accounts
index=* EventCode=4698 | stats count     # Result: 0 events — no new tasks
index=* EventCode=7045 | stats count     # Result: 0 events — no new services
```

> 🟢 **Eradication confirmed** — zero subsequent events for the attacker-created account, persistence task, and a referenced backdoor service (`FakeBackdoor`).

---

## 🧠 Detection Engineering — Sigma Rule

```yaml
title: Brute Force to Account Creation and Persistence Chain
id: gs-dsou-lab01-2026
status: experimental
description: >
  Detects a full local compromise chain: repeated failed logons, followed by
  account creation, privilege escalation to Administrators, and scheduled task
  persistence. Correlates multiple Windows Security events to identify an
  automated attack sequence rather than isolated alerts.
author: Gourav Kumar
date: 2026-12-16
tags:
  - attack.discovery
  - attack.credential_access
  - attack.persistence
  - attack.privilege_escalation
logsource:
  product: windows
  service: security
detection:
  failed_logons:
    EventID: 4625
    LogonType: 3
  account_created:
    EventID: 4720
  admin_added:
    EventID: 4732
  scheduled_task:
    EventID: 4698
  timeframe: 15m
  condition: failed_logons | count() > 8 and account_created and admin_added and scheduled_task
falsepositives:
  - Legitimate administrative account provisioning
  - Authorized scheduled task creation by IT
level: high
```

**📁 Full rule file:** [`detections/sigma-bruteforce-chain.yml`](./detections/sigma-bruteforce-chain.yml)

---

## 🏆 Key Takeaways

<table>
<tr>
<td width="33%">

**🎯 Correlation Over Isolation**

A 4720 event alone is routine. A 4720 five minutes after a 4625 storm is a high-confidence indicator. **Timeline proximity is the multiplier.**

</td>
<td width="33%">

**🔢 Logon Type Matters**

Type 3 (Network) followed by Type 2 (Interactive) from different IPs tells a story of attacker movement. **Context lives in field values.**

</td>
<td width="33%">

**🔄 Detection Is a Cycle**

The Sigma rule I wrote correlates the entire chain into one high-severity alert. **Four noisy alerts → one signal.**

</td>
</tr>
</table>

---

<div align="center">

### 📊 Lab Metrics

| 🎯 Techniques Mapped | 🔍 Queries Written | 🛡️ Containment Actions | ✅ Eradication Verified |
| :---: | :---: | :---: | :---: |
| **5** | **5** | **3** | **3 / 3** |

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic; no real systems were targeted.*
*Queries and Sigma rules are original work.*

**🔗 [Queries](./queries/splunk-queries.md) · [Sigma Rule](./detections/sigma-bruteforce-chain.yml) · [Back to Portfolio](../../../README.md)**

</div>
