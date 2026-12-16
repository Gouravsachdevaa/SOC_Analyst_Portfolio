# Lab 01 — Brute Force to Domain Compromise: Full Attack Chain Investigation

**Analyst:** Gourav Kumar
**Programme:** GraySentinel DSOU — Blue Team Training
**Date:** 16 December 2026
**Environment:** WORKSTATION-01 (192.168.56.102) · Splunk SIEM · Audit Mode
**Classification:** Synthetic Lab Data — No Production or Client Data

---

## Executive Summary

A brute-force authentication attempt against the account `FakeUser` on WORKSTATION-01 escalated into a full local compromise. Ten failed logons (Event 4625) were detected by a Splunk correlation rule within three minutes. Pivoting through SIEM telemetry revealed that the attacker created a backdoor account (`labuser`, Event 4720), logged in with it (Event 4624), escalated privileges by adding it to the local Administrators group (Event 4732), and established persistence via a scheduled task (`WindowsUpdateCheck`, Event 4698) executing as SYSTEM.

Containment was achieved by disabling the compromised account, removing it from the Administrators group, and deleting the scheduled task. Eradication was verified through SIEM queries confirming zero subsequent events for the created account, the persistence task, and an associated backdoor service.

**MITRE ATT&CK techniques identified:** T1087.001 (Account Discovery), T1110.001 (Password Guessing), T1136.001 (Create Local Account), T1098 (Account Manipulation), T1053.005 (Scheduled Task).

---

## Incident Metadata

| Field | Value |
| :--- | :--- |
| **Alert Source** | SIEM (Splunk) — Correlation rule |
| **Initial Severity** | Medium |
| **Final Severity** | High (lateral movement + persistence confirmed) |
| **Affected Asset** | WORKSTATION-01 (192.168.56.102) |
| **Source IP** | 127.0.0.1 |
| **Compromised Accounts** | FakeUser (target), labuser (attacker-created) |
| **Verdict** | True Positive — Malicious |
| **ATT&CK Tactic Coverage** | Discovery → Credential Access → Persistence → Privilege Escalation |

---

## Attack Chain (Chronological Timeline)

| Time | Event ID | Description | ATT&CK Technique |
| :--- | :--- | :--- | :--- |
| 09:05:12 | 4688 | `net user` — local account enumeration | T1087.001 — Account Discovery |
| 09:05:16 | 4688 | `net localgroup` — group reconnaissance | T1087.001 — Account Discovery |
| 09:07:00 | 4625 ×10 | FakeUser — 10 failed logons in <3 minutes | T1110.001 — Password Guessing |
| 09:12:30 | 4720 | `labuser` account created by Administrator | T1136.001 — Create Local Account |
| 09:12:55 | 4624 (Type 3) | `labuser` network logon from 127.0.0.1 | T1078 — Valid Accounts |
| 09:14:02 | 4624 (Type 2) | `labuser` interactive logon from 192.168.56.101 | T1078 — Valid Accounts |
| 09:15:22 | 4732 | `labuser` added to local Administrators group | T1098 — Account Manipulation |
| 09:18:04 | 4688 | `powershell -EncodedCommand` execution | T1059.001 — PowerShell |
| 09:18:45 | 4698 | Scheduled task `WindowsUpdateCheck` created (SYSTEM, hourly) | T1053.005 — Scheduled Task |

**Attack narrative:** Reconnaissance → Brute Force → Foothold → Privilege Escalation → Persistence. The attacker used a common credential attack vector, created a backdoor account, escalated privileges, and established persistence in under 14 minutes from initial reconnaissance.

---

## Detection & Investigation

### Query 1 — Failed Logon Storm

```spl
index=* EventCode=4625
| stats count by Account_Name, Source_Network_Address, Logon_Type
```

**Result:**

| Account_Name | Source_Network_Address | Logon_Type | count |
| :--- | :--- | :--- | :--- |
| FakeUser | 127.0.0.1 | 3 | 10 |
| Administrator | 127.0.0.1 | 3 | 1 |

**Finding:** FakeUser received 10 failed logons from 127.0.0.1 within ~3 minutes — a burst of automated login attempts. The activity was isolated to a single source, ruling out distributed brute force.

### Query 2 — Account Creation (Foothold Detection)

```spl
index=* EventCode=4720
| table _time, Account_Name, TargetUserName, Action
```

**Result:**

| _time | Account_Name | TargetUserName | Action |
| :--- | :--- | :--- | :--- |
| 09:12:30 | Administrator | labuser | account created |

**Finding:** `labuser` was created 5 minutes after the failed logon storm. This is the foothold — the attacker had successfully created a working account.

### Query 3 — Successful Logon (Attacker Presence Confirmed)

```spl
index=* EventCode=4624
| search Account_Name=labuser
| table _time, Account_Name, Logon_Type, Source_Network_Address
```

**Result:**

| _time | Account_Name | Logon_Type | Source_Network_Address |
| :--- | :--- | :--- | :--- |
| 09:12:55 | labuser | 3 (Network) | 127.0.0.1 |
| 09:14:02 | labuser | 2 (Interactive) | 192.168.56.101 |

**Finding:** `labuser` logged in twice within 2 minutes. First via a network logon, then interactively from a different IP. The two different logon types from different sources indicate the attacker is actively inside.

### Query 4 — Privilege Escalation and Persistence

```spl
index=* (EventCode=4732 OR EventCode=4698 OR EventCode=4688)
| search Account_Name=labuser OR New_Process_Name="*powershell*"
| table _time, EventCode, Account_Name, CommandLine, TargetUserName
```

**Finding:** `labuser` was added to the local Administrators group at 09:15:22 (4732). A PowerShell encoded command executed at 09:18:04 (4688), followed by a scheduled task `WindowsUpdateCheck` created at 09:18:45 (4698) running as SYSTEM.

---

## Containment & Eradication

### Containment Actions Performed

| Action | Command / Method | Result |
| :--- | :--- | :--- |
| Disable compromised account | `net user labuser /active:no` | Account disabled — login prevented |
| Remove from Administrators | `net localgroup administrators labuser /delete` | Admin rights removed |
| Delete persistence task | `schtasks /delete /tn "WindowsUpdateCheck" /f` | Scheduled task deleted |

### Eradication Verification (SIEM Queries)

```spl
index=* EventCode=4720 | stats count
# Result: 0 events — no new accounts created post-containment

index=* EventCode=4698 | stats count
# Result: 0 events — no new scheduled tasks post-containment

index=* EventCode=7045 | stats count
# Result: 0 events — no new services installed post-containment
```

Eradication confirmed: zero subsequent events for the attacker-created account, the persistence task, and a referenced backdoor service (`FakeBackdoor`).

---

## Detection Engineering — Sigma Rule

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

---

## Key Takeaways

1. **Timeline proximity is the multiplier.** A single account creation (4720) is routine. An account creation 5 minutes after a failed-logon storm is a high-confidence indicator.

2. **Logon Type matters.** Type 3 (Network) followed by Type 2 (Interactive) from different source IPs tells a story of an attacker moving from network to local control.

3. **Persistence follows privilege escalation.** The 4698 event should be treated as a high-priority alert when it follows 4720 and 4732 in short order.

4. **Containment without eradication is incomplete.** SIEM queries confirming zero subsequent 4720/4698/7045 events are the proof.

5. **Detection engineering is a cycle.** The Sigma rule I wrote correlates these events in a 15-minute window, turning four separate alerts into one high-severity signal.

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic; no real systems were targeted. Queries and Sigma rules are original work.*
