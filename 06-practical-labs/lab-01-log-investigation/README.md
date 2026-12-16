# Lab 01 — Brute Force to Domain Compromise: Full Attack Chain Investigation

**Analyst:** Gourav Kumar
**Programme:** GraySentinel DSOU — Blue Team Training
**Date:** [Date]
**Environment:** WORKSTATION-01 (192.168.56.102) · Splunk SIEM · Audit Mode
**Classification:** Synthetic Lab Data — No Production or Client Data

---

## 📋 Executive Summary

A brute-force authentication attempt against the account `FakeUser` on WORKSTATION-01 escalated into a full local compromise. Ten failed logons (Event 4625) were detected by a Splunk correlation rule within three minutes. Pivoting through SIEM telemetry revealed that the attacker created a backdoor account (`labuser`, Event 4720), logged in with it (Event 4624), escalated privileges by adding it to the local Administrators group (Event 4732), and established persistence via a scheduled task (`WindowsUpdateCheck`, Event 4698) executing as SYSTEM.

Containment was achieved by disabling the compromised account, removing it from the Administrators group, and deleting the scheduled task. Eradication was verified through SIEM queries confirming zero subsequent events for the created account, the persistence task, and an associated backdoor service.

**MITRE ATT&CK techniques identified:** T1087.001 (Account Discovery), T1110.001 (Password Guessing), T1136.001 (Create Local Account), T1098 (Account Manipulation), T1053.005 (Scheduled Task).

---

## 🎯 Incident Metadata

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

## 📊 Attack Chain (Chronological Timeline)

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

## 🔍 Detection & Investigation

### Query 1 — Failed Logon Storm

```spl
index=* EventCode=4625
| stats count by Account_Name, Source_Network_Address, Logon_Type
