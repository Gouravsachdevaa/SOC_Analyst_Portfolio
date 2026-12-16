<div align="center">

# 🔐 LAB 02 — LINUX POWERSHELL LATERAL MOVEMENT & CRON PERSISTENCE

### www-data Compromise → Root Escalation → Lateral Movement → Cron Persistence

[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-FF6600?style=for-the-badge&logo=mitre&logoColor=white)](https://attack.mitre.org/)
[![Linux](https://img.shields.io/badge/OS-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://www.kernel.org/)
[![PowerShell](https://img.shields.io/badge/Abused%20Binary-pwsh-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](https://microsoft.com/powershell)
[![Status](https://img.shields.io/badge/Status-Contained%20%26%20Eradicated-2EA043?style=for-the-badge&logoColor=white)]()

**Analyst:** Gourav Kumar · **Programme:** GraySentinel DSOU — Blue Team Training
**Date:** 18 December 2026 · **Environment:** kali-01 · kali-02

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
`CRITICAL`

**⏱️ Persistence Mechanism**
`Cron (T1053.003)`

</td>
<td width="50%">

**🖥️ Affected Assets**
`kali-01` · `kali-02`

**👤 Compromised Accounts**
`www-data` → `root`

**🌐 C2 Destination**
`10.10.10.10`

</td>
</tr>
</table>

---

## 📋 Executive Summary

> An attacker compromised **kali-01** via the `www-data` service account, escalated privileges to **root**, and used **PowerShell (pwsh)** — an unusual binary on Linux — for command execution. The attacker moved laterally to **kali-02** and established persistence by planting a malicious **cron** entry. Outbound command-and-control traffic was directed to **10.10.10.10**.
>
> **Containment:** both hosts isolated → C2 blocked at egress firewall and DNS sinkhole → malicious cron removed from kali-02 → root and www-data credentials reset.
> **Eradication:** verified via auditd/syslog queries — no further pwsh execution, no new cron entries, no connections to 10.10.10.10.

---

## 🧬 Attack Chain — Kill Chain Visualization

```
┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐
│  INITIAL    │──▶│  PRIV ESC   │──▶│  EXECUTION  │──▶│  LATERAL    │──▶│  PERSIST    │
│  ACCESS     │   │             │   │             │   │  MOVEMENT   │   │             │
│  www-data   │   │  → root     │   │  pwsh       │   │  kali-01 →  │   │  cron entry │
│  T1190      │   │  T1548      │   │  T1059.001  │   │  kali-02    │   │  T1053.003  │
│             │   │             │   │             │   │  T1021.004  │   │             │
└─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘
      │                 │                 │                 │                 │
      ▼                 ▼                 ▼                 ▼                 ▼
   webshell /        sudo /          pwsh -enc         ssh to            */5 * * * *
   app exploit       SUID /          command           kali-02           malicious cmd
                     kernel                                             C2 → 10.10.10.10
```

---

## 🕒 Incident Timeline

| ⏰ Time | 🔢 Event | 📝 Description | 🎯 ATT&CK |
| :--- | :---: | :--- | :--- |
| `T+00:00` | `auditd` | `www-data` spawns unexpected shell (`/bin/bash`) | `T1190` Exploit Public-Facing App |
| `T+02:15` | `auth.log` | `sudo` invoked by `www-data` → escalated to `root` | `T1548` Abuse Elevation Control |
| `T+05:40` | `auditd` | `pwsh -EncodedCommand` executed as `root` on kali-01 | `T1059.001` PowerShell |
| `T+08:10` | `auth.log` | SSH connection from kali-01 to kali-02 as `root` | `T1021.004` SSH |
| `T+09:30` | `auditd` | Cron file modified on kali-02 (`/etc/cron.d/...`) | `T1053.003` Scheduled Task: Cron |
| `T+10:00` | `egress` | Outbound connection to `10.10.10.10` on non-standard port | `T1071` Application Layer Protocol |
| `T+10:15` | `DNS` | DNS query for suspicious domain resolving to `10.10.10.10` | `T1071.004` DNS |

**Attack narrative:** Web-account compromise → privilege escalation → PowerShell abuse as a LOLBin → SSH lateral movement → cron-based persistence → C2 beaconing to 10.10.10.10.

---

## 🔍 Detection & Investigation

### 🔎 Query 1 — Suspicious PowerShell Execution on Linux

```spl
index=linux sourcetype=auditd OR sourcetype=sysmon_linux
  process_name=pwsh OR Image="*/pwsh"
| where match(CommandLine, "(-enc|-EncodedCommand|IEX|DownloadString|Invoke-)")
| table _time, host, user, process_name, parent_process, CommandLine
```

> **💡 Finding:** `pwsh` is legitimate software on some Linux hosts — but `-EncodedCommand` from a web-account context is a high-confidence indicator. The **parent process** is the key context field: if `pwsh` is spawned by `www-data` or a web server (`apache2`, `nginx`, `php-fpm`), it's malicious.

---

### 🔎 Query 2 — www-data Privilege Escalation

```spl
index=linux sourcetype=linux_secure
  ("sudo" OR "su:")
  (user=www-data OR "www-data")
| stats count by _time, user, src, command
| where command="*root*" OR command="*ALL*"
```

> **💡 Finding:** `www-data` should never be invoking `sudo` or `su`. Any successful sudo → root transition from a web account is an **immediate Tier-0 alert**.

---

### 🔎 Query 3 — Lateral Movement (SSH)

```spl
index=linux sourcetype=linux_secure "Accepted"
| rex field=_raw "Accepted (?<auth>\S+) for (?<acct>\S+) from (?<src>\S+)"
| stats count by src, acct, auth
| where acct="root" OR acct="www-data"
```

> **💡 Finding:** SSH authentication as `root` from another internal host (`kali-01` → `kali-02`) is lateral movement. Even legitimate admins should use their own accounts + sudo — direct root SSH is a red flag.

---

### 🔎 Query 4 — Cron Persistence

```spl
index=linux sourcetype=auditd
  (file_path="/etc/cron*" OR file_path="/var/spool/cron*")
  (event_type="CREATE" OR event_type="MODIFIED" OR event_type="WRITE")
| table _time, host, user, file_path, key
```

> **💡 Finding:** Any modification to `/etc/cron.d/`, `/etc/crontab`, `/var/spool/cron/` by `root` after a privilege-escalation event is **persistence**. The `key` field (auditd rule tag) should be `cron_modification` — if it's not, that's a detection gap to close.

---

### 🔎 Query 5 — C2 Communication

```spl
index=network sourcetype=firewall OR sourcetype=netflow
  dest_ip=10.10.10.10
| stats count, sum(bytes_out) AS bytes by src_ip, dest_ip, dest_port
```

> **💡 Finding:** Sustained outbound traffic to `10.10.10.10` on non-standard ports = C2 beaconing. The **repeating interval** (e.g., every 60 seconds) is the signature — consistent timing is a hallmark of automated C2, not legitimate traffic.

---

## 🛡️ Containment & Eradication

<table>
<tr>
<th>✅ Containment Action</th>
<th>🔧 Method</th>
<th>📊 Result</th>
</tr>
<tr>
<td>Isolate kali-01 and kali-02</td>
<td>Network isolation / quarantine VLAN</td>
<td>✅ Lateral movement stopped</td>
</tr>
<tr>
<td>Block 10.10.10.10</td>
<td>Egress firewall + DNS sinkhole</td>
<td>✅ C2 channel severed</td>
</tr>
<tr>
<td>Remove malicious cron entry</td>
<td><code>crontab -e</code> / <code>rm /etc/cron.d/&lt;file&gt;</code> + review all crontabs</td>
<td>✅ Persistence removed</td>
</tr>
<tr>
<td>Reset root & www-data credentials</td>
<td><code>passwd</code> + audit all accounts for unauthorized changes</td>
<td>✅ Attacker sessions invalidated</td>
</tr>
</table>

### ✅ Eradication Verification

```spl
index=linux sourcetype=auditd process_name=pwsh      # Result: 0 new events
index=linux sourcetype=auditd file_path="/etc/cron*" # Result: 0 modifications
index=network sourcetype=firewall dest_ip=10.10.10.10 # Result: 0 connections
```

> 🟢 **Eradication confirmed** — zero further PowerShell execution, zero cron modifications, and zero traffic to the C2 destination.

---

## 🧠 Detection Engineering — Sigma Rule

```yaml
title: Linux PowerShell Abuse + Cron Persistence Chain
id: gs-dsou-lab02-2026
status: experimental
description: >
  Detects a Linux attack chain: PowerShell (pwsh) execution from a web-account
  context, privilege escalation to root, lateral movement via SSH, and cron-based
  persistence. Correlates multiple log sources (auditd, syslog, firewall) to
  catch automated intrusion sequences.
author: Gourav Kumar
date: 2026-12-18
tags:
  - attack.initial_access       # T1190 Exploit Public-Facing App
  - attack.privilege_escalation # T1548 Abuse Elevation Control
  - attack.execution            # T1059.001 PowerShell
  - attack.lateral_movement     # T1021.004 SSH
  - attack.persistence          # T1053.003 Scheduled Task: Cron
  - attack.command_and_control  # T1071 Application Layer Protocol
logsource:
  product: linux
  category: process_creation
detection:
  pwsh_execution:
    Image|endswith: '/pwsh'
    CommandLine|contains:
      - '-EncodedCommand'
      - '-enc'
      - 'IEX'
      - 'DownloadString'
      - 'Invoke-'
  web_parent:
    ParentImage|endswith:
      - '/apache2'
      - '/nginx'
      - '/php-fpm'
      - '/httpd'
  cron_modification:
    FilePath|startswith:
      - '/etc/cron'
      - '/var/spool/cron'
  timeframe: 30m
  condition: pwsh_execution and cron_modification
falsepositives:
  - Legitimate automation using pwsh on Linux (verify parent process and signed scripts)
  - Authorized cron modifications by IT (verify change ticket)
level: critical
```

**📁 Full rule file:** [`detections/sigma-linux-pwsh-cron.yml`](./detections/sigma-linux-pwsh-cron.yml)

---

## 🧭 Containment Decision Analysis

Two actions from the lab options were **incorrect**. Here's why:

<table>
<tr>
<th>❌ Distractor Action</th>
<th>💡 Why It's Wrong</th>
</tr>
<tr>
<td><code>Uninstall PowerShell from every Linux host</code></td>
<td>PowerShell (pwsh) is legitimate software used for automation in many environments. A mass uninstall causes business disruption and doesn't address the root cause — the attacker's access. Correct response: investigate why pwsh was executed, by whom, and from what parent process.</td>
</tr>
<tr>
<td><code>Disable auditd to reduce log noise</code></td>
<td>Never disable security logging. auditd is your only forensic record on Linux — disabling it destroys evidence and blinds you to ongoing attacker activity. Reduce noise by tuning rules, not by turning off the source.</td>
</tr>
</table>

**The principle:** Containment actions must be **proportional, targeted, and reversible**. Mass remediation (fleet-wide uninstall) and defensive-regression (disable logging) are signs of a panic response, not disciplined incident management.

---

## 🏆 Key Takeaways

<table>
<tr>
<td width="33%">

**🐧 PowerShell on Linux Is a LOLBin**

`pwsh` is legitimate software being abused. The detection signal isn't the binary — it's the **context**: parent process, command line, and user account.

</td>
<td width="33%">

**⏰ Cron Is Persistence**

Any cron modification by `root` after a privilege-escalation event is persistence. Auditd file watches on `/etc/cron*` are mandatory, not optional.

</td>
<td width="33%">

**🔌 C2 Timing Is the Signal**

A single outbound connection to an external IP is noise. **Repeated, evenly-spaced connections** to the same destination are C2. Look at intervals, not just volume.

</td>
</tr>
</table>

---

<div align="center">

### 📊 Lab Metrics

| 🎯 Techniques Mapped | 🔍 Queries Written | 🛡️ Containment Actions | ❌ Distractors Rejected |
| :---: | :---: | :---: | :---: |
| **6** | **5** | **4** | **2** |

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic; no real systems were targeted.*
*Queries and Sigma rules are original work.*

**🔗 [Queries](./queries/splunk-queries.md) · [Sigma Rule](./detections/sigma-linux-pwsh-cron.yml) · [Back to Portfolio](../../../README.md)**

</div>
