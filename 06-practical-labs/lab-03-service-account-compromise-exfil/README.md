<div align="center">

# 🔐 LAB 03 — SERVICE ACCOUNT COMPROMISE → CREDENTIAL ACCESS → EXFILTRATION

### svc-backup Brute Force → Valid Account Abuse → /etc/shadow Read → curl Exfil

[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-FF6600?style=for-the-badge&logo=mitre&logoColor=white)](https://attack.mitre.org/)
[![Linux](https://img.shields.io/badge/OS-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://www.kernel.org/)
[![auditd](https://img.shields.io/badge/Logging-auditd-1F6FEB?style=for-the-badge&logoColor=white)]()
[![Status](https://img.shields.io/badge/Status-Contained%20%26%20Eradicated-2EA043?style=for-the-badge&logoColor=white)]()

**Analyst:** Gourav Kumar · **Programme:** GraySentinel DSOU — Blue Team Training
**Date:** 20 December 2026 · **Environment:** Linux host · auditd + auth.log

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

**⏱️ Time to Exfil**
`< 7 minutes`

</td>
<td width="50%">

**🖥️ Affected Asset**
`Linux host — service account abuse`

**👤 Compromised Account**
`svc-backup` (service account)

**🌐 Attack Vector**
`SSH brute force → interactive shell → curl exfil`

</td>
</tr>
</table>

---

## 📋 Executive Summary

> An SSH brute-force attack against the **`svc-backup`** service account succeeded — a critical detection failure in itself, because a **service account should never be usable for interactive login**. With the compromised account, the attacker read **`/etc/shadow`** (credential material for every local account on the host), then used **`curl`** to exfiltrate data to an external third-party destination.
>
> **Containment:** svc-backup disabled → password reset and shared credentials rotated → host isolated for forensics → full session activity reviewed in `auth.log` and `auditd` → all other service accounts audited for the same exposure.
> **Eradication:** verified via SIEM — no further svc-backup logins, no further `/etc/shadow` reads, no further outbound connections from the host.

---

## 🧬 Attack Chain — Kill Chain Visualization

```
┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐
│  BRUTE      │──▶│  VALID      │──▶│  CREDENTIAL │──▶│  EXFIL      │
│  FORCE      │   │  ACCOUNT    │   │  ACCESS     │   │  TRATION    │
│  T1110.001  │   │  T1078      │   │  T1003.008  │   │  T1041      │
│             │   │             │   │             │   │             │
└─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘
     │                 │                 │                 │
     ▼                 ▼                 ▼                 ▼
  15 failed         Accepted          /etc/shadow        curl POST
  SSH passwords     password for      opened + read      to external
  for svc-backup    svc-backup        by svc-backup      third-party host
```

---

## 🕒 Incident Timeline

| ⏰ Time | 🔢 Source | 📝 Description | 🎯 ATT&CK |
| :--- | :---: | :--- | :--- |
| `10:02:11` | `auth.log` | 15 failed SSH passwords for `svc-backup` from `10.10.20.5` | `T1110.001` Password Guessing |
| `10:05:42` | `auth.log` | `Accepted password for svc-backup from 10.10.20.5` | `T1078` Valid Accounts |
| `10:06:18` | `auditd` | `svc-backup` opened `/etc/shadow` — `READ` | `T1003.008` /etc/passwd and /etc/shadow |
| `10:08:33` | `auditd` | `curl` executed by `svc-backup` — outbound HTTPS | `T1041` Exfiltration Over C2 Channel |
| `10:09:01` | `firewall` | Outbound `POST` to external host — ~14 MB | `T1041` Exfiltration Over C2 Channel |

**Attack narrative:** Brute force → valid account → credential access → exfiltration. The most important detection is not the brute force — it's the **login succeeding**. A service account that authenticates interactively is a service account that has been compromised.

---

## 🔍 Detection & Investigation

### 🔎 Query 1 — Failed SSH Passwords (Brute Force)

```spl
index=linux sourcetype=linux_secure "Failed password"
| rex field=_raw "Failed password for (?:invalid user )?(?<acct>\S+) from (?<src>\S+)"
| stats count by acct, src
| where count > 5
| sort -count
```

> **💡 Finding:** 15 failed password attempts for `svc-backup` from a single source IP in ~4 minutes — a classic brute-force burst. Baseline your service-account failure rates: **any** failed logon for a service account is suspicious, because legitimate service accounts authenticate with keys, not passwords.

---

### 🔎 Query 2 — Service Account Interactive Login (The Real Signal)

```spl
index=linux sourcetype=linux_secure "Accepted"
| rex field=_raw "Accepted (?<auth>\S+) for (?<acct>\S+) from (?<src>\S+)"
| where match(acct, "^svc[-_]")
| table _time, host, acct, src, auth
```

> **💡 Finding:** `Accepted password for svc-backup from 10.10.20.5`. This is the **single highest-fidelity detection in the entire incident**. Service accounts should authenticate via SSH keys or be denied interactive shells (`/sbin/nologin`) — a **successful password login to a service account is a compromise** until proven otherwise.

---

### 🔎 Query 3 — /etc/shadow Access

```spl
index=linux sourcetype=auditd
  (file_path="/etc/shadow" OR file_path="/etc/passwd")
  (event_type="OPEN" OR event_type="READ" OR event_type="ACCESS")
| table _time, host, user, file_path, key, syscall
| where match(user, "^svc[-_]") OR user="root"
```

> **💡 Finding:** `svc-backup` opened `/etc/shadow`. **`/etc/shadow` contains password hashes for every account on the host.** Any service account reading it is a credential-dumping event — treat as Tier-0.

---

### 🔎 Query 4 — curl Exfiltration

```spl
index=linux sourcetype=auditd OR sourcetype=sysmon_linux
  (Image="*/curl" OR process_name="curl")
| table _time, host, user, CommandLine, dest
| where match(CommandLine, "(POST|PUT|-d |--data|--upload-file|-F |-T )")
```

> **💡 Finding:** `curl` executed by `svc-backup` with data-upload flags (`-d`, `--data`, `--upload-file`, `-T`). Service accounts running `curl` with upload parameters is exfiltration until proven otherwise.

---

### 🔎 Query 5 — Outbound Traffic Correlation

```spl
index=network sourcetype=firewall OR sourcetype=netflow
| where src_ip="<compromised_host_ip>"
| stats count, sum(bytes_out) AS bytes_out by dest_ip, dest_port
| sort -bytes_out
```

> **💡 Finding:** Outbound HTTPS `POST` of ~14 MB to an external host immediately after the `/etc/shadow` read. The **size and timing** confirm the exfiltration — the payload was credentials material.

---

## 🛡️ Containment & Eradication

<table>
<tr>
<th>✅ Containment Action</th>
<th>🔧 Method</th>
<th>📊 Result</th>
</tr>
<tr>
<td>Disable svc-backup account</td>
<td><code>usermod -L svc-backup</code> / lock account</td>
<td>✅ Attacker cannot authenticate</td>
</tr>
<tr>
<td>Reset password & rotate shared credentials</td>
<td><code>passwd svc-backup</code> + rotate secrets shared with svc-backup</td>
<td>✅ Stolen creds invalidated</td>
</tr>
<tr>
<td>Isolate host for forensics</td>
<td>Network quarantine / VLAN isolation</td>
<td>✅ Attacker cannot move or exfil further</td>
</tr>
<tr>
<td>Review full session activity</td>
<td><code>auth.log</code> + <code>auditd</code> session reconstruction</td>
<td>✅ Full attacker command history captured</td>
</tr>
<tr>
<td>Audit other service accounts</td>
<td>Check for interactive shells, weak passwords, password-based auth</td>
<td>✅ Similar exposure identified and closed</td>
</tr>
</table>

### ✅ Eradication Verification

```spl
index=linux sourcetype=linux_secure "svc-backup"    # Result: 0 new logins
index=linux sourcetype=auditd file_path="/etc/shadow" # Result: 0 new reads
index=network sourcetype=firewall src_ip="<host_ip>"  # Result: 0 outbound to attacker dest
```

> 🟢 **Eradication confirmed** — zero further svc-backup logins, zero further `/etc/shadow` reads, and zero outbound connections to the exfiltration destination.

---

## 🧠 Detection Engineering — Sigma Rule

```yaml
title: Service Account Interactive Login → /etc/shadow Access → curl Exfil Chain
id: gs-dsou-lab03-2026
status: experimental
description: >
  Detects a Linux service-account compromise chain: successful interactive
  login with a service account (should never happen), followed by /etc/shadow
  credential access, followed by curl-based outbound exfiltration. Correlates
  auth.log, auditd, and process-creation telemetry across a 30-minute window.
author: Gourav Kumar
date: 2026-12-20
tags:
  - attack.credential_access   # T1110.001 Password Guessing
  - attack.initial_access      # T1078 Valid Accounts
  - attack.credential_access   # T1003.008 /etc/passwd and /etc/shadow
  - attack.exfiltration        # T1041 Exfiltration Over C2 Channel
logsource:
  product: linux
  category: process_creation
detection:
  svc_login:
    type: 'sshd'
    msg|contains: 'Accepted'
    account|startswith: 'svc-'
  shadow_read:
    FilePath|contains: '/etc/shadow'
    event_type: 'READ'
  curl_exfil:
    Image|endswith: '/curl'
    CommandLine|contains:
      - '-d '
      - '--data'
      - '--upload-file'
      - '-T '
      - '--form'
  timeframe: 30m
  condition: svc_login and shadow_read and curl_exfil
falsepositives:
  - Legitimate service account authentication via SSH keys (verify auth method)
  - Authorised backup scripts reading /etc/shadow (verify change ticket and service account)
  - Legitimate curl usage by automation (verify destination and change ticket)
level: critical
```

**📁 Full rule file:** [`detections/sigma-svc-account-shadow-exfil.yml`](./detections/sigma-svc-account-shadow-exfil.yml)

---

## 🧭 Containment Decision Analysis

Two actions from the lab options were **incorrect**. Here's why:

<table>
<tr>
<th>❌ Distractor Action</th>
<th>💡 Why It's Wrong</th>
</tr>
<tr>
<td><code>Delete /var/log/auth.log to reduce alert noise</code></td>
<td><strong>Never delete logs during an active incident.</strong> auth.log is your primary evidence source — it records the brute force, the successful login, and the attacker's session. Deleting it destroys evidence, hampers forensics, and may violate regulatory retention requirements. Reduce noise by tuning rules, not by deleting logs.</td>
</tr>
<tr>
<td><code>Disable auditd to save disk space</code></td>
<td><strong>Never disable security logging.</strong> auditd is the forensic record of every file access, every process spawn, and every credential read. Disabling it blinds you to the attacker's next move and makes eradication verification impossible. Disk space is solved by rotating logs, not by silencing the source.</td>
</tr>
</table>

**The principle:** Containment actions must be **proportional, targeted, and reversible** — and they must never compromise evidence. Deleting logs or disabling auditd destroys the record of what the attacker did.

---

## 🏆 Key Takeaways

<table>
<tr>
<td width="33%">

**🚪 Service Accounts Don't Log In**

A service account authenticating interactively is a compromise. Enforce `nologin` shells, key-only authentication, and tight source-IP allowlists for service accounts. A successful password login to a service account is the **single highest-fidelity detection** in this incident.

</td>
<td width="33%">

**🔐 /etc/shadow Is a Smoke Alarm**

A single read of `/etc/shadow` means every hash on the host is now in attacker hands. Treat any non-root read as Tier-0. Auditd file watches on `/etc/shadow` and `/etc/passwd` are mandatory — without them, you have no signal.

</td>
<td width="33%">

**📡 Service Accounts Don't curl**

`curl` with upload flags from a service account is exfiltration until proven otherwise. Correlate the timing with the credential read — an outbound upload within minutes of `/etc/shadow` access is a smoking gun, not a coincidence.

</td>
</tr>
</table>

---

<div align="center">

### 📊 Lab Metrics

| 🎯 Techniques Mapped | 🔍 Queries Written | 🛡️ Containment Actions | ❌ Distractors Rejected |
| :---: | :---: | :---: | :---: |
| **4** | **5** | **5** | **2** |

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic; no real systems were targeted.*
*Queries and Sigma rules are original work.*

**🔗 [Queries](./queries/splunk-queries.md) · [Sigma Rule](./detections/sigma-svc-account-shadow-exfil.yml) · [Containment Analysis](./containment-analysis.md) · [Back to Portfolio](../../../README.md)**

</div>
