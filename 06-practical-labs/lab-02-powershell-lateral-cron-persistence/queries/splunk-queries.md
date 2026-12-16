# Splunk Queries — Lab 02

**Analyst:** Gourav Kumar
**Lab:** 02 — Linux PowerShell Lateral Movement & Cron Persistence
**Date:** 18 December 2026

---

## Query 1 — Suspicious PowerShell Execution on Linux

```spl
index=linux sourcetype=auditd OR sourcetype=sysmon_linux
  process_name=pwsh OR Image="*/pwsh"
| where match(CommandLine, "(-enc|-EncodedCommand|IEX|DownloadString|Invoke-)")
| table _time, host, user, process_name, parent_process, CommandLine
```

**Purpose:** Detect PowerShell (pwsh) execution on Linux with suspicious command-line indicators.

**Expected result:** `pwsh -EncodedCommand ...` executed as `root` on kali-01, spawned by a web-server process (`apache2`, `nginx`, `php-fpm`).

---

## Query 2 — www-data Privilege Escalation

```spl
index=linux sourcetype=linux_secure
  ("sudo" OR "su:")
  (user=www-data OR "www-data")
| stats count by _time, user, src, command
| where command="*root*" OR command="*ALL*"
```

**Purpose:** Identify sudo/su invocations by the www-data service account.

**Expected result:** `www-data` invoking sudo → root escalation on kali-01.

---

## Query 3 — Lateral Movement (SSH)

```spl
index=linux sourcetype=linux_secure "Accepted"
| rex field=_raw "Accepted (?<auth>\S+) for (?<acct>\S+) from (?<src>\S+)"
| stats count by src, acct, auth
| where acct="root" OR acct="www-data"
```

**Purpose:** Detect SSH authentication as privileged accounts from internal hosts.

**Expected result:** SSH `Accepted` for `root` from kali-01 to kali-02.

---

## Query 4 — Cron Persistence

```spl
index=linux sourcetype=auditd
  (file_path="/etc/cron*" OR file_path="/var/spool/cron*")
  (event_type="CREATE" OR event_type="MODIFIED" OR event_type="WRITE")
| table _time, host, user, file_path, key
```

**Purpose:** Detect modifications to cron files — a standard persistence mechanism on Linux.

**Expected result:** Cron file modified on kali-02 by `root` shortly after lateral movement.

---

## Query 5 — C2 Communication

```spl
index=network sourcetype=firewall OR sourcetype=netflow
  dest_ip=10.10.10.10
| stats count, sum(bytes_out) AS bytes by src_ip, dest_ip, dest_port
```

**Purpose:** Identify outbound connections to the suspected C2 destination.

**Expected result:** Sustained, repeating connections from kali-01/kali-02 to `10.10.10.10` on a non-standard port.

---

## Query 6 — Eradication Verification

```spl
index=linux sourcetype=auditd process_name=pwsh
index=linux sourcetype=auditd file_path="/etc/cron*"
index=network sourcetype=firewall dest_ip=10.10.10.10
```

**Purpose:** Confirm no further malicious activity after containment.

**Expected result:** Zero events for each — eradication verified.

---

## Production Notes

- `www-data` should never invoke `sudo`/`su` — any occurrence is a Tier-0 indicator. Baseline your service accounts.
- For `pwsh` on Linux, the **parent process** is the strongest signal. A web server spawning `pwsh -EncodedCommand` is malicious; a CI/CD runner spawning `pwsh -File script.ps1` may be legitimate.
- Auditd file watches on `/etc/cron*` are mandatory. If you don't have them, you have a detection gap — close it.
- C2 detection is about **intervals**, not volume. Look for repeated connections with consistent timing (every 60s, every 5 min).
