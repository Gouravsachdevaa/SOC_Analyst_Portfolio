# Containment Decision Analysis — Lab 06

**Analyst:** Gourav Kumar
**Date:** 26 December 2026

---

## Purpose

This document explains why certain containment actions were selected and others rejected. In this lab, both distractors are the same principle — service preservation and detection preservation. Uninstalling a service or disabling the audit subsystem for one incident causes far more damage than the incident itself.

---

## ✅ Actions Selected

| # | Action | Reasoning |
| :--- | :--- | :--- |
| 1 | Delete /etc/cron.d/syscheck | Remove the persistence mechanism — but only after it has been photographed / hashed as evidence. The cron file is what re-triggers the attacker's script; deleting it stops the repeating execution. |
| 2 | Delete /tmp/.cache_sync.sh + /tmp/c2_beacon.log | Remove the payload and any beacon logs. Again, preserve a forensic copy first. The script is the C2 beacon; the beacon log is proof the C2 channel is working. |
| 3 | Block 10.10.10.10 at egress | Block the C2 destination at the perimeter. Even if the attacker re-infects, the beacon cannot reach its handler. |
| 4 | Isolate linux-srv01 | The attacker had root. Isolation prevents lateral movement while forensics are completed. |
| 5 | Review root shell history + auth.log | Reconstruct the attacker's full session: how they logged in, what they typed, whether they touched anything else. Required for the incident report and for verifying scope. |

---

## ❌ Actions Rejected

### 1. Uninstall cron from the server

**Why it was rejected:**
- **Cron is not the problem — the attacker's abuse of cron is the problem.** Cron runs backups, log rotation, monitoring agents, certificate renewals, package updates. Removing cron breaks all of this.
- **Proportionality matters.** One malicious cron file (out of hundreds of legitimate ones) does not justify destroying the scheduling subsystem.
- **The attacker would just re-use systemd timers or `at` jobs.** Removing one service doesn't close the avenue — it just forces the attacker to pick a different one.
- **Correct action**: delete the specific malicious cron file, audit all other cron files for similar patterns (script paths in `/tmp/`, dot-prefixed filenames, unattributed changes), and lock down access to `/etc/cron.d/` and `/etc/crontab` via file permissions.
- **Detection improvement**: this lab's Sigma rule catches the *pattern* — malicious cron file + /tmp script + curl C2 — regardless of which schedule the attacker uses next time.

### 2. Disable auditd to reduce log noise

**Why it was rejected:**
- **auditd is the entire forensic record.** This entire lab's evidence — the `cron_modify` file watch, the `exec_tmp` execve, the `aureport --tty` output — comes from auditd. Disabling it deletes the investigation.
- **Blinding yourself mid-incident.** The attacker's persistence mechanism depends on repeating every 5 minutes. With auditd off, you'd never see the next firing.
- **Regulatory concern**: CERT-In's 180-day log retention mandate, ISO 27001 A.12.4.1 (event logging), and RBI's audit trail requirements all depend on auditd being on.
- **"Reduce noise" is a tuning problem, not a disabling problem.** The right approach is to tune auditd rules — add exclusions for high-noise-but-legitimate software (e.g., `-F exe=/usr/sbin/anacron -k cron_modify` or drop events from known package management).
- **Correct action**: keep auditd running, tune the rules, add the `cron_modify` and `exec_tmp` rules to your baseline if not already present.

---

## The Principle

> **Containment actions must be proportional, targeted, and reversible — and must preserve evidence and detection.**
>
> - **Proportional** — delete the malicious cron file, don't uninstall cron.
> - **Targeted** — isolate the host, not the segment.
> - **Reversible** — removing a file can be undone (forensic copy); uninstalling a service cannot.
> - **Evidence-preserving** — the audit record of every action survives containment.
> - **Detection-preserving** — auditd stays on; the rules that caught this stay enabled.

---

## Priority Sequence — What to Do First

| Priority | Action | Time |
| :---: | :--- | :---: |
| 1 | Preserve forensic copy: `/etc/cron.d/syscheck`, `/tmp/.cache_sync.sh`, `/tmp/c2_beacon.log`, `/var/log/auth.log` | 2 min |
| 2 | Delete `/etc/cron.d/syscheck` | 30 sec |
| 3 | Block `10.10.10.10` at egress firewall + DNS sinkhole | 30 sec |
| 4 | Isolate `linux-srv01` | 1 min |
| 5 | Delete `/tmp/.cache_sync.sh` + `/tmp/c2_beacon.log` | 30 sec |
| 6 | Review `/var/log/auth.log` for the SSH session | 5-15 min |
| 7 | Review `/root/.bash_history` (if not tampered) | 2 min |
| 8 | Audit all other cron files for similar patterns | 15-30 min |

**Sequence rationale:**
- **Preserve first, then delete.** You can't preserve a deleted file.
- **Block C2 before isolation** — isolation alone keeps the beacon alive; firewall block kills it.
- **Auth.log review** — this is where you find the SSH session origin (IP, key, method).
- **Audit all crons** — one malicious file means the attacker had root access, and likely other persistence mechanisms exist.

---

## What the Attacker Had

The TTY report showed `auid=0` — **root user**. That means the attacker either:

1. **SSH'd in directly as root** (root login was enabled in `sshd_config` — a configuration risk), OR
2. **Escalated to root via sudo/su** (either from another compromised account or with root credentials), OR
3. **Had physical console access** (unlikely for a remote attack, but should be verified against physical access logs).

**Follow-up investigation:**
- Check `/var/log/auth.log` for the initial SSH source IP and authentication method (`password` vs `publickey`)
- Check `/etc/ssh/sshd_config` for `PermitRootLogin` (should be `no` or `prohibit-password`)
- Check if root password was recently changed (could indicate credential theft)
- Look for the same source IP elsewhere in the environment (other hosts compromised)

**Key point:** this is not a "cron was hacked" incident. **This is a "root was compromised" incident** — cron was just the persistence mechanism. Root access on any Linux server is a **Critical** severity event, regardless of what was done with it.

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic.*
