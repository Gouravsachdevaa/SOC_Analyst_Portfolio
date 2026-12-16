# Containment Decision Analysis — Lab 02

**Analyst:** Gourav Kumar
**Date:** 18 December 2026

---

## Purpose

This document explains why certain containment actions were selected and others were rejected. Choosing the right containment action is as important as investigating the alert — a wrong action can break production, destroy evidence, or leave the attacker inside.

---

## ✅ Actions Selected

| # | Action | Reasoning |
| :--- | :--- | :--- |
| 1 | Isolate kali-01 and kali-02 from the network | Stops lateral movement immediately. Both hosts are compromised; both must be isolated. |
| 2 | Block 10.10.10.10 at egress firewall + DNS sinkhole | Severs the C2 channel. The sinkhole catches hosts that try to resolve the C2 domain even after IP blocks. |
| 3 | Remove malicious cron entry from kali-02 and review crontab | Cron is persistence. Remove it, but also review every crontab to ensure no second entry exists. |
| 4 | Reset credentials for root and www-data; audit other accounts | Stolen credentials remain valid even after containment — reset them and audit for other compromised accounts. |

---

## ❌ Actions Rejected

### 1. Uninstall PowerShell from every Linux host in the fleet

**Why it was rejected:**
- **Proportionality**: `pwsh` is legitimate software used for automation in many environments. A fleet-wide uninstall causes business disruption.
- **Root cause**: The attacker's *access* is the problem, not the binary. Removing `pwsh` doesn't stop the attacker from using `bash`, `python`, or `curl` next time.
- **Correct action**: Investigate **why** pwsh was executed, by whom, and from what parent process. Add detection for suspicious pwsh invocation (which this lab does in the Sigma rule).

### 2. Disable auditd to reduce log noise

**Why it was rejected:**
- **Never disable security logging.** Auditd is your primary forensic source on Linux — disabling it destroys evidence and blinds you to continuing attacker activity.
- **Noise reduction is a tuning problem, not a disabling problem.** Tune rules to filter false positives; never turn off the source.
- **Correct action**: Add better auditd rules (e.g., file watches on `/etc/cron*`, `pwsh` execve logging), then tune thresholds.

---

## The Principle

> **Containment actions must be proportional, targeted, and reversible.**
>
> - **Proportional** — don't break legitimate business to stop one attacker.
> - **Targeted** — disable the specific account/persistence, not entire tool categories.
> - **Reversible** — don't do permanent damage that makes recovery harder.
>
> Mass remediation (fleet-wide uninstall) and defensive regression (disable logging) are signs of a panic response, not disciplined incident management.

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic.*
