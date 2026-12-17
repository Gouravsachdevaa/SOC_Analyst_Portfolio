# Containment Decision Analysis — Lab 03

**Analyst:** Gourav Kumar
**Date:** 20 December 2026

---

## Purpose

This document explains why certain containment actions were selected and others were rejected. The service-account + credential-access scenario has the highest urgency of the three labs — every minute counts once `/etc/shadow` has been read.

---

## ✅ Actions Selected

| # | Action | Reasoning |
| :--- | :--- | :--- |
| 1 | Disable svc-backup account | Stops the attacker from continuing to use stolen credentials. Immediate, reversible (account can be unlocked if needed), and proportionate. |
| 2 | Reset svc-backup password & rotate shared credentials | Stolen password remains valid until reset. If the credential was reused across systems (common in service accounts), rotate everywhere it was reused. |
| 3 | Isolate host for forensics | The attacker read `/etc/shadow` — every hash on the host is compromised. Isolation prevents further exfiltration and lateral movement while evidence is preserved. |
| 4 | Review full session from auth.log and auditd | Reconstruct every command the attacker executed. This is required for both the incident report and the eradication verification. |
| 5 | Audit other service accounts | svc-backup was compromised because of weak auth. Other service accounts likely have the same exposure — audit for interactive shells, weak passwords, and password-based auth. |

---

## ❌ Actions Rejected

### 1. Delete /var/log/auth.log to reduce alert noise

**Why it was rejected:**
- **Evidence destruction**: auth.log is the primary record of the brute force, the successful login, and the attacker's session. Deleting it destroys the investigation — and it may constitute evidence tampering under regulatory frameworks (CERT-In, DPDP, ISO 27001 audit trails).
- **Noise reduction is a tuning problem**: if auth.log is noisy, the fix is better rules and filters — not deleting the log.
- **Incident response principle**: preserve evidence first, always. "Don't reboot, don't delete" applies to logs as much as memory.
- **Correct action**: retain auth.log, correlate with auditd, and build detection rules around the specific signal (service account interactive login).

### 2. Disable auditd to save disk space

**Why it was rejected:**
- **Blinding yourself mid-incident**: auditd is the forensic record of every file access, process spawn, and credential read. Disabling it removes your ability to verify eradication.
- **The attacker is still active**: after `/etc/shadow` access and exfiltration, the attacker may still be on the host or returning. Disabling auditd hides their next move.
- **Disk space is solved by rotation**: logrotate, compression, and remote shipping are the right answers — never silencing the audit trail.
- **Correct action**: increase auditd retention, ship logs to a SIEM, and keep auditd running.

---

## The Principle

> **Containment actions must be proportional, targeted, and reversible — and they must never compromise evidence.**
>
> - **Proportional** — disable svc-backup, don't touch other service accounts until audited.
> - **Targeted** — isolate the affected host, not the segment.
> - **Reversible** — locking an account can be reversed; deleting logs cannot.
> - **Evidence-preserving** — the forensic record survives containment.
>
> Deleting logs or disabling auditd during an active incident is the incident-response equivalent of burning the crime scene.

---

## Credential Exposure — Additional Notes

The moment `/etc/shadow` was read, **every password hash on the host became attacker-accessible**. That means:

- **All local accounts on that host are potentially compromised** — not just svc-backup.
- **If the host runs shared services** (database, app server, backup target), credentials used by those services may also be exposed.
- **Recommended follow-up**: audit all accounts on the host, force password resets on any account that shares authentication material with svc-backup, and review logs from the last 30 days for other suspicious activity on the same host.

This is why **host isolation is not optional** — the blast radius is the entire host, not just one account.

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic.*
