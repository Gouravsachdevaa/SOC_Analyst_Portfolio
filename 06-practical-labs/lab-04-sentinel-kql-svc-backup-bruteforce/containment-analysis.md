# Containment Decision Analysis — Lab 04

**Analyst:** Gourav Kumar
**Date:** 22 December 2026

---

## Purpose

This document explains why certain containment actions were selected and others rejected. In this lab, both distractors are the same principle — evidence destruction and detection blindness — applied to Microsoft Sentinel's SecurityEvent table and analytics rule.

---

## ✅ Actions Selected

| # | Action | Reasoning |
| :--- | :--- | :--- |
| 1 | Disable svc_backup account | Immediate, reversible, proportionate. Stops re-authentication without touching other accounts. |
| 2 | Reset password & revoke sessions | Stolen password + live RDP session remain valid until revoked. Both must be invalidated. |
| 3 | Block 10.0.0.5 at firewall / IPS | The source IP is known-malicious. Blocking at the perimeter prevents replay from the same source. |
| 4 | Isolate WIN-SRV01 for forensics | The attacker ran encoded PowerShell + domain enumeration. Lateral movement was imminent. Isolation prevents it while evidence is preserved. |
| 5 | Audit all 4688 events from svc_backup | Reconstruct exactly what the attacker ran. Required for incident report and eradication verification. |

---

## ❌ Actions Rejected

### 1. Delete SecurityEvent logs to reduce noise

**Why it was rejected:**
- **Evidence destruction**: SecurityEvent is the forensic record — the 4625 failures, the 4624 success, and the 4688 process events. Deleting it destroys the investigation, and potentially violates regulatory log retention requirements (CERT-In 180-day mandate, ISO 27001 A.12.4.1, RBI audit trail rules).
- **Noise reduction is a tuning problem**: If SecurityEvent is noisy, the fix is better analytics rules and alert thresholds — not deleting the data.
- **Incident response principle**: preserve evidence first, always.
- **Correct action**: retain the log, tune the analytics rule threshold, and build a detection rule specifically for the brute-force-success correlation.

### 2. Disable the Sentinel analytics rule

**Why it was rejected:**
- **The rule fired correctly**: the alert is a true positive. Disabling it says "the detection is wrong" — when in fact the detection is working exactly as intended.
- **Creates a detection blind spot**: the same attack pattern replayed tomorrow would now generate zero alerts.
- **Tells the attacker to come back**: if the attacker attempts the same brute force again, they now succeed with zero detection.
- **Correct action**: keep the rule enabled. If the rule is noisy, tune its threshold, add exceptions for known-good accounts, or refine its scope — never disable it.
- **Advanced option**: after investigation, add a **related analytics rule** that specifically correlates 4625→4624 on service accounts (which this lab's Sigma rule formalizes). This improves coverage instead of reducing it.

---

## The Principle

> **Containment actions must be proportional, targeted, and reversible — and must never compromise evidence or detection.**
>
> - **Proportional** — disable svc_backup, don't lock all service accounts.
> - **Targeted** — isolate WIN-SRV01, not the segment.
> - **Reversible** — account lock and password reset can be reversed; deleted logs cannot.
> - **Evidence-preserving** — the forensic record survives containment.
> - **Detection-preserving** — the rule that caught the incident stays enabled.
>
> Deleting logs or disabling the rule that fired is the incident-response equivalent of shooting the smoke detector because it went off.

---

## Priority Sequence — What to Do First

In a brute-force-success + encoded-PowerShell incident, timing matters. The order above is intentional:

1. **Disable the account** (30 seconds) — highest impact, stops re-auth immediately.
2. **Reset password + revoke sessions** (2 minutes) — invalidates existing sessions the attacker is still holding.
3. **Block source IP** (30 seconds) — stops replay from same source.
4. **Isolate the host** (1 minute) — prevents lateral movement the attacker was preparing for (net user /domain).
5. **Audit 4688 events** (5–15 minutes) — full post-login reconstruction for the report.

**Then** move to eradication: verify no re-auth, no new processes, no new persistence.

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic.*
