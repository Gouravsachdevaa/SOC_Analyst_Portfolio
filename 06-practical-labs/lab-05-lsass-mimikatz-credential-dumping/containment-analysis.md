# Containment Decision Analysis — Lab 05

**Analyst:** Gourav Kumar
**Date:** 24 December 2026

---

## Purpose

This document explains why certain containment actions were selected and others rejected. In this lab, the two distractors are the same principle applied to log preservation and detection integrity — the same distractors from Lab 04, dressed differently.

---

## ✅ Actions Selected

| # | Action | Reasoning |
| :--- | :--- | :--- |
| 1 | Disable svc_backup + reset password | Immediate, reversible, proportionate. Stops re-authentication with the compromised account. |
| 2 | Isolate WIN-SRV01 | The attacker has LSASS material — every credential the host ever saw. Isolation prevents lateral movement while forensics are gathered. |
| 3 | Preserve forensic copy, then delete dump | The dump file is evidence — copy to a secure forensic share with hash. Then delete from attacker-accessible `C:\Temp\` to remove their data stash. |
| 4 | Hunt 4624 Type 3 after 03:05:20 | Proves whether the attacker used stolen credentials for lateral movement. Mandatory — a negative result confirms containment worked. |
| 5 | Reset passwords on ALL accounts logged into WIN-SRV01 | LSASS contains credentials for every account that authenticated since last reboot. Not just svc_backup — every credential in LSASS is now suspect. |

---

## ❌ Actions Rejected

### 1. Delete Sysmon logs to prevent future alerting

**Why it was rejected:**
- **Sysmon is the primary forensic record** — Event 10 (LSASS access), Event 11 (dump file), Event 1 (process creation). Deleting it destroys the investigation.
- **"Prevent future alerting" is backward logic.** The alert is correct — the detection worked. Silencing the source of evidence because it produced a true positive is the incident-response equivalent of shooting the smoke detector.
- **Regulatory / retention concern**: destroying Sysmon logs may violate CERT-In 180-day log retention (2022 directions) and ISO 27001 A.12.4.1 audit trail requirements.
- **Correct action**: retain the logs, tune the detection to reduce false positives (e.g., exclude legitimate backup processes from the LSASS access alert), preserve evidence for the forensic report.

### 2. Disable the analytics rule that fired

**Why it was rejected:**
- **The rule fired correctly.** Disabling it after a true positive is the same as deleting the alert. If a related technique is attempted tomorrow, there's no signal.
- **Creates a permanent detection blind spot.** Disabled rules don't re-enable themselves. If the team forgets to re-enable, every future attempt against this host or pattern goes undetected.
- **Detection is a defensible signal** — the rule caught exactly the technique it was designed to catch. The **opposite** of disabling is needed: the analyst should now write a **related rule** covering the correlation (mimikatz exec → LSASS access → dump file) that fires *earlier*, not disable the one that fired.
- **Correct action**: keep the rule, add the correlated Sigma rule from this lab, and use the incident to justify improved coverage.

---

## The Principle

> **Containment actions must be proportional, targeted, reversible, and must preserve evidence and detection.**
>
> - **Proportional** — disable svc_backup, don't lock the whole domain.
> - **Targeted** — isolate WIN-SRV01, not the segment.
> - **Reversible** — account lock can be reversed; log deletion cannot.
> - **Evidence-preserving** — the forensic record (Sysmon + dump) survives containment.
> - **Detection-preserving** — the rule that caught the incident stays enabled.
>
> Deleting Sysmon logs or disabling the analytics rule during an active incident is the incident-response equivalent of pulling the fire alarm off the wall after the fire is out — it makes the next fire worse.

---

## Why "All Accounts" Reset Is Not Optional

LSASS contains credentials for **every account that authenticated to the host since last reboot**. After a full LSASS dump:

| Credential type | Where in LSASS | Attacker value |
| :--- | :--- | :--- |
| **Plaintext password** | WDigest if enabled, otherwise cached | Usable directly; 100% compromise |
| **NTLM hash** | MSV1_0 authentication package | Usable via **Pass-the-Hash** (T1550.002) |
| **Kerberos TGT** | Kerberos package | Usable via **Pass-the-Ticket** (T1550.003) |
| **Kerberos service tickets** | Kerberos package | Usable for **Silver Ticket** forgery |
| **Cached domain credentials** | DCC2 hashes (for offline logon) | Usable offline |

**Every single account that logged into WIN-SRV01 since last reboot is now compromised.** Not just svc_backup. Not just accounts that appeared in the logs. **Every account whose credential was in memory when the dump was taken.**

**The response must include:**
1. **Force password reset** on every account that authenticated to WIN-SRV01 in the last 30 days.
2. **Force Kerberos ticket renewal** for all domain accounts.
3. **Consider `krbtgt` double-reset** if a Domain Admin credential was in LSASS (KRBTGT is the master key for the domain — one reset is not enough if the attacker may have forged a Golden Ticket).
4. **Audit 4624 Type 3 after dump timestamp** — if any account that was in LSASS made a network logon, that account is a suspected lateral movement actor.

This is why the containment action list includes an **all-accounts** reset, not just svc_backup — a single LSASS dump is a **domain-level credential compromise**.

---

## Response Priority Sequence

| Priority | Action | Time to Complete |
| :---: | :--- | :---: |
| 1 | Disable svc_backup | < 30 seconds |
| 2 | Isolate WIN-SRV01 | < 1 minute |
| 3 | Preserve lsass.dmp to forensic share + hash | 2–5 minutes |
| 4 | Delete lsass.dmp from C:\Temp\ | < 1 minute |
| 5 | Hunt 4624 Type 3 after 03:05:20 | 5–10 minutes |
| 6 | Force password reset on ALL accounts logged into WIN-SRV01 | 30–60 minutes |
| 7 | Audit krbtgt age / consider double reset | 1–2 hours |
| 8 | Full 30-day audit of WIN-SRV01 logon history | 2–4 hours |

**Sequence rationale:**
- **Steps 1–3 are irreversible in 5 minutes** — the account lock and host isolation must happen immediately.
- **Step 4 (delete dump file)** comes after **Step 3 (preserve)** — the order matters; you can't preserve a deleted file.
- **Step 5 (hunt lateral)** comes before the password resets — you need to know **which accounts to reset first**, prioritized by evidence of use after the dump.
- **Steps 6–8 are the follow-up**, but they must happen in the same window — the attacker's clock for using the stolen credentials is ticking.

---

*Completed in the GraySentinel DSOU lab environment. All artifacts are synthetic.*
