# KQL Queries — Lab 04 (Microsoft Sentinel)

**Analyst:** Gourav Kumar
**Lab:** 04 — Sentinel KQL Correlation: Service Account RDP Brute Force
**Platform:** Microsoft Sentinel · Log Analytics Workspace · `SecurityEvent` table
**Date:** 22 December 2026

---

## Query 1 — Filter EventID 4625 (Failed Logons)

```kql
SecurityEvent
| where EventID == 4625
| where TimeGenerated > ago(24h)
| project TimeGenerated, Computer, TargetUserName, IpAddress, LogonType
```

**Purpose:** Scope the brute-force burst.

**Expected result:** 3 rows — svc_backup, 10.0.0.5, WIN-SRV01, LogonType 10 — within 2 seconds.

---

## Query 2 — Summarize Failures per User + IP

```kql
SecurityEvent
| where EventID == 4625
| where TimeGenerated > ago(24h)
| summarize FailCount = count(), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated)
    by IpAddress, TargetUserName, Computer
| where FailCount >= 3
| order by FailCount desc
```

**Purpose:** Aggregate the brute-force burst — count + timing window per source/account/host.

**Expected result:** `WIN-SRV01 · svc_backup · 10.0.0.5 · 3 · 03:00:01 · 03:00:03`

---

## Query 3 — Filter EventID 4624 (Successful Logons, LogonType 3/10)

```kql
SecurityEvent
| where EventID == 4624
| where LogonType in (3, 10)
| where TimeGenerated > ago(24h)
| project TimeGenerated, Computer, TargetUserName, IpAddress, LogonType
```

**Purpose:** Find the successful logon following the failures. LogonType 3 (network) and 10 (RDP) are the interactive/lateral-movement suspects.

**Expected result:** `2026-12-13 03:00:04 · WIN-SRV01 · svc_backup · 10.0.0.5 · LogonType 10`

---

## Query 4 — Temporal Correlation (Join Approach)

```kql
// Correlate failures with a subsequent success from the same source.
let Failures = SecurityEvent
| where EventID == 4625
| where LogonType in (3, 10)
| summarize FailCount=count(), FirstFail=min(TimeGenerated), LastFail=max(TimeGenerated)
    by Computer, IpAddress, TargetUserName
| where FailCount >= 3;
let Successes = SecurityEvent
| where EventID == 4624
| where LogonType in (3, 10)
| project SuccessTime=TimeGenerated, Computer, IpAddress, TargetUserName, LogonType;
Failures
| join kind=inner Successes on Computer, IpAddress, TargetUserName
| where SuccessTime >= LastFail and SuccessTime <= LastFail + 30m
| project Computer, Account=TargetUserName, IpAddress, FailCount,
    FirstFail, LastFail, FirstSuccess=SuccessTime, LogonType
```

**Purpose:** Prove the success came after the failures from the same IP, same account, same host.

**Expected result:** One row confirming FailCount=3, FirstFail=03:00:01, LastFail=03:00:03, FirstSuccess=03:00:04, LogonType=10.

**Interview note:** The `join` approach is readable and explainable. Prefer it during interviews.

---

## Query 5 — Temporal Correlation (countif Approach — Faster)

```kql
SecurityEvent
| where EventID in (4624, 4625)
| where LogonType in (3, 10)
| summarize
    Failed = countif(EventID == 4625),
    Succeeded = countif(EventID == 4624),
    LastFail = maxif(TimeGenerated, EventID == 4625),
    FirstSuccess = minif(TimeGenerated, EventID == 4624)
    by Computer, IpAddress, TargetUserName
| where Failed >= 3 and Succeeded >= 1 and FirstSuccess > LastFail
```

**Purpose:** Same correlation, one pass over the data. Faster and more scalable.

**Expected result:** Identical to Query 4 — but as a single query.

**Interview note:** Mention BOTH approaches when asked "how do you detect brute-force success in KQL?". The `countif()` approach is faster; the `join` approach is clearer. Showing you know the tradeoff is the mark of a strong candidate.

---

## Query 6 — Post-Login Process Activity

```kql
SecurityEvent
| where EventID == 4688
| where TimeGenerated > ago(24h)
| where SubjectUserName == "svc_backup"
| project TimeGenerated, Process, CommandLine, ParentProcessName
| order by TimeGenerated asc
```

**Purpose:** Enumerate post-login commands. Identify signal (encoded PowerShell, domain enumeration) vs noise (whoami, ipconfig, dir).

**Expected result:** 5 rows — whoami, ipconfig /all, pwsh -EncodedCommand, net user /domain, dir C:\.

---

## Query 7 — Eradication Verification

```kql
// No further auth from svc_backup
SecurityEvent
| where TimeGenerated > ago(1h)
| where TargetUserName == "svc_backup"
| summarize count() by EventID

// No further process execution
SecurityEvent
| where EventID == 4688
| where TimeGenerated > ago(1h)
| where SubjectUserName == "svc_backup"
| summarize count() by Process
```

**Purpose:** Confirm no re-authentication or new process activity post-containment.

**Expected result:** 0 rows — eradication verified.

---

## Production Notes

- **LogonType matters.** Type 10 = RemoteInteractive (RDP). Type 3 = network (SMB). Type 2 = interactive (console). A service account authenticating with Type 10 is a compromise — service accounts shouldn't do RDP.
- **Baseline your service accounts.** Know which `svc_*` accounts exist, what hosts they log into, and what their expected logon types are. Any deviation should alert.
- **`join` vs `countif()` tradeoff:** `join` is readable, `countif()` is fast. In production, prefer `countif()` for high-volume data. Mention both in interviews.
- **Threshold of 3 failures is a starting point.** Tune by account type. Service accounts should have a threshold of **0** — any failed logon for a service account is worth investigating.
- **Never disable the analytics rule that fired.** The rule caught a true positive. Tune thresholds, add exceptions — never disable.
