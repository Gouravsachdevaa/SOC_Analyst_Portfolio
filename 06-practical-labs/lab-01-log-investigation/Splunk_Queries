# Splunk Queries — Lab 01

**Analyst:** Gourav Kumar
**Lab:** 01 — Brute Force to Lateral Movement
**Date:** 16 December 2026

---

## Query 1 — Failed Logon Storm

```spl
index=* EventCode=4625
| stats count by Account_Name, Source_Network_Address, Logon_Type
```

**Purpose:** Aggregate failed logons by account and source IP to identify brute-force activity.

**Expected result:** FakeUser received 10 failed logons from 127.0.0.1 (Logon Type 3) in ~3 minutes.

---

## Query 2 — Account Creation (Foothold)

```spl
index=* EventCode=4720
| table _time, Account_Name, TargetUserName, Action
```

**Purpose:** Identify new account creation following the failed-logon event.

**Expected result:** `labuser` created by Administrator at 09:12:30 — 5 minutes after the failed logon storm.

---

## Query 3 — Successful Logon (Attacker Presence)

```spl
index=* EventCode=4624
| search Account_Name=labuser
| table _time, Account_Name, Logon_Type, Source_Network_Address
```

**Purpose:** Confirm the attacker-created account successfully authenticated.

**Expected result:** `labuser` logged in twice — Type 3 (Network) from 127.0.0.1, then Type 2 (Interactive) from 192.168.56.101.

---

## Query 4 — Privilege Escalation & Persistence

```spl
index=* (EventCode=4732 OR EventCode=4698 OR EventCode=4688)
| search Account_Name=labuser OR New_Process_Name="*powershell*"
| table _time, EventCode, Account_Name, CommandLine, TargetUserName
```

**Purpose:** Identify group membership changes, scheduled task creation, and PowerShell execution.

**Expected result:** 4732 at 09:15:22 (added to Administrators), 4688 at 09:18:04 (PowerShell encoded command), 4698 at 09:18:45 (WindowsUpdateCheck task).

---

## Query 5 — Eradication Verification

```spl
index=* EventCode=4720 | stats count
index=* EventCode=4698 | stats count
index=* EventCode=7045 | stats count
```

**Purpose:** Confirm no new accounts, scheduled tasks, or services were created after containment.

**Expected result:** Zero events for each — eradication confirmed.

---

## Production Notes

- All lab queries use `index=*` for the lab environment. In production, scope to the relevant index and sourcetype.
- Add `| where NOT match(Account_Name, "\\$$")` to exclude machine accounts and reduce false positives on brute-force detections.
- For high-volume environments, filter `Logon_Type=3` explicitly when hunting brute force — interactive logons (Type 2) should be investigated separately.
- Correlate with 4624 (successful logon) within a short window to distinguish brute force from legitimate failed password attempts.
