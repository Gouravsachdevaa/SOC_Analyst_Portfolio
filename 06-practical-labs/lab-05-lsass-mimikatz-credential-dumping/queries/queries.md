# Queries — Lab 05 (LSASS Memory Dump via Mimikatz)

**Analyst:** Gourav Kumar
**Lab:** 05 — LSASS Memory Dump: Mimikatz Credential Access
**Platforms:** Splunk (primary) + Microsoft Sentinel KQL (reference)
**Date:** 24 December 2026

---

## Query 1 — LSASS Memory Access (Sysmon Event 10)

### Splunk SPL

```spl
index=sysmon EventCode=10 TargetImage="*lsass.exe"
| where NOT match(SourceImage, "(?i)(crowdstrike|sentinelone|mssense|csfalcon|wininit|services\.exe|taskmgr)")
| table _time, host, SourceImage, TargetImage, GrantedAccess, SourceUser
| sort -_time
```

### Microsoft Sentinel KQL

```kql
DeviceEvents
| where ActionType == "ProcessAccess"
| where TargetImage endswith "lsass.exe"
| where InitiatingProcessFileName !in~ ("CrowdStrike", "SentinelOne", "MsSense", "wininit.exe", "services.exe", "taskmgr.exe")
| project TimeGenerated, DeviceName, InitiatingProcessFileName, TargetImage,
          FieldValue := ExtractedValues["GrantedAccess"], InitiatingProcessAccountName
| sort by TimeGenerated desc
```

**Purpose:** Detect any process opening a handle to `lsass.exe` — the LSASS memory access signal (T1003.001).

**Expected result:** `SourceImage = C:\Windows\Temp\mimikatz.exe`, `TargetImage = lsass.exe`, `GrantedAccess = 0x1010`.

**GrantedAccess interpretation:**
- `0x1010` — read memory (classic dump)
- `0x1410` — read + query (Mimikatz default)
- `0x1fffff` — full access (dump tools)

---

## Query 2 — Mimikatz Execution (Process Creation)

### Splunk SPL

```spl
index=wineventlog EventCode=4688
| where match(CommandLine, "(?i)(mimikatz|sekurlsa|lsadump|privilege::debug|token::elevate)")
    OR match(New_Process_Name, "(?i)mimikatz")
| table _time, Computer, SubjectUserName, New_Process_Name, CommandLine
```

### Microsoft Sentinel KQL

```kql
SecurityEvent
| where EventID == 4688
| where CommandLine matches regex "(?i)(mimikatz|sekurlsa|lsadump|privilege::debug|token::elevate)"
    or NewProcessName matches regex "(?i)mimikatz"
| project TimeGenerated, Computer, Account, NewProcessName, CommandLine
```

**Purpose:** Detect Mimikatz via process creation.

**Expected result:** `SubjectUserName = svc_backup`, `New_Process_Name = mimikatz.exe`, `CommandLine = "sekurlsa::logonpasswords"`.

**Note:** Mimikatz may be renamed or invoked via DLL side-loading (e.g., `Invoke-Mimikatz`). This query is a supplement to Query 1 — the LSASS access signal is stronger because it's tool-name independent.

---

## Query 3 — Dump File on Disk (Sysmon Event 11)

### Splunk SPL

```spl
index=sysmon EventCode=11
| where TargetFilename="C:\\Temp\\lsass.dmp" OR match(TargetFilename, "(?i)lsass")
| table _time, host, Image, TargetFilename, User
```

### Microsoft Sentinel KQL

```kql
DeviceFileEvents
| where ActionType == "FileCreated"
| where FileName contains "lsass" or FolderPath contains "\\Temp\\"
| where FileName endswith ".dmp"
| project TimeGenerated, DeviceName, InitiatingProcessFileName, FileName, FolderPath
```

**Purpose:** Detect the dump file written to disk.

**Expected result:** `Image = C:\Windows\Temp\mimikatz.exe`, `TargetFilename = C:\Temp\lsass.dmp`, `User = WIN-SRV01\svc_backup`.

**Expected file size:** ~14 MB for a full LSASS dump. Smaller files (~1-3 MB) may indicate a partial dump.

---

## Query 4 — Post-Dump Lateral Movement Hunt

### Splunk SPL

```spl
index=wineventlog EventCode=4624 Logon_Type=3
| where _time > strptime("2026-12-14 03:05:20", "%Y-%m-%d %H:%M:%S")
| stats count by Account_Name, Source_Network_Address, Computer
| where count > 0
| sort -count
```

### Microsoft Sentinel KQL

```kql
SecurityEvent
| where EventID == 4624
| where LogonType == 3
| where TimeGenerated > datetime(2026-12-14 03:05:20)
| summarize Count = count() by Account, IpAddress, Computer
| order by Count desc
```

**Purpose:** Detect lateral movement using stolen credentials after the LSASS dump.

**Expected result:** **0 results** — no lateral movement occurred after containment.

**Why 03:05:20:** this is the LSASS dump timestamp. Any successful network logon after this point using accounts whose credentials were in LSASS is suspicious.

---

## Query 5 — Mimikatz / Dump Artifacts on Disk

### Splunk SPL

```spl
index=sysmon EventCode=11
| where match(TargetFilename, "(?i)(mimikatz|mimi|kiwi|lsass\.dmp)")
| stats count by TargetFilename, host
| sort -count
```

### Microsoft Sentinel KQL

```kql
DeviceFileEvents
| where FileName matches regex "(?i)(mimikatz|mimi|kiwi|lsass\\.dmp)"
| summarize Count = count() by FileName, DeviceName
| order by Count desc
```

**Purpose:** Find Mimikatz binaries or dump files anywhere on disk.

**Expected result:** `mimikatz.exe` and `lsass.dmp` on WIN-SRV01.

---

## Query 6 — Eradication Verification

```spl
index=sysmon EventCode=10 TargetImage="*lsass.exe"      # Result: 0 new events
index=sysmon EventCode=11 TargetFilename="*lsass*"       # Result: 0 new dump files
index=wineventlog EventCode=4624 Logon_Type=3            # Result: 0 lateral movement
```

**Purpose:** Confirm no further malicious activity after containment.

**Expected result:** Zero events — eradication verified.

---

## Production Notes

- **Sysmon Event 10 is the single highest-fidelity LSASS detection** — it fires on the memory access, regardless of which tool performs it. Renaming mimikatz doesn't evade Event 10.
- **GrantedAccess is the second field to read:** `0x1010` (read), `0x1410` (read + query), `0x1fffff` (full). Any of these targeting lsass.exe from a non-security process = critical.
- **Exclude known security processes from the alert** (CrowdStrike, SentinelOne, Defender, Windows Backup) — otherwise the alert fires on every EDR scan.
- **After a LSASS dump, "reset the account that did it" is not enough.** LSASS contains credentials for **every** account that authenticated since last reboot. Force password reset on **every** account that logged into the host.
- **Kerberos tickets in LSASS:** if any account authenticated with Kerberos before the dump, its TGT is exposed. Force Kerberos ticket renewal — or `krbtgt` reset if the domain is compromised.
- **The dump file must be preserved** as forensic evidence (with hash and chain of custody) before deletion from the host. The forensic copy goes to a secure evidence store.
