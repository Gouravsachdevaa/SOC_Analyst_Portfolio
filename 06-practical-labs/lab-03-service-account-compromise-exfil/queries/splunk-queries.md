# Splunk Queries — Lab 03

**Analyst:** Gourav Kumar
**Lab:** 03 — Service Account Compromise, Credential Access & Exfiltration
**Date:** 20 December 2026

---

## Query 1 — Failed SSH Passwords (Brute Force)

```spl
index=linux sourcetype=linux_secure "Failed password"
| rex field=_raw "Failed password for (?:invalid user )?(?<acct>\S+) from (?<src>\S+)"
| stats count by acct, src
| where count > 5
| sort -count
```

**Purpose:** Identify brute-force bursts against Linux SSH.

**Expected result:** 15 failed password attempts for `svc-backup` from `10.10.20.5` in ~4 minutes.

---

## Query 2 — Service Account Interactive Login (Highest-Fidelity Detection)

```spl
index=linux sourcetype=linux_secure "Accepted"
| rex field=_raw "Accepted (?<auth>\S+) for (?<acct>\S+) from (?<src>\S+)"
| where match(acct, "^svc[-_]")
| table _time, host, acct, src, auth
```

**Purpose:** Detect successful interactive login for any service account.

**Expected result:** `Accepted password for svc-backup from 10.10.20.5` — the pivotal event. Service accounts should not have password-based interactive login.

---

## Query 3 — /etc/shadow Access (Credential Access)

```spl
index=linux sourcetype=auditd
  (file_path="/etc/shadow" OR file_path="/etc/passwd")
  (event_type="OPEN" OR event_type="READ" OR event_type="ACCESS")
| table _time, host, user, file_path, key, syscall
| where match(user, "^svc[-_]") OR user="root"
```

**Purpose:** Detect credential dumping via `/etc/shadow` or `/etc/passwd`.

**Expected result:** `svc-backup` opened `/etc/shadow` at 10:06:18 — Tier-0 indicator.

---

## Query 4 — curl Exfiltration

```spl
index=linux sourcetype=auditd OR sourcetype=sysmon_linux
  (Image="*/curl" OR process_name="curl")
| table _time, host, user, CommandLine, dest
| where match(CommandLine, "(POST|PUT|-d |--data|--upload-file|-F |-T )")
```

**Purpose:** Detect curl with data-upload flags — common exfiltration channel.

**Expected result:** `curl` executed by `svc-backup` with data payload, outbound HTTPS.

---

## Query 5 — Outbound Traffic Correlation

```spl
index=network sourcetype=firewall OR sourcetype=netflow
| where src_ip="<compromised_host_ip>"
| stats count, sum(bytes_out) AS bytes_out by dest_ip, dest_port
| sort -bytes_out
```

**Purpose:** Correlate outbound volume and timing with credential access.

**Expected result:** Outbound HTTPS POST of ~14 MB to an external host immediately after the `/etc/shadow` read.

---

## Query 6 — Eradication Verification

```spl
index=linux sourcetype=linux_secure "svc-backup"      # Result: 0 new logins
index=linux sourcetype=auditd file_path="/etc/shadow"   # Result: 0 new reads
index=network sourcetype=firewall src_ip="<host_ip>"    # Result: 0 outbound to attacker dest
```

**Purpose:** Confirm no further malicious activity after containment.

**Expected result:** Zero events for each — eradication verified.

---

## Production Notes

- **Service accounts authenticating interactively is a compromise.** Enforce `nologin` shells, key-only auth, and source-IP allowlists for `svc-*` accounts.
- **`/etc/shadow` file watches are mandatory.** Add `-w /etc/shadow -p rwxa -k shadow_access` to your auditd rules. Without auditd, you have no signal.
- **`curl` with upload flags by a service account** should be an immediate alert — baselined per service, not just globally.
- **Correlate timing.** A `/etc/shadow` read followed within minutes by an outbound upload is exfiltration — not coincidence.
- **Never delete logs or disable auditd** during an incident. Evidence is irreplaceable.
