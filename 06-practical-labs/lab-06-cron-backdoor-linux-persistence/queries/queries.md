# Queries — Lab 06 (Cron Backdoor — Linux Persistence via auditd)

**Analyst:** Gourav Kumar
**Lab:** 06 — The Cron Backdoor: Linux Persistence via auditd
**Platforms:** auditd (native) + Splunk SPL + Microsoft Sentinel KQL
**Date:** 26 December 2026

---

## Query 1 — ausearch: cron_modify (File Watch)

```bash
sudo ausearch -k cron_modify -i --start today
```

**Purpose:** Hunt auditd file-write events on cron paths. Shows who wrote `/etc/cron.d/syscheck` and when.

**Expected result:**

| _time | host | user | process | file | nametype | tty | key |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| 2026-12-13 03:10:35 | linux-srv01 | root | tee | /etc/cron.d/syscheck | CREATE | pts0 | cron_modify |

**Key fields to read:**
- **`process=tee`** — interactive utility, not a package manager
- **`tty=pts0`** — human-typed, not automated
- **`nametype=CREATE`** — new file, not modification of existing
- **`user=root`** — full privileges

---

## Query 2 — ausearch: exec_tmp (execve from /tmp)

```bash
sudo ausearch -k exec_tmp -i --start today
```

**Purpose:** Hunt process execution events where the binary/script came from `/tmp`. Confirms the cron-spawned chain.

**Expected result:**

| _time | host | user | process | proctitle | parent | key |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-13 03:15:00 | linux-srv01 | root | bash | `/bin/bash /tmp/.cache_sync.sh` | cron | exec_tmp |
| 2026-12-13 03:15:01 | linux-srv01 | root | curl | `curl -s --max-time 2 http://10.10.10.10/ping` | bash | exec_tmp |

**Key fields to read:**
- **`parent=cron`** — proof the scheduled job executed
- **`proctitle=/bin/bash /tmp/.cache_sync.sh`** — script path matches the cron file
- **`proctitle=curl ... http://10.10.10.10/ping`** — C2 beacon
- **`tty=(none)`** (in raw auditd output) — no human typed this

---

## Query 3 — aureport: TTY Interactive Session

```bash
sudo aureport --tty --start today -i
```

**Purpose:** Isolate commands typed by a human at a terminal (TTY attached). **Cron-spawned commands are NOT in this report** because cron runs non-interactively.

**Expected result:**

| time | auid | term | host | exe |
| :--- | :---: | :---: | :--- | :--- |
| 03:10:22 | 0 | pts0 | linux-srv01 | `/usr/bin/bash` |
| 03:10:25 | 0 | pts0 | linux-srv01 | `/usr/bin/cat` |
| 03:10:30 | 0 | pts0 | linux-srv01 | `/usr/bin/vim` |
| 03:10:35 | 0 | pts0 | linux-srv01 | `/usr/bin/tee` |

**Key fields to read:**
- **`term=pts0`** — pseudo-terminal, human typed
- **`auid=0`** — root user
- **The sequence `bash → cat → vim → tee`** — recon → edit script → plant cron file

---

## Query 4 — The Malicious Script Content

```bash
sudo cat /tmp/.cache_sync.sh
```

**Purpose:** See what the cron was executing.

**Expected content:**

```bash
#!/bin/bash
curl -s --max-time 2 http://10.10.10.10/ping >/dev/null 2>&1
```

**Why this is malicious:**
- `/tmp/` location — nothing legitimate lives here
- `.cache_sync.sh` dot-prefix — hides from `ls`
- `curl` to `10.10.10.10` — external IP, not in the corporate range
- `--max-time 2` — beacon, not a bulk download

---

## Query 5 — Splunk SPL Correlation (SIEM View)

```spl
index=linux sourcetype=auditd key=cron_modify OR key=exec_tmp
| table _time, host, user, process, file, nametype, proctitle, parent, tty, key
| sort _time
```

**Purpose:** Same evidence, viewed through Splunk instead of auditd CLI.

**Expected result:** Cron file create at 03:10:35 (`tty=pts0`), then execve events at 03:15:00–03:15:01 (`parent=cron`, `tty=none`).

---

## Query 6 — Splunk Chain Correlation

```spl
(index=linux sourcetype=auditd key=cron_modify nametype=CREATE tty=pts*)
OR
(index=linux sourcetype=auditd key=exec_tmp parent=cron)
| stats values(host) AS host values(user) AS user values(tty) AS ttys
    earliest(_time) AS first_event latest(_time) AS last_event count
| where count > 2
```

**Purpose:** Prove causal chain — cron file created by human → cron spawned script from /tmp.

**Expected result:** Same host (`linux-srv01`), same user (`root`), 3+ events across both keys.

---

## Query 7 — Microsoft Sentinel KQL Correlation

```kql
let CronWrite = Syslog
| where SyslogMessage has "cron_modify" and SyslogMessage has "CREATE"
| project CronWriteTime = TimeGenerated, Host = Computer,
          CronFile = extract(@"file=(\S+)", 1, SyslogMessage);
let CronSpawn = Syslog
| where SyslogMessage has "exec_tmp" and SyslogMessage has "parent=cron"
| project CronSpawnTime = TimeGenerated, Host = Computer,
          Cmd = extract(@"proctitle=(.+)", 1, SyslogMessage);
CronWrite
| join kind=inner CronSpawn on Host
| where CronSpawnTime between (CronWriteTime .. (CronWriteTime + 10m))
| project CronWriteTime, CronSpawnTime, Host, CronFile, Cmd
```

**Purpose:** Same correlation, KQL view.

---

## Query 8 — Eradication Verification

```bash
sudo ausearch -k cron_modify -i --start recent   # Result: 0 new events
sudo ausearch -k exec_tmp -i --start recent      # Result: 0 new execve from /tmp
```

Or via Splunk:

```spl
index=linux sourcetype=auditd key=cron_modify nametype=CREATE
| stats count

index=linux sourcetype=auditd key=exec_tmp
| stats count
```

**Expected result:** Zero events for each — eradication verified.

---

## Audit Rules That Must Be In Place

```bash
# /etc/audit/rules.d/cron.rules

# Watch all cron file locations for write/attribute changes
-w /etc/crontab -p wa -k cron_modify
-w /etc/cron.d/ -p wa -k cron_modify
-w /var/spool/cron/ -p wa -k cron_modify
-w /var/spool/cron/crontabs/ -p wa -k cron_modify

# Watch every execve from /tmp
-a always,exit -F arch=b64 -S execve -F dir=/tmp -k exec_tmp
```

**Without these rules, the entire attack would be invisible.** auditd rules are the foundation — not optional.

---

## Production Notes

- **`tty=pts*` on a cron file write is the strongest signal.** Cron file modifications are noisy; a cron file created **from an interactive TTY** is a human attacker.
- **`-p wa`** watches write AND attribute changes. Without `a`, an attacker could `chmod` the file after writing to hide it.
- **`-F dir=/tmp -k exec_tmp`** catches every process spawned from `/tmp`. This is the payload execution. Without it, the cron file is suspect but unproven.
- **`aureport --tty` is your separation tool.** Cron-spawned processes never have a TTY; interactive sessions do. This distinction is what turns noise into signal.
- **Correlate `cron_modify` with `exec_tmp` in a 10-minute window.** A single one is suspicious; both together = confirmed persistence.
- **Never disable auditd to reduce noise.** Tune rules. `-F uid!=0` (skip non-root) or specific exclusion lists for legitimate software — but never turn off the source.
- **Verify auditd is running on all hosts.** On most distributions: `systemctl status auditd`, `auditctl -s`. If it's not enabled, you have a detection gap that could hide this exact attack.
