<div align="center">

# 🛡️ SOC L2 BLUE TEAM PORTFOLIO

### Detection Engineering · Threat Hunting · Incident Response

[![Labs](https://img.shields.io/badge/Labs-3%20Complete-2EA043?style=for-the-badge&logoColor=white)]()
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-FF6600?style=for-the-badge&logoColor=white)](https://attack.mitre.org/)
[![Sigma](https://img.shields.io/badge/Sigma%20Rules-3%20Written-4B0082?style=for-the-badge&logoColor=white)](https://github.com/SigmaHQ/sigma)
[![SOC](https://img.shields.io/badge/SOC-L2-1F6FEB?style=for-the-badge&logoColor=white)]()

**Gourav Kumar** · SOC Analyst · 5+ Years · Gurugram, India

📧 [gouravsachdeva25157@gmail.com](mailto:gouravsachdeva25157@gmail.com) · 💼 [LinkedIn](https://linkedin.com/in/gourav-kumar-40a8101bb)

</div>

---

## 🎯 What This Repository Is

A hands-on **blue team training portfolio** documenting detection engineering, threat hunting, incident response, and forensic investigation labs. Completed as part of the **GraySentinel DSOU — 45-Day Blue Team Training Program**.

> ⚠️ **Synthetic data only.** No client logs, no production systems, no live malware. Every artifact is defensive and educational.

---

## 🔥 Best Work (Start Here)

| # | Lab | Attack Chain | Skills Demonstrated | Evidence |
| :---: | :--- | :--- | :--- | :---: |
| **01** | **Brute Force → Lateral Movement** | 10 failed logons → account creation → privilege escalation → scheduled task persistence | Splunk detection, 4625/4624 correlation, containment, eradication verification, Sigma rule | [📄 Report](./06-practical-labs/lab-01-bruteforce-to-lateral-movement/) |
| **02** | **Linux PowerShell & Cron Persistence** | www-data → root → pwsh abuse → SSH lateral movement → cron persistence → C2 | Linux auditd, syslog analysis, containment decision, distractor rejection, Sigma rule | [📄 Report](./06-practical-labs/lab-02-powershell-lateral-cron-persistence/) |
| **03** | **Service Account Compromise & Exfil** | SSH brute force → svc-backup valid account → /etc/shadow read → curl exfil | Service-account abuse detection, credential access analysis, exfil correlation, Sigma rule | [📄 Report](./06-practical-labs/lab-03-service-account-compromise-exfil/) |

---

## 📊 Program Progress

<table>
<tr>
<th>Phase</th>
<th>Status</th>
<th>Labs</th>
</tr>
<tr>
<td>01 · Foundations</td>
<td>✅ Complete</td>
<td>—</td>
</tr>
<tr>
<td>02 · Security Monitoring</td>
<td>✅ Complete</td>
<td>—</td>
</tr>
<tr>
<td>03 · Threat Detection</td>
<td>🔄 In Progress</td>
<td>Sigma, YARA, IOC analysis</td>
</tr>
<tr>
<td>04 · Incident Response</td>
<td>🔄 In Progress</td>
<td>Investigation workflows, containment</td>
</tr>
<tr>
<td>05 · Security Tools</td>
<td>🔄 In Progress</td>
<td>Splunk, auditd, Wireshark</td>
</tr>
<tr>
<td>06 · Practical Labs</td>
<td>🔄 3 / 6 Complete</td>
<td>Lab 01, Lab 02, Lab 03</td>
</tr>
<tr>
<td>07 · Capstone</td>
<td>⏳ Upcoming</td>
<td>—</td>
</tr>
</table>

---

## 🛡️ Detection Rules I've Written

| Rule | ATT&CK Techniques | File |
| :--- | :--- | :---: |
| **Brute Force → Account Creation → Persistence Chain** | T1087.001 · T1110.001 · T1136.001 · T1098 · T1053.005 | [📄 sigma-bruteforce-chain.yml](./06-practical-labs/lab-01-bruteforce-to-lateral-movement/detections/sigma-bruteforce-chain.yml) |
| **Linux PowerShell Abuse + Cron Persistence** | T1190 · T1548 · T1059.001 · T1021.004 · T1053.003 · T1071 | [📄 sigma-linux-pwsh-cron.yml](./06-practical-labs/lab-02-powershell-lateral-cron-persistence/detections/sigma-linux-pwsh-cron.yml) |
| **Service Account → /etc/shadow → curl Exfil Chain** | T1110.001 · T1078 · T1003.008 · T1041 | [📄 sigma-svc-account-shadow-exfil.yml](./06-practical-labs/lab-03-service-account-compromise-exfil/detections/sigma-svc-account-shadow-exfil.yml) |

---

## 📂 Repository Structure

<table>
<tr>
<td width="50%">

**🗂️ Program Folders**
- [`00-program-overview/`](./00-program-overview/) — Roadmap, learning objectives
- [`01-foundations/`](./01-foundations/) — Networking, Linux, Windows, logging
- [`02-security-monitoring/`](./02-security-monitoring/) — Log analysis, event logs, triage
- [`03-threat-detection/`](./03-threat-detection/) — Sigma, YARA, IOC, MITRE
- [`04-incident-response/`](./04-incident-response/) — Classification, workflows, containment
- [`05-security-tools/`](./05-security-tools/) — Splunk, Wireshark, auditd

</td>
<td width="50%">

**🔬 Practical Work**
- [`06-practical-labs/`](./06-practical-labs/) — Completed lab investigations
  - `lab-01-bruteforce-to-lateral-movement/`
  - `lab-02-powershell-lateral-cron-persistence/`
  - `lab-03-service-account-compromise-exfil/`
- [`07-capstone-projects/`](./07-capstone-projects/) — Final projects
- [`08-assessment/`](./08-assessment/) — Rubrics, challenges
- [`resources/`](./resources/) — Cheat sheets, glossary, references

</td>
</tr>
</table>

---

## 🎯 Core Skills Demonstrated

<table>
<tr>
<td width="33%">

**🔍 Detection**
Splunk SPL · Sigma rules · Event correlation · Log analysis · Windows Event IDs · Linux auditd

</td>
<td width="33%">

**🧠 Investigation**
Attack chain reconstruction · Timeline building · MITRE ATT&CK mapping · IOC analysis · Root cause analysis

</td>
<td width="33%">

**🛡️ Response**
Containment strategy · Eradication verification · Incident reporting · Distractor rejection · Decision analysis

</td>
</tr>
</table>

---

## 🧰 Tools & Technologies

**Defensive:** Splunk · CrowdStrike · SentinelOne · Tehtris SIEM · ManageEngine Log360 · Forcepoint · Wireshark · Sigma · Volatility

**Offensive:** Burp Suite · Nessus · Metasploit · Nmap · Invicti · Acunetix · Micro Focus WebInspect

**Cloud & Infrastructure:** AWS · Linux · Windows Server · Python · Bash · PowerShell

---

<div align="center">

### 📫 Let's Connect

[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/gourav-kumar-40a8101bb)
[![Email](https://img.shields.io/badge/Email-D14836?style=for-the-badge&logo=gmail&logoColor=white)](mailto:gouravsachdeva25157@gmail.com)
[![GitHub](https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Gouravsachdevaa)

---

*Completed as part of the GraySentinel DSOU 45-Day Blue Team Training Program.*
*All logs, screenshots, and artifacts use synthetic lab data — no client or production data included.*

**Open to SOC L2 · Threat Hunting · Detection Engineering roles.**

</div>
