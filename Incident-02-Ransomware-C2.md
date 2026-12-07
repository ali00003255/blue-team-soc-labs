📋 Executive Summary
During routine alert monitoring in "Microsoft Defender XDR / Microsoft Sentinel", a high-severity multi-stage incident (Incident ID: 2) involving "7 correlated CrowdStrike Falcon alerts" was triaged on host `win11a.PKWORK`.
Investigation confirmed an active, multi-stage intrusion involving malicious PowerShell execution, security tool tampering, LSASS credential dumping, outbound Command & Control (C2) communication, and ransomware encryption activity

The incident was classified as a "True Positive (Malicious Threat)", initial containment recommendations were documented, and the case was escalated to "Tier 2 Incident Response".

---

🔍 Incident Overview
* SIEM / XDR Platform: Microsoft Defender XDR / Microsoft Sentinel "law-sc200-sentinel"
* Detection Source: CrowdStrike Falcon Endpoint Detection & Response (EDR)
* Incident ID / Case ID: 2
* Severity / Priority Score: High (Score: 54)
* Activity Window: November 13, 2026 (~5:06 PM UTC)
* Classification: True Positive — Malicious Activity
* Status: Open / Escalated to Tier 2
---

🎯 Affected Entities & Indicators of Compromise (IoCs)
| Entity Type | Identifier | Context |

| Host | `win11a` (`win11a.PKWORK`) | Compromised Windows 11 workstation
| User Account | `mirage` | Compromised account context used during credential dumping
| External IP | `159.31.1.217` | Malicious Command & Control (C2) server

 ⚔️ Attack Chain & MITRE ATT&CK Mapping
By analyzing the incident attack graph and alert timeline, the adversary's kill chain was reconstructed across the following stages:

1. Execution (`TA0002` / `T1204.002` - Malicious File): Malicious PowerShell execution triggered on `win11a`
2. Defense Evasion (`TA0005` / `T1562` - Impair Defenses): Attempt detected to tamper with and disable endpoint security tooling
3. Credential Access (`TA0006` / `T1003` - OS Credential Dumping):** Credential dumping via LSASS memory observed under user context `mirage`.
4. Command & Control (`TA0011` / `T1071.001` - Web Protocols):** Outbound C2 beaconing established from `win11a` to external IP `159.31.1.217`.
5. Impact (`TA0040` / `T1486` - Data Encrypted for Impact):** Ransomware file encryption behavior triggered on the host.

---

 🛡️ Containment & Tier 2 Escalation Recommendations
To prevent lateral movement and further data loss, the following actions were recommended upon escalation to Tier 2:
1. Host Isolation: Immediately network-isolate `win11a` via CrowdStrike Falcon / Microsoft Defender XDR.
2. Identity Containment: Disable/reset the password for user account `mirage` and revoke all active sessions/tokens.
3. Network Blocking: Block outbound traffic to C2 IP `159.31.1.217` at the perimeter firewall and web proxy.
4. Tier 2 Forensic Triage: Escalate for deep-dive memory/disk forensics, scope assessment across adjacent subnet hosts, and backup integrity verification.

---

📸 Investigation Evidence

![Security Cases Queue](screencapture-security-microsoft-casesv2-2026-12-06-13_00_13.png)
![Incident 2 Investigation](screencapture-security-microsoft-casesv2-incident-2-2026-12-06-13_02_15.png)
![Defender Incident Overview](<WhatsApp Image 2026-12-07 at 8.53.52 AM.jpeg>)
