Ransomware Kill Chain Triage & Tier 2 Escalation

> Lab exercise. This is a simulated incident investigated in my personal Microsoft Defender and Sentinel lab. It contains no real organisation or customer data.

Overview

I triaged a multi-stage incident made of six correlated CrowdStrike alerts that Defender XDR grouped into one case. The alerts show a ransomware kill chain: malicious PowerShell, credential dumping, SMB admin 
share lateral movement, and ransomware alerts on a file server and a domain controller. I reviewed the evidence, mapped it to MITRE ATT&CK, classified it as a suspected true positive
and escalated it to Tier 2 with containment recommendations.

Incident at a Glance

| Field | Value |
|---|---|
| Case ID  | 5 |
| Title    | Multi-stage incident involving Execution & Lateral movement including Ransomware |
| Severity | High |
| Status | Open, assigned to me |
| Alert source | CrowdStrike Falcon, ingested through Defender XDR |
| Workspace | law-sc200-sentinel |
| Alerts / Assets / Evidence / Activities | 6 / 3 / 3 / 11 |
| Categories | Execution, Credential Access, Lateral Movement, Impact |
| First and last activity | Nov 13, 2026, 5:06 PM |
| Correlation reason | Same user credentials (account `jliu`) |
| Tier 1 verdict | Suspected True Positive, escalated to Tier 2 |

Lab Environment

- Microsoft Defender portal (unified SIEM + XDR experience)
- Microsoft Sentinel on a Log Analytics workspace (`law-sc200-sentinel`)
- Microsoft 365 E5 trial tenant and Azure account
- CrowdStrike Falcon alerts as the detection source


Attack Chain

The alerts all carry the same timestamp, so the order below is inferred from the kill-chain stage, not from alert time.

    A["it-ws01<br/>Malicious PowerShell"] --> B["it-ws01<br/>Credential dumping"]
    B --> C["srv-file01<br/>SMB admin share<br/>lateral movement"]
    C --> D["srv-file01<br/>Credential dumping"]
    D --> E["srv-file01<br/>Ransomware"]
    D --> F["srv-dc01<br/>Ransomware"]
```

| Stage | Tactic | Technique | Host | Detection |
|---|---|---|---|---|
| 1 | Execution | T1059.001 PowerShell | it-ws01 | Malicious PowerShell execution |
| 2 | Credential Access | T1003 OS Credential Dumping | it-ws01 | Credential dumping |
| 3 | Lateral Movement | T1021 Remote Services (SMB admin shares, T1021.002) | srv-file01 | Lateral movement via SMB admin share |
| 4 | Credential Access | T1003 OS Credential Dumping | srv-file01 | Credential dumping |
| 5 | Impact | T1486 Data Encrypted for Impact | srv-file01, srv-dc01 | Ransomware |

Alerts Reviewed

| # | Alert | CrowdStrike severity | Category | Asset |
|---|---|---|---|---|
| 1 | Malicious PowerShell Execution | Critical | Execution | it-ws01 |
| 2 | Credential Dumping | Critical | Credential Access | it-ws01 |
| 3 | Lateral Movement via SMB admin share | High | Lateral Movement | srv-file01 |
| 4 | Credential Dumping | Critical | Credential Access | srv-file01 |
| 5 | Ransomware | Critical | Impact | srv-file01 |
| 6 | Ransomware | Critical | Impact | srv-dc01 |

All six alerts were set to In progress, with Classification and Determination still Not Set at handoff.

 Entities and Indicators

| Type | Value | Context |
|---|---|---|
| User | jliu | Common account across all alerts |
| Host | it-ws01 | PowerShell execution, credential dumping |
| Host | srv-file01 | SMB lateral movement, credential dumping, ransomware |
| Host | srv-dc01 | Ransomware (domain controller) |
| IP | 162[.]110[.]174[.]216 | Seen communicating with it-ws01 |
| IP | 167[.]236[.]57[.]104 | Seen communicating with srv-file01 |
| IP | 198[.]212[.]37[.]101 | Seen communicating with srv-dc01 |

IPs are defanged. Their role (for example C2 or staging) was not confirmed in this lab.

## Tier 1 Analysis

1. **Reviewed the incident graph and alert list** to understand which hosts, accounts and IPs were connected.
2. **Checked the correlation reason.** Defender grouped the alerts because they share one user account, so a single identity touched all three hosts.
3. **Mapped each alert to MITRE ATT&CK** to see the full attack path, not isolated events.
4. **Compared priority score to real risk.** Defender scored the incident 49 (medium), but the alerts include critical severity, credential theft and ransomware on a domain controller. I judged the score as understating the risk.
5. **Decided on classification: Suspected True Positive.** The sequence matches a ransomware intrusion: execution, credential theft, lateral movement, then encryption.

 Escalation to Tier 2

Why it was escalated: confirmed multi-host spread, credential compromise and ransomware alerts on a domain controller are beyond Tier 1 scope and need containment and deeper investigation.

Recommended actions:

1. Isolate it-ws01, srv-file01 and srv-dc01 from the network.
2. Disable and reset credentials for `jliu` and any account seen on the affected hosts. Treat domain admin credentials as exposed.
3. Block the external IPs at the firewall and proxy.
4. Review PowerShell logs and the process tree on it-ws01 to find the initial access point.
5. Check SMB admin share (C$ / ADMIN$) activity and logon events for other affected hosts.
6. Verify backups and shadow copies before any recovery.
7. Hunt for the same indicators across the environment.
8. Activate the ransomware incident response process and notify the incident manager.

## Example Hunting Queries

These are example KQL queries I would use for follow-up hunting. They were not run against this lab dataset, and table availability depends on connected data sources.

**Suspicious PowerShell on the patient-zero host (Defender XDR Advanced Hunting)**

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where DeviceName startswith "it-ws01"
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "IEX", "DownloadString", "Invoke-Expression", "bypass")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```

**Network logons by the compromised account**

```kql
DeviceLogonEvents
| where Timestamp > ago(7d)
| where AccountName =~ "jliu"
| where LogonType in ("Network", "RemoteInteractive")
| summarize Logons = count(), Devices = make_set(DeviceName), SourceIPs = make_set(RemoteIP) by LogonType, bin(Timestamp, 1h)
| order by Timestamp asc
```

**Admin share access (Sentinel, Windows security events)**

```kql
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 5140
| where ShareName has_any ("C$", "ADMIN$")
| project TimeGenerated, Computer, SubjectUserName, IpAddress, ShareName
```

**Ransomware precursors: shadow copy and backup deletion**

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine has_any ("vssadmin delete shadows", "wmic shadowcopy delete", "wbadmin delete catalog", "recoveryenabled no")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

## Lessons Learned

- **Priority score is not the whole story.** A medium score hid a critical-severity ransomware chain, so I read the alerts and kill chain, not just the number.
- **Same-timestamp alerts need kill-chain reasoning.** When time can't order events, MITRE stages can.
- **One identity across many hosts is a strong compromise signal.** Correlating by user credentials exposed the spread.
- **A domain controller in the incident changes everything.** It moves the response from host cleanup to domain-wide credential reset.
- **Good escalation notes save Tier 2 time.** Findings, verdict, scope and next steps in one comment mean Tier 2 can act immediately.

## Skills Demonstrated

Incident triage and prioritisation, alert correlation, MITRE ATT&CK mapping, attack graph analysis, Microsoft Defender XDR, Microsoft Sentinel, KQL, ransomware kill chain analysis, IOC extraction, incident classification, escalation writing.

## Proof of work

![Attack graph and case details](screencapture-security-microsoft-casesv2-2026-12-07-15_42_23.png)
![Cases detail and involving entities](screencapture-security-microsoft-casesv2-incident-5-2026-12-07-15_44_07.png)
![Alerts in the incident](screencapture-security-microsoft-casesv2-incident-5-2026-12-07-15_45_32.png)
![After Triage Esclation with note.](screencapture-security-microsoft-casesv2-incident-5-2026-12-08-10_23_04.png)



## Author

**Muhammad Aliyan Waheed**
Aspiring SOC Analyst (Tier 1) | Security+ | Microsoft xdr| Google Cybersecurity Professional Certificate
