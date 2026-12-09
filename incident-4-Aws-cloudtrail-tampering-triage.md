# Tier 1 SOC Triage: AWS CloudTrail Tampering (`StopLogging` & `DeleteTrail`)

## Case Overview
- **Platform:** Microsoft Defender (Sentinel-connected workspace: `law-sc200-sentinel`)
- **Case / Incident ID:** `10`
- **Alert / Rule Name:** AWS Config Service Resource Deletion Attempts
- **Portal Priority / Status at Triage:** `Low` | Assigned to Tier 1 Analyst (`Muhammad Aliyan Waheed`)
- **MITRE ATT&CK Mapping:** Defense Evasion (`TA0005`) — Impair Defenses (`T1562`)
- **Triage Decision:** **True Positive — Escalated to Tier 2 / Cloud Security**

## Initial Alert vs. Raw Log Reality
- **What the alert header/description stated:** Detection of attempts to remove part of the AWS Config Service to reduce visibility into security posture.
- **What the correlated CloudTrail events actually showed:** Two API calls (`StopLogging` and `DeleteTrail`) against `cloudtrail.amazonaws.com` in `us-east-1` at `Nov 13, 2026 5:05:11 PM UTC` under AWS account `123456789012`.
- **Why this matters:** Stopping and deleting CloudTrail trails directly impairs audit logging and forensic visibility, which is a high-risk indicator even when surfaced under a Low priority score.

## Key Indicators & Evidence
| Field | Observed Value | Analyst Assessment |
| :--- | :--- | :--- |
| `UserIdentityUserName` | `mirage` | User account tied to the activity in the incident graph |
| `UserIdentityPrincipalid` | `AIDAJEXAMPLE1ROGUE` | Contains `ROGUE`, indicating a suspicious or unauthorized IAM identity |
| `SourceIpAddress` | `198.51.100.42` | External IP address (TEST-NET-2 documentation range) |
| `AWSRegion` / `EventSource` | `us-east-1` / `cloudtrail.amazonaws.com` | CloudTrail service in `us-east-1` |
| `EventName` | `StopLogging`, `DeleteTrail` | Disables active logging and deletes a trail at `Nov 13, 2026 5:05:11 PM UTC` |
| `SessionMfaAuthenticated` | `false` | Privileged/destructive logging action without MFA |
| `UserAgent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36` | Executed via a Windows browser session rather than automated IaC |

## Tier 1 Triage Steps Taken
1. **Claimed and reviewed case metadata:** Checked Case ID `10`, timestamps (`First activity: Nov 13, 2026 4:22:32 PM`, `Last activity: Nov 14, 2026 4:22:32 PM`), MITRE tags, and workspace context (`law-sc200-sentinel`).
2. **Inspected the attack graph and artifacts:** Identified the relationship between user `mirage` and external IP `198.51.100.42`.
3. **Examined raw related events:** Verified exact API event names (`StopLogging`, `DeleteTrail`), MFA status (`false`), principal ID (`AIDAJEXAMPLE1ROGUE`), region (`us-east-1`), and browser user agent.
4. **Evaluated TP vs. FP:** Classified as a **True Positive** due to missing MFA, `ROGUE` principal ID, external source IP, and log-disabling actions.
5. **Documented and escalated:** Recorded full evidence in the case notes and escalated to Tier 2 / Cloud Security rather than closing the case.

## Recommended Tier 2 / Cloud IR Actions
- Confirm whether any approved change window authorized `StopLogging` or `DeleteTrail` on `cloudtrail.amazonaws.com` in `us-east-1`.
- Contain IAM user `mirage` (`AIDAJEXAMPLE1ROGUE`), revoke active sessions, and inspect/disable any associated access keys or roles if unauthorized.
- Re-enable CloudTrail logging and verify AWS Config or other security controls were not altered.
- Hunt across CloudTrail and related logs for prior or follow-on actions by `mirage` or `198.51.100.42`.

## Proof of work

![Attack graph and case details](screencapture-security-microsoft-casesv2-2026-12-08-15_03_59.png)
![Cases detail and involving entities](screencapture-security-microsoft-casesv2-incident-10-2026-12-08-15_06_15.png)
![Alerts Detail](screencapture-security-microsoft-alerts-sn0eb27092-aaac-4b6b-b0ff-47e7d9aa54e8-2026-12-08-15_07_28.png)
![After Triage Esclation with note.](screencapture-security-microsoft-casesv2-incident-10-2026-12-09-12_32_13.png)



## Author

**Muhammad Aliyan Waheed**
Aspiring SOC Analyst (Tier 1) | Security+ | Microsoft xdr| Google Cybersecurity Professional Certificate
