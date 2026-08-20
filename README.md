# Azure Sentinel Honeypot Lab

Deployed an intentionally exposed Windows host on Azure, ingested its security telemetry into Microsoft Sentinel, and used the resulting real-world attack traffic to build and validate a working detection pipeline — from raw log analysis through to incident triage and containment.

**Every attack in this repository is real.** No simulated traffic, no synthetic data. The host was found and attacked by live internet-scanning infrastructure within hours of deployment.

---

## Summary of results

| Metric | Value |
|---|---|
| Time from deployment to first attack | Under 3 hours |
| Distinct attacking IPs observed | 6 |
| Failed authentication attempts (first ~12h) | 2,700+ |
| Peak attack rate | 1,704 attempts/hour |
| Attempts/hour after NSG hardening | 55 |
| Reduction from one config change | **96.8%** |

![Attack timeline](screenshots/04-attack-timeline.png)
*Failed authentication attempts per hour. Near-zero for the first three hours, then a near-vertical climb as the host propagates onto attacker target lists.*

---

## Architecture

```
Internet (attackers)
        │
        ▼
   [ Public IP ]  ← RDP/3389 open to 0.0.0.0/0
        │
        ▼
   [ vm-honeypot ]  Windows 11 Pro, West US 2
        │
        │  Azure Monitor Agent
        │  Data Collection Rule: dcr-honeypot-events
        ▼
 [ law-honeypot ]  Log Analytics Workspace
        │
        ▼
 [ Microsoft Sentinel ]
        ├── KQL analysis
        ├── Analytics rule: RDP Brute Force Detection
        └── Incident queue → triage → closure
```

**Components deployed**

| Resource | Name | Purpose |
|---|---|---|
| Resource group | `rg-honeypot-lab` | Container for all lab resources |
| Virtual machine | `vm-honeypot` | Exposed Windows 11 host (Standard_D2ls_v5) |
| Log Analytics workspace | `law-honeypot` | Telemetry store, KQL query target |
| Data collection rule | `dcr-honeypot-events` | Ships all Windows Security Events to workspace |
| Analytics rule | `RDP Brute Force Detection` | Scheduled detection, entity-mapped, MITRE-tagged |

---

## Deployment

1. Created resource group and Log Analytics workspace.
2. Enabled Microsoft Sentinel on the workspace.
3. Deployed a Windows 11 Pro VM with **RDP (3389) deliberately open to all source addresses** — the misconfiguration under study.
4. Installed the `Windows Security Events via AMA` connector from Content Hub.
5. Created a Data Collection Rule scoped to the VM, collecting **All Security Events**, which auto-deployed the Azure Monitor Agent.
6. Verified ingestion, then left the host exposed to accumulate real attack traffic.

Cost control: a $5 budget alert was configured before deployment, and all resources sit in a single resource group for one-step teardown.

---

## Analysis

All queries are in [`/queries`](./queries). Windows **Event ID 4625** — "an account failed to log on" — is the primary signal throughout.

### Attacker profile: wordlist breadth vs. volume

```kql
SecurityEvent
| where EventID == 4625
| summarize UniqueUsernames = dcount(Account), TotalAttempts = count() by IpAddress
| sort by TotalAttempts desc
```

| Source IP | Unique usernames | Total attempts | Behaviour |
|---|---|---|---|
| 80.94.95.83 | 54 | 751+ | Broad dictionary sweep |
| 45.142.193.145 | 4 | 28 | Targeted — hostname enumerated first |
| 94.125.9.70 | 1 | 1 | Port scanner |
| 163.223.18.58 | 1 | 1 | Port scanner |

![Attacker profile](screenshots/02-attacker-profile.png)

This single query separates three distinct roles in the attack ecosystem: reconnaissance scanners confirming the port is alive, a broad dictionary bot working a wordlist, and a source that had already enumerated the hostname and went directly for `vm-honeypot\administrator`.

### Geolocation

```kql
SecurityEvent
| where EventID == 4625
| summarize Attempts = count() by IpAddress
| extend GeoInfo = geo_info_from_ip_address(IpAddress)
| extend Country = tostring(GeoInfo.country)
| project IpAddress, Country, Attempts
| sort by Attempts desc
```

![Geolocation](screenshots/03-geolocation.png)

Both high-volume brute-force sources resolved to **Romania**, with single-packet scanners from **Russia** and **Afghanistan**.

### Attack timeline

```kql
SecurityEvent
| where EventID == 4625
| summarize Attempts = count() by bin(TimeGenerated, 1h)
| render timechart
```

The chart shows near-zero traffic for the first three hours, then a near-vertical climb. That gap is the interval between the host being **discovered** by scanners and being **attacked** by brute-force infrastructure — the time it takes for an IP to propagate onto a target list.

---

## Finding: attacker wordlists target vendor defaults, not just common names

![Failed logons by account](screenshots/01-failed-logons-by-account.png)

The 54 usernames tried by `80.94.95.83` were not generic. Alongside `ADMIN`, `USER`, and `ADMINISTRATOR`, the list included:

| Username | Origin |
|---|---|
| `DDIC`, `SAPR3`, `SAP*`, `SAPJSF`, `SAPSUPPORT` | SAP built-in accounts |
| `SMD_ADMIN`, `SMD_BI_RFC` | SAP Solution Manager service accounts |
| `J2EE_ADMIN` | Java application server default |
| `PUPPET` | Configuration management tooling |
| `AZUREUSER` | **Azure's own default VM administrator name** |

The operational implication is direct: the attacker's economics assume that an organisation careless enough to expose RDP is also likely to have left vendor default accounts in place. The presence of `AZUREUSER` specifically shows the wordlist is tuned for cloud-hosted targets.

This is why the lab VM was provisioned with a non-default administrator name.

---

## Detection engineering

Querying logs is analysis. Producing an alert that a SOC can action is detection engineering. The following scheduled analytics rule was built in Sentinel:

**Rule:** `RDP Brute Force Detection` · Severity: Medium · MITRE ATT&CK: **T1110 — Brute Force** (Credential Access)

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedAttempts = count(), AttemptedAccounts = dcount(Account) by IpAddress, Computer
| where FailedAttempts > 20
| extend IPCustomEntity = IpAddress, HostCustomEntity = Computer
```

| Setting | Value | Reasoning |
|---|---|---|
| Schedule | Every 1 hour, 1 hour lookback | Matches observed attack cadence |
| Threshold | > 20 failed attempts per source | Above normal user-error noise |
| Entity mapping | IP → `IpAddress`, Host → `Computer` | Enables correlation across alerts |
| Event grouping | Alert per event | Each attacking IP gets its own incident |
| Alert grouping | Same entities, 5-hour window | Prevents alert-fatigue flooding |

![Analytics rule](screenshots/05-analytics-rule.png)
*The deployed rule, tagged to MITRE ATT&CK technique T1110.*

**Entity mapping is the part most often skipped, and it is what makes the rule behave like a production detection.** Because IP and host were mapped, Sentinel automatically identified the second incident as related to the first via shared entities — correlation that would otherwise require manual analyst effort.

---

## Incident response

![Incident queue](screenshots/06-incident-queue.png)

The rule generated **two incidents** covering distinct source IPs. Both were triaged through a full L1 workflow:

1. **Assigned** to an owner
2. **Status** moved New → Active
3. **Investigated** — entity graph reviewed, source IP enriched with geolocation, corresponding Event ID 4624 (successful logon) queried to confirm no compromise
4. **Documented** with analyst notes recording scope, technique, evidence, and recommended containment
5. **Closed** with classification **True Positive — suspicious activity**

![Investigation graph](screenshots/07-investigation-graph.png)
*Sentinel investigation graph: the mapped host and IP entities linked to the alerts that comprise the incident.*

![Triaged incident](screenshots/08-incident-triage.png)

Sample analyst note from incident 1:

> Investigated failed logon burst against internet-facing Windows host. Source IP 80.94.95.83 (Romania) generated 2,545 failed authentication attempts (Event ID 4625) in a 2-hour window, cycling through 54 distinct usernames including default service accounts (SAP DDIC, SAPR3) and cloud provider defaults (azureuser). Pattern consistent with automated credential brute-force, MITRE T1110. No successful authentication observed (no corresponding 4624 events from this source). Host is an isolated lab honeypot with no production data. Recommended containment: restrict RDP to known source IPs via NSG, enforce account lockout policy.

---

## Containment and measured result

The recommended containment was then applied and measured.

**Change:** the Network Security Group inbound rule for port 3389 was amended from `Source: Any` to `Source: My IP address`.

| Measurement | Failed logons per hour |
|---|---|
| Before hardening | **1,704** |
| After hardening | **55** |
| Reduction | **96.8%** |

![Before hardening](screenshots/09-before-hardening.png)
*Before: 1,704 failed authentication attempts in one hour.*

![After hardening](screenshots/10-after-hardening.png)
*After: 55, and falling to zero.*

The residual 55 events are consistent with connections already established when the rule was applied — traffic in flight rather than new attempts. After the change, packets are dropped at the network layer and never reach Windows to generate an authentication event at all.

**One configuration change, applied in under a minute, eliminated 97% of the attack surface** — and the exposure existed only because a default "allow from anywhere" convenience setting was left in place at deployment.

---

## What this demonstrates

- Microsoft Sentinel deployment and data connector configuration
- Azure Monitor Agent and Data Collection Rule setup
- KQL for investigation: aggregation, distinct counts, time binning, GeoIP enrichment
- Detection engineering: scheduled analytics rules, thresholds, entity mapping, MITRE ATT&CK mapping, alert grouping strategy
- Incident triage to an evidentiary standard, with justified classification on closure
- Containment via NSG rule modification, with before/after measurement

---

## Teardown

All resources were deployed into a single resource group. Deleting `rg-honeypot-lab` removes the VM, disks, network interfaces, public IP, NSG, workspace, and all associated configuration in one operation.

---

## Author

**Syeda Sumiya Bukhari** — Cybersecurity Analyst
[LinkedIn](https://linkedin.com/in/syedasumiyabukhari) · [GitHub](https://github.com/syedasumiyabukhari)
