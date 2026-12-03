# Scenario 1: Network Service Discovery (T1046)

**Date:** 2026-11-16 / 17 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: scenarios/01-network-service-discovery.md · Kill chain step 1 of 5

## 1. Summary
This is the first step of a five-step kill chain run by a single attacker. I simulated a port scan (network service discovery) using nmap from the attacker machine (KALI) against the victim machine (WS01, Windows 11). Snort detected the scan and forwarded the alerts to Wazuh, where they matched rule 20101 (IDS event). On the offensive side, the attacker learned nothing useful: all 1,000 scanned ports were filtered by Windows Firewall, and OS detection failed. On the defensive side, the scan was detected, and I also found false-positive alerts caused by our own DFIR tool (Velociraptor), which I tuned with a custom Wazuh rule written with Claude's help. The attacker's output from this step was nothing usable, which is why the next step required a configuration change that exposed WS01 (Scenario 2, Lab setup).

## 2. Environment

The attacker controls KALI (10.10.99.10) on a separate, untrusted network segment (ATTACKER, 10.10.99.0/24) that can reach the corporate LAN through the pfSense firewall (FW01). Snort monitors both FW01 interfaces in IDS mode (alert only, no blocking). All five scenarios are one continuous intrusion by the same attacker; each scenario starts from what the attacker gained in the previous one. Configuration changes I made to enable a scenario are labeled **Lab setup** and are not attacker activity.

| Role | Host | IP | Notes |
|---|---|---|---|
| Attacker | KALI | 10.10.99.10 | Kali Linux, ATTACKER network (10.10.99.0/24) |
| Target | WS01 | 10.10.10.21 | Windows 11, employee workstation, domain-joined. Windows Firewall enabled. Wazuh agent + Sysmon + Velociraptor client |
| Network sensor | FW01 | LAN 10.10.10.1 / ATTACKER 10.10.99.1 | pfSense firewall and gateway. Snort in IDS mode (alert only, no blocking) on both interfaces |
| SIEM / DFIR | SIEM01 | 10.10.10.50 | Ubuntu Server. Wazuh 4.14.10 (all-in-one) + Velociraptor server |

DC01 was powered off during this scenario. No Lab setup was needed for this step.

## 3. Attack

On 2026-11-16, I ran the following command from KALI against WS01:

```bash
date; sudo nmap -sS -sV -O -Pn -T4 10.10.10.21 -oA nmap-ws01; date
```

| Option | Purpose |
|---|---|
| `date` (before and after) | Records the exact start and end time, to correlate with Snort and Wazuh alerts |
| `sudo` | `-sS` and `-O` require raw sockets, which need root privileges |
| `-sS` | SYN (half-open) scan: sends SYN; if the target replies SYN/ACK, nmap sends RST instead of completing the handshake |
| `-sV` | Service and version detection on open ports |
| `-O` | OS detection |
| `-Pn` | Skips host discovery. Windows Firewall drops ICMP echo requests, so without it nmap would assume the host is down |
| `-T4` | Faster timing template |
| `-oA nmap-ws01` | Saves the output in all three formats (.nmap, .xml, .gnmap) as evidence |

**Timeline:** started at 23:15:55 (+03) and finished at 23:17:49 (+03), about 107 seconds.

**Result:** all 1,000 scanned TCP ports were **filtered** (no response), not closed. Windows Firewall silently dropped the probes, so the attacker could not identify any service. OS detection also failed ("Too many fingerprints match this host"), because it needs at least one open and one closed port to compare responses. From the attacker's side, the scan revealed nothing useful.

**Output of this scenario:** nothing — 1,000 filtered ports on WS01.

## 4. Detection

The scan was first detected by **Snort on the ATTACKER interface** of FW01. The first alert visible in the Snort alert log appeared at 23:16:05 (+03), about 10 seconds after the scan started.

| Time (+03) | GID:SID | Snort message |
|---|---|---|
| 23:16:05 | 1:2010937 | ET SCAN Suspicious inbound to mySQL port 3306 |
| 23:16:08 | 1:2010936 | ET SCAN Suspicious inbound to Oracle SQL port 1521 |
| 23:16:13 | 122:5 | (portscan) TCP Filtered Portscan |
| 23:16:22 | 1:2010935 | ET SCAN Suspicious inbound to MSSQL port 1433 |
| 23:16:25 | 1:2010939 | ET SCAN Suspicious inbound to PostgreSQL port 5432 |
| 23:16:26 | 1:2002910 | ET SCAN Potential VNC Scan 5800-5820 |
| 23:17:42 | 122:5 | (portscan) TCP Filtered Portscan |
| 23:17:44 – 23:17:48 | 1:2018489 | ET SCAN NMAP OS Detection Probe |

Two types of detection worked together:
- **Signatures (GID 1):** match specific packets, such as probes to well-known database ports or nmap OS detection probes.
- **Portscan preprocessor (GID 122):** detects the behavior itself (one source probing many ports with no response), regardless of the tool.

**Path to the SIEM:**

```
Snort → syslog (RFC 5424, UDP 514) → Wazuh custom decoder (snort-pfsense) → rule 20101 (IDS event) → alert
```

The exported Wazuh alerts confirm that the whole attack reached the SIEM: **19 alerts** from 10.10.99.10 between 23:16:04 and 23:17:49 (+03), the first one **9 seconds** after the scan started. Both `122:5` portscan alerts (which carry no ports) were decoded with the correct source and destination, which validates the second pattern of the custom decoder. At 23:17:43 (+03), the second portscan alert triggered **rule 20151 (level 10)**, "Multiple IDS events from same source ip".

The individual alerts arrived as rule 20101, **level 6 (Low)**, with the correct source (10.10.99.10) and destination (10.10.10.21). The delay between Snort and Wazuh was under one second (Snort 23:17:48, Wazuh 23:17:48.6).

**Host-level telemetry:** WS01 recorded nothing about the scan. Windows Firewall dropped the probes before they reached any service, and logging of dropped packets is disabled by default and was not enabled in this lab. Detection relied entirely on the network sensor.

## 5. Investigation & Findings

### 5.1 Unexpected IDS alert from SIEM01

While reviewing the scan alerts in Wazuh, I noticed something unexpected: an IDS alert whose source was not the attacker, but our own Ubuntu server, SIEM01 (10.10.10.50), with WS01 (10.10.10.21) as the destination.

| Field | Value |
|---|---|
| data.srcip | 10.10.10.50 |
| data.dstip | 10.10.10.21 |
| data.id | 120:3:1 (GID 120 = Snort http_inspect) |
| Snort message | (http_inspect) NO CONTENT-LENGTH OR TRANSFER-ENCODING IN HTTP RESPONSE |

The decoded fields did not include ports, so I checked the raw `full_log`:

```
{TCP} 10.10.10.50:8000 -> 10.10.10.21:49472
```

Port 8000 is the Velociraptor frontend. The Velociraptor client on WS01 opens a connection to the server on port 8000, and the alert was triggered by the server's responses.

I then checked the Snort alerts on the LAN interface and found that the real noise was a different signature, `120:18:1` ((http_inspect) HTTP server response before client request), firing in bursts about every 10 seconds whenever the client opened a new connection (when WS01 booted, and again after I restarted the Velociraptor service).

**Root cause:** Velociraptor uses long polling over TLS. The client sends a request and the server holds it open until it has something to send, so the server can send data without a new client request. Snort treats port 8000 as an HTTP port by default, but the traffic is encrypted, so http_inspect tried to parse TLS as plain HTTP and flagged it as anomalous. **Conclusion: false positive** caused by our own DFIR tool.

**Lab limitation:** SIEM01 and WS01 are on the same LAN, so this traffic never passes through pfSense. Snort still saw it, most likely because Snort puts its interface in promiscuous mode and the VMware virtual network on a Windows host delivers all frames to a promiscuous adapter, behaving like a hub. On a real switched network, the switch forwards frames only to the destination port, so the IDS would not see this traffic without a SPAN port or a network TAP. This also means the lab may show more internal visibility than a real network.

### 5.2 Tuning the false positive

I decided to tune these alerts instead of ignoring them. The exported alerts show the scale of the problem: between 23:06:28 and 23:18:34 (+03), Velociraptor generated **85 false-positive alerts**, compared to **19 alerts** from the real attack. Worse, the noise triggered higher-severity correlation rules than the attack itself: **rule 20152 (level 10)** four times, and **rule 20162 (level 11)**, which means Wazuh started temporarily ignoring that Snort ID. An analyst sorting by severity would have seen the false positives above the real attack.

**Authorship:** the initial rule was written by Claude, which explained it to me line by line. This was my first time facing a problem like this, so it was a valuable learning step. I then modified the rule to also cover `120:18:1` after I found it was the main source of noise, and I tested it.

Final rule, as deployed in `/var/ossec/etc/rules/local_rules.xml` on SIEM01:

```xml
<group name="local,snort,tuning,">

<rule id="100100" level="0">
<if_sid>20100, 20101</if_sid>
<id>^120:18:1$|^120:3:1$</id>
<srcip>10.10.10.50</srcip>
<description>Tuning: Velociraptor client traffic on 8000 (TLS) Flagged by snort http_inspect -false positive and 120:18:1 for long polling</description>
</rule>
</group>
```

The rule sets the alert level to 0 (no alert) only when **all three** conditions match:
1. The event already matched a Snort IDS rule (20100 or 20101).
2. The Snort ID is exactly `120:18:1` or `120:3:1` (`^` and `$` prevent partial matches such as `120:3:10`).
3. The source is SIEM01 (10.10.10.50).

**Why the conditions are narrow:** if I removed the source condition, the same Snort IDs from an attacker would be hidden. If I removed the ID condition, any Snort alert from SIEM01 would be hidden, even if the server itself were compromised. Good tuning targets only the proven cause.

**Mistakes during editing** (all caught by reviewing the file with `tail` before restarting Wazuh, so the manager never failed):
- `<?description>` instead of `</description>`, which would have stopped wazuh-manager from starting.
- Replacing `120:3:1` with `120:18:1` instead of adding it.
- A missing `$` at the end of the second option.

**Testing:**

| Test | What I did | Result |
|---|---|---|
| 1. wazuh-logtest | 5 test lines | Both SIEM01 false positives matched rule 100100 (level 0). The same ID from Kali, the nmap alert, and a similar ID (`120:3:10`) still generated alerts |
| 2. Live test | Restarted the Velociraptor service on WS01 at 2026-11-17 02:27:47 (+03) to force a new connection | Snort generated `120:18` from 02:32:20 to 02:32:46. Wazuh showed 0 alerts from SIEM01 |
| 3. Positive control | Short nmap scan from Kali at 2026-11-17 02:39:16 (+03) | 10 alerts in Wazuh, including rule 20151 (level 10) |

**Why the positive control:** absence of alerts alone does not prove the rule works. After an unexpected power loss, the syslog pipeline could have been broken, which would also produce zero alerts. The positive control proved the pipeline was working, so the only reason the SIEM01 alerts disappeared was the tuning rule.

### 5.3 Incidental finding: vulnerable OpenSSH version banner on SIEM01

While reviewing the Snort alerts on the LAN interface, I found an alert not related to the attack:

| Field | Value |
|---|---|
| Time | 2026-11-16 23:49:29 (+03) |
| Signature | `1:2072752` ET POLICY OpenSSH Vulnerable Version Banner Observed |
| CVE | [CVE-2026-123158](https://www.cve.org/CVERecord?id=CVE-2026-123158) (CVSS 3.1: 8.1 High) |
| Source | SIEM01 (10.10.10.50), port 22 |
| Destination | 10.10.10.2, port 58137 (my laptop, VMware host adapter on the LAN) |

**Why Snort saw it:** this was my own SSH session to SIEM01 for administration. My laptop and SIEM01 are on the same LAN, so this traffic does not pass through pfSense. Snort saw it for the same reason as in 5.1 (promiscuous mode on the VMware virtual network).

**How Snort knew the version:** an SSH server sends a banner with its software name and version in clear text at the start of the connection, before encryption begins. Snort matched that version against a signature for CVE-2026-123158.

**Is it an attack?** No. The connection was mine. This is a **vulnerability finding**, not an intrusion.

**Is SIEM01 actually vulnerable?** According to the CVE record, the flaw affects sshd in OpenSSH before 10.6p2 on Linux **only when musl libc is used without PAM** (for example, Alpine Linux). SIEM01 runs Ubuntu, which uses glibc and enables PAM by default. This shows why version-based alerts must be checked for **exploitability**, not just the version number.

**Verification (done on 2026-11-17):**

```
$ ldd --version | head -n 1
ldd (Ubuntu GLIBC 2.39-0ubuntu8.12) 2.39
$ sudo grep -i "^UsePAM" /etc/ssh/sshd_config
UsePAM yes
```

SIEM01 uses glibc and has PAM enabled, so the vulnerable configuration (musl libc without PAM) does not apply. **Conclusion: not exploitable on SIEM01.** The alert is accurate about the version string, but not applicable to this host.

**Action:** keep SSH reachable only from the management network, and apply OpenSSH updates through the normal Ubuntu update process.

**Note:** the alerts at 2026-11-17 02:38:55 and 02:38:57 (+03) (`1:2010937:3`) came from an aborted test scan with a typo in the command (missing `-p`). They are not part of the attack.

## 6. MITRE ATT&CK Mapping

| Tactic | Technique | Detection Strategy | Evidence |
|---|---|---|---|
| Discovery (TA0007) | T1046 Network Service Discovery | [DET0376](https://attack.mitre.org/detectionstrategies/DET0376) | Snort `122:5` (TCP Filtered Portscan), `1:2018489` (ET SCAN NMAP OS Detection Probe), `1:2010935/36/37/39` and `1:2002910` (suspicious inbound to database and VNC ports); Wazuh rules 20101 and 20151 |

**Why T1046 and not T1595:** I also considered T1595 Active Scanning (Reconnaissance, TA0043), which describes scanning internet-facing infrastructure before any network access exists. I chose T1046 because, in this lab's threat model, the attacker already has a network path to the corporate LAN through FW01 and is mapping the services of internal hosts — which is Discovery, not pre-compromise Reconnaissance.

**Strongest evidence:** `122:5` detects the scanning behavior itself, regardless of the tool. `1:2018489` adds tool attribution, because it is specific to nmap OS detection.

**Detection coverage vs. MITRE analytic:** DET0376 includes analytic AN1057, which detects the process performing the scan by correlating process creation, socket connections, and sequential probing of destination IPs. That analytic applies to the host running the scan. In this scenario, the scan came from KALI, which is not monitored, so detection happened at the **network layer** (Snort) instead. If an attacker scanned from a compromised, monitored host such as WS01, Sysmon Event ID 1 (process creation) and a burst of Event ID 3 (network connections) would support host-based detection.

## 7. Recommendations

| # | Type | Observation | Recommendation | MITRE |
|---|---|---|---|---|
| 1 | Prevent | Windows Firewall on WS01 left nothing exposed, so the scan revealed nothing. In Phase 1, however, the pfSense web interface (port 80) was reachable from the ATTACKER network. | Disable or block every port and service that is not needed (for example, RDP 3389 if unused, and the pfSense web interface from untrusted networks). Enforce the Windows Firewall baseline on all hosts through Group Policy, not just WS01. | M1042 Disable or Remove Feature or Program |
| 2 | Prevent | Snort ran in IDS mode only (alert, no blocking). This was intentional, so the attack scenarios could run, but in a real environment the scan would continue unhindered. | Run Snort in IPS mode for high-confidence signatures, but only **after** tuning false positives. In this scenario, an untuned IPS would have blocked our own Velociraptor traffic (5.1), cutting off the DFIR tool. | M1031 Network Intrusion Prevention |
| 3 | Prevent | The firewall rule allowed the ATTACKER network to reach the entire LAN on all ports, which is what made the attacker's network path possible. | Segment the network so sensitive hosts are reachable only from the networks and ports that need them. In real environments, use Network Access Control (NAC, for example 802.1X) to stop unauthorized devices from joining the internal network. | M1030 Network Segmentation |
| 4 | Detect | WS01 recorded nothing about the scan, because Windows Firewall dropped the packets and dropped-packet logging was disabled. Detection relied entirely on the network sensor. | Enable dropped-packet logging (audit "Filtering Platform Packet Drop", Event ID 5152, or the Windows Firewall log) and forward it to Wazuh, with filtering to control the volume. This adds host-level visibility if the network sensor misses a scan. | DET0376 |
| 5 | Detect | Detection worked only at the network layer, because the scan came from an unmonitored attacker host. | Cover the host-based analytics in DET0376: **AN1057** on Windows (Sysmon Event ID 1 + bursts of Event ID 3) and **AN1058** on Linux (auditd, plus NetFlow from pfSense). Test AN1057 in a future scenario by scanning from a compromised, monitored host such as WS01. | DET0376 (AN1057, AN1058) |
| 6 | Remediate | Snort flagged a vulnerable OpenSSH banner on SIEM01 (CVE-2026-123158). Verification showed the flaw does not apply (glibc + PAM). | Keep OpenSSH updated through the normal Ubuntu update process, and keep SSH reachable only from the management network. | M1051 Update Software |

## 8. Lessons Learned

**1. False positives can come from your own tools.**
I had heard the term "false positive" many times, but this was the first time I faced one in practice, and the cause was an important tool we rely on: Velociraptor. I was surprised to see an IDS event coming from our own server instead of the attacker. Investigating it taught me to check the raw log, identify the root cause, and then tune the alert narrowly instead of ignoring it. This was also my first experience with alert tuning: Claude wrote the initial rule and explained it, and I applied, modified, and tested it.

**2. Absence of evidence is not evidence of absence.**
After the tuning rule was in place, zero alerts from SIEM01 could mean the rule worked, or that the syslog pipeline was broken (especially after an unexpected power loss). I ran a positive control, a scan that should definitely generate alerts, to prove the pipeline was working. Only then could I conclude that the rule was the reason for the silence.

**3. Review and test before you trust a rule.**
Reviewing the rules file with `tail` before restarting Wazuh caught my syntax mistakes, such as `?` instead of `/` in the closing `</description>` tag, which would have stopped wazuh-manager from starting. Testing with `wazuh-logtest` then proved the logic: the rule silenced only the false positives and still allowed real attack alerts and similar IDs through.

**4. Know the limits of your lab, and document them.**
Snort saw internal LAN traffic only because the VMware virtual network behaves like a hub for a promiscuous adapter. On a real switched network, the IDS would need a SPAN port or a TAP to see that traffic. I learned to document these limits, so the results are not presented as stronger than they would be in a real environment.

## 9. Evidence

### Screenshots

| # | Screenshot | What it shows |
|---|---|---|
| 1 | `05-s1-01-nmap-kali-ws01.png` | nmap command on KALI with start/end timestamps (23:15:55 – 23:17:49) and the result: 1,000 filtered ports, OS detection failed |
| 2 | `05-s1-02-snort-alerts-attacker.png` | Snort alerts on the ATTACKER interface during the scan: database-port signatures, `122:5` portscan, and `1:2018489` OS detection |
| 3 | `05-s1-03-wazuh-unexpected-alert.png` | Wazuh events showing the scan alerts (rule 20101) and the unexpected `120:3:1` alert from SIEM01 |
| 4 | `05-s1-04-rule-typo-in-nano.png` | First version of rule 100100 in `local_rules.xml`, with the `<?description>` typo caught before restart |
| 5 | `05-s1-05-logtest-v1-fp-suppressed.png` | wazuh-logtest: SIEM01 `120:3:1` matched rule 100100 (level 0) |
| 6 | `05-s1-06-logtest-v1-nmap-alert.png` | wazuh-logtest: the nmap alert still generated rule 20101 |
| 7 | `05-s1-07-logtest-v1-kali-alert.png` | wazuh-logtest: the same `120:3:1` from KALI still generated rule 20101 |
| 8 | `05-s1-08-snort-openssh-cve.png` | Snort `1:2072752` OpenSSH banner alert (CVE-2026-123158) from SIEM01:22 to my laptop |
| 9 | `05-s1-09-logtest-v2-120-18-suppressed.png` | All four SIEM01 services active after the power loss, and wazuh-logtest: `120:18:1` from SIEM01 matched rule 100100 |
| 10 | `05-s1-10-logtest-v2-similar-id-alert.png` | wazuh-logtest: the similar ID `120:3:10` still generated rule 20101 (proves the `$` anchor) |
| 11 | `05-s1-11-live-snort-120-18.png` | Live test: Snort generated `120:18` from SIEM01:8000 between 02:32:20 and 02:32:46, after the Velociraptor service restart |
| 12 | `05-s1-12-live-wazuh-suppressed.png` | Live test: Wazuh showed no alerts from SIEM01 in the same window |
| 13 | `05-s1-13-kali-history-positive-control.png` | KALI terminal: two mistyped commands (02:38) and the positive-control scan (02:39:16) |
| 14 | `05-s1-14-wazuh-positive-control.png` | Positive control in Wazuh: 10 alerts from KALI, including rule 20151 (level 10) |
| 15 | `05-s1-15-siem01-glibc-pam-check.png` | SIEM01 uses glibc 2.39 and `UsePAM yes`, so CVE-2026-123158 does not apply |
| 16 | `05-s1-16-cve-record-CVE-2026-123158.png` | CVE record: affects OpenSSH before 10.6p2 on Linux only with musl libc and without PAM (CVSS 3.1: 8.1 High) |

### Raw evidence

All files are listed with their SHA256 hashes in `evidence-hashes.txt`. The nmap output was hashed on KALI before transfer, and the rule file on SIEM01 before transfer; the hashes on the laptop match.

| File | Source | SHA256 | What it contains |
|---|---|---|---|
| `nmap-ws01.nmap` | KALI `~/scenario1` | `18305EF2…6395C08` | nmap output (normal format) |
| `nmap-ws01.xml` | KALI `~/scenario1` | `219EB5C0…6DBFABF` | nmap output (XML) |
| `nmap-ws01.gnmap` | KALI `~/scenario1` | `E8CADEB2…61DFE4E` | nmap output (grepable) |
| `snort_logs_2026-11-16-23-21-47_em2.tar.gz` | pfSense Snort Alerts (ATTACKER, em2) | `45F58591…2EA7A403` | Snort alert log exported at 23:21 |
| `wazuh-ids-alerts-2026-11-16-2300-to-2026-11-17-0300.csv` | Wazuh Threat Hunting, `rule.groups:ids` | `ED982B8F…C1FEDDB6` | 122 Snort alerts: 19 from the attack, 85 Velociraptor false positives, OpenSSH banner, Snort startup messages, aborted scan, positive control |
| `local_rules.xml` | SIEM01 `/var/ossec/etc/rules/` | `C36118A0…95A59F62` | Final version of tuning rule 100100 |
