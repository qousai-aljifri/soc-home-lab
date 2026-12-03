# Scenario 2: Brute Force against RDP (T1110)

**Date:** 2026-11-18 / 19 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: scenarios/02-rdp-brute-force.md · Kill chain step 2 of 5

## 1. Summary

Building on Scenario 1, where the attacker's scan of WS01 found every port filtered, I simulated a brute-force attack (T1110) from the attacker machine (KALI, `10.10.99.10` on the ATTACKER network) against the Windows 11 workstation WS01 (`10.10.10.21`) after a labeled configuration change exposed SMB and RDP. I first attempted to brute-force SMB, but it failed due to incompatibility with Windows 11's modern SMB signing and encryption, so I pivoted to RDP, which succeeded against a weak local account. Wazuh detected the attack after multiple failed logons within a short time frame, and I then wrote a custom correlation rule to confirm the successful compromise. Snort (network) and the Velociraptor agent on WS01 (host) independently confirmed the attack. As a result, the attacker gained a foothold on WS01 as the local user `victim` — the starting point for Scenario 3.

## 2. Environment

The attacker controls KALI (10.10.99.10) on a separate, untrusted network segment (ATTACKER, 10.10.99.0/24) that can reach the corporate LAN through the pfSense firewall (FW01). Snort monitors both FW01 interfaces in IDS mode (alert only, no blocking). All five scenarios are one continuous intrusion by the same attacker; each scenario starts from what the attacker gained in the previous one. Configuration changes I made to enable a scenario are labeled **Lab setup** and are not attacker activity.

| Role | Host | IP | Notes |
|---|---|---|---|
| Attacker | KALI | `10.10.99.10` | ATTACKER network |
| Target | WS01 | `10.10.10.21` | Windows 11 LTSC, domain-joined |
| Domain Controller | DC01 | `10.10.10.10` | AD DS + DNS (soclab.local) |
| Sensor | FW01 | `10.10.10.1` | pfSense + Snort (IDS mode) |
| Sensor | SIEM01 | `10.10.10.50` | Ubuntu Server — Wazuh (all-in-one) + Velociraptor |

**Lab setup (not attacker activity):**
- Windows 11 blocks inbound SMB and RDP by default. To make the attack observable, I intentionally enabled both services on WS01 (firewall rules on the Domain profile, `fDenyTSConnections = 0`).
- I created a local test account `victim` with a weak password and set the account lockout policy to Never.
- I added `victim` to the Remote Desktop Users group so that the brute-forced credential could open an RDP session.
- In a real environment, this exposure is exactly what the mitigations in section 7 are meant to prevent.

## 3. Attack

### Phase 1 — SMB (failed)

I first tried to brute-force SMB (port 445) using nxc and hydra. Both failed — nxc returned NETBIOS connection timeouts, and hydra returned `invalid reply from target`. The reason was Windows 11 (Build 26100) enforcing SMB signing and modern encryption, which the brute-force tools could not negotiate. To make sure the problem was the tool and not the network, I tested with `smbclient -L` and `nmap -p 445` — both reached WS01 fine. So the service was reachable; the attack tools just could not complete the SMB handshake.

### Phase 2 — RDP (succeeded)

At 2026-11-18 10:15:56 (+03) I ran:

```
hydra -L users.txt -P passwords.txt rdp://10.10.10.21 -t 4 -W 3
```

- `users.txt` had 5 names: administrator, admin, victim, qusai, test.
- `passwords.txt` had 7 common passwords, with the correct one in position 6.
- I used `-t 4` because RDP does not handle many parallel connections, and `-W 3` to wait 3 seconds between attempts so the target could respond.

The attack finished at 10:16:21 (+03) and succeeded on `victim:P@ssword123`. Before `victim` had RDP rights, hydra reported *"account valid but not active for remote desktop"* for both `Administrator` and `victim`. For `victim`, this meant the credential was correct but the account could not yet open a session. For `Administrator`, hydra's message does not mean a usable account: the built-in Administrator on WS01 is **disabled** (`Enabled = False`, verified on 2026-11-25), so the attacker gained no admin access from this step. A second round of RDP logons followed on 2026-11-19 around 00:42 (+03).

**Output of this scenario:** the credential `victim` / `P@ssword123` and an RDP session on WS01 — a standard-user foothold, not an admin or domain account.

## 4. Detection

I checked the alerts in Wazuh and filtered by the source IP `10.10.99.10`, which returned 166 alerts from the attack. Wazuh detected it with four rules:

| Rule | Level | Meaning |
|---|---|---|
| 60122 | 5 | Each single failed logon (event 4625). High volume. |
| 60204 | 10 | Built-in correlation: multiple failed logons from the same source in a short time. Wazuh mapped it to MITRE Brute Force. |
| 92657 | 6 | A successful remote logon (event 4624) for victim, logon type 3. |
| 100200 | 12 | A custom correlation rule I wrote myself (see below). |

The successful logon appears as **logon type 3** (network), not 10, because RDP uses Network Level Authentication (NLA): the credential is validated over the network before the interactive session starts.

All the usernames I tried (admin, victim, qusai, test) showed up in the `targetUserName` field from the same IP, which gives a clear map of what the attacker was guessing.

**Snort.** On the network side, Snort raised `1:2012709 ET POLICY MS RDP Admin Login` from 10.10.99.10 at 2026-11-19 00:42 (+03), during the second round of RDP logons.

### Custom rule 100200

I wrote this rule to turn the whole attack into one clear alert. It fires only when a successful remote logon (92657) comes after a brute-force burst (60204) from the **same source IP** within 5 minutes. I used `if_sid`, `if_matched_sid`, and `same_field` on `win.eventdata.ipAddress`. My first version failed with `frequency=1`; I found the error myself in `ossec.log` (frequency must be higher than 1), fixed it to 2, and the rule worked on the first live test. This single level-12 alert replaces having to read 166 separate alerts to understand that the attack succeeded.

```xml
<group name="local,authentication,correlation,">
  <rule id="100200" level="12" frequency="2" timeframe="300">
    <if_sid>92657</if_sid>
    <if_matched_sid>60204</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>Brute force SUCCEEDED: RDP logon for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress) after brute force</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_success,pci_dss_11.4,</group>
  </rule>
</group>
```

## 5. Investigation & Findings

After detection, I moved to host-level investigation with Velociraptor to confirm the attacker actually got in. I ran the `Windows.EventLogs.RDPAuth` artifact on WS01 (276 rows). The key evidence was **Event ID 1149** (TerminalServices-RemoteConnectionManager): `RDP_INITIATION_SUCCESSFUL`, user victim, source 10.10.99.10. This is stronger than event 4624 alone, because it proves an actual RDP session was started, not just that the password was validated.

I also found an incidental artifact: WS01 logged my earlier failed SMB attempts as *"denied anonymous access"* from 10.10.99.10. This shows the attacker tried SMB before moving to RDP.

Three independent sources confirmed the same incident: Snort (network, `1:2012709`), Wazuh (SIEM, 60204 → 100200), and Velociraptor (host, Event 1149). This is defense in depth in detection — if one source misses the attack, the others still catch it.

## 6. MITRE ATT&CK Mapping

| Tactic | Technique | Detection Strategy | Evidence |
|---|---|---|---|
| Credential Access (TA0006) | T1110 Brute Force | Burst of failed logons (4625) from one source, followed by a success (4624) from the same source; RDP session start (1149) | Wazuh 60204 (`rule.mitre.id = T1110`) → 100200; Velociraptor 1149; Snort `1:2012709`; hydra history |

Wazuh classified the activity as T1110 Brute Force directly in the alert metadata (`rule.mitre.id = T1110`, tactic Credential Access), so I use the parent technique here rather than guessing a sub-technique. In this kill chain, its effect was Initial Access to WS01.

## 7. Recommendations

| # | Type | Observation | Recommendation | MITRE |
|---|---|---|---|---|
| 1 | Prevent (chain-breaker) | Local account lockout was set to Never | Enable an account lockout policy | M1036 Account Use Policies |
| 2 | Prevent (chain-breaker) | RDP/SMB used single-factor authentication | Require MFA for remote access | M1032 Multi-factor Authentication |
| 3 | Prevent (chain-breaker) | A weak password allowed quick success | Enforce a strong password policy | M1027 Password Policies |
| 4 | Prevent | RDP/SMB were exposed on a workstation | Restrict remote access (segmentation / VPN) | M1035 Limit Access to Resource Over Network |
| 5 | Detect | 166 low-level alerts hid a single success | Correlate failure bursts with a following success from the same source (rule 100200) | M1047 Audit |

Recommendations 1–3 are chain-breakers: any one of them stops the attacker from gaining the foothold that every later scenario depends on.

## 8. Lessons Learned

- I learned that attack tools can fail for technical reasons (SMB signing on Windows 11), not because the target is secure. I should always confirm with a second tool before concluding — smbclient and nmap proved the service was actually reachable.
- I wrote my first Wazuh correlation rule in this scenario. I learned how `if_matched_sid` and `same_field` link two separate events by the same source IP.
- I found the `frequency=1` error myself by reading `ossec.log`. wazuh-logtest only checks XML syntax, not logic errors like this — the real test is restarting the manager and watching the log.
- Pivoting between protocols (SMB to RDP) is a normal part of an attack. The same credential attack can target more than one service.

## 9. Evidence

| Screenshot | What it shows |
|---|---|
| `05-s2-01-ws01-smb-rdp-enabled.png` | Lab setup: SMB/RDP enabled, ports 445/3389 listening |
| `05-s2-01b-victim-account-lockout.png` | Lab setup: `net accounts` (lockout = Never) and creation of the victim account |
| `05-s2-02-hydra-rdp-bruteforce.png` | hydra RDP brute force (Administrator message + victim success) |
| `05-s2-03-wazuh-4625-dashboard.png` | 119 failed logons + MITRE Brute Force classification |
| `05-s2-04-wazuh-events-table.png` | rules 60122 + 60204, attacker usernames from 10.10.99.10 |
| `05-s2-04b-wazuh-60204-json.png` | rule 60204 JSON: `rule.mitre = T1110 Brute Force` |
| `05-s2-05-wazuh-4624-success.png` | successful logon (92657) for victim, 6 hits |
| `05-s2-06b-rule-100200-source.png` | custom rule 100200 source in local_rules.xml |
| `05-s2-06c-frequency-error.png` | ossec.log: invalid frequency error (found and fixed by me) |
| `05-s2-06-wazuh-correlation-rule-100200.png` | custom correlation rule fired (level 12) |
| `05-s2-07-velociraptor-rdpauth-victim.png` | Event 1149 RDP session initiated |
| `05-s2-08-kali-hydra-history.png` | attacker command history |

Raw evidence (`evidence\scenario-2\`, SHA256 for each file in `evidence-hashes.txt`):

| File | Source | What it contains |
|---|---|---|
| `wazuh-alerts.csv` | Wazuh | Alerts 60122 / 60204 / 92657 / 100200 from 10.10.99.10 |
| `ws01-eventlogs.csv` | WS01 | Security events 4625 / 4624 for the attack window |
| `velociraptor-rdpauth.csv` | Velociraptor | `Windows.EventLogs.RDPAuth` results, including Event 1149 |
| `scenario2-hydra-history.txt` | KALI | Attacker command history |
| `local_rules.xml` | SIEM01 | Custom rules 100100 + 100200 |
