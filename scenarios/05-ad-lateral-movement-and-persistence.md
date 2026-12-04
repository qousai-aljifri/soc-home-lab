# Scenario 5: Kerberoasting → Lateral Movement (PsExec) → Persistence (T1558.003 → T1021.002 + T1569.002 → T1053.005 + T1547.001)

**Date:** 2026-12-02 / 12-03 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: scenarios/05-ad-lateral-movement-and-persistence.md · Kill chain step 5 of 5

## 1. Summary

Building on scenario 4, where the attacker obtained a domain credential for `ahmed` (recovered as a cached MsCacheV2 credential; see that scenario's output), I ran the final, merged stage of the intrusion: three Active Directory post-exploitation techniques in one defensive scenario — (1) Kerberoasting the `svc_sql` service account (T1558.003), (2) lateral movement from WS01 to WS02 with PsExec using that service account (T1021.002 + T1569.002), and (3) establishing persistence on WS02 via a scheduled task and a registry Run key (T1053.005 + T1547.001).

The success criterion for this scenario, as for the whole phase, is **detection, analysis, and documentation — not exploitation success**. All three techniques were detected and documented. The clearest contrast in this scenario is between native and custom detection: the lateral-movement and persistence stages were caught by **built-in Wazuh rules** (92650 at level 12, and 60228 with native MITRE mapping) with no custom rule required, while the Kerberoasting stage exposed the single strongest finding of the whole lab.

That finding is a **SIEM classification gap**: Windows Security Event **4769** (the decisive Kerberoasting telemetry) does reach Wazuh, but the built-in rule 92651 classifies it at **level 0**, so it creates no alert and never appears in the dashboard. My custom rule 100500 was chained to the wrong parent rule (60100), so it never fired during the attack. In Phase 6 I re-parented it to 60106/92651, validated it with `wazuh-logtest`, and a live positive control on 2026-12-04 fired 100500 at level 12. During the attack itself, the decisive detection therefore came from the **domain controller itself** (Event 4769, RC4) and, at the network layer, from a Snort signature that fired at the right time and source but **misclassified the technique**. As a result, the attacker gained the `svc_sql` password, code execution on WS02, and persistence on WS02 — the final output of the kill chain.

## 2. Environment

The attacker controls KALI (10.10.99.10) on a separate, untrusted network segment (ATTACKER, 10.10.99.0/24) that can reach the corporate LAN through the pfSense firewall (FW01). Snort monitors both FW01 interfaces in IDS mode (alert only, no blocking). All five scenarios are one continuous intrusion by the same attacker; each scenario starts from what the attacker gained in the previous one. Configuration changes I made to enable a scenario are labeled **Lab setup** and are not attacker activity.

| Role | Host | IP | Notes |
|---|---|---|---|
| Attacker | KALI | 10.10.99.10 | ATTACKER network; all activity via RDP into WS01 or directly against DC01 through FW01 |
| Foothold | WS01 | 10.10.10.21 | Windows 11 Enterprise LTSC 2024 (Build 26100), domain-joined; compromised in scenarios 2–4 |
| Target (lateral) | WS02 | 10.10.10.22 | Windows 11 Enterprise LTSC 2024 (Build 26100), domain-joined; lateral-movement and persistence target |
| Domain / DC | DC01 | 10.10.10.10 | soclab.local; issues the Kerberos service ticket (Event 4769) |
| Sensors | FW01 (Snort), SIEM01 (Wazuh + Velociraptor) | 10.10.10.1 / 10.10.10.50 | Snort IDS; Wazuh 4.14 + Sysmon telemetry; Velociraptor DFIR |
| Service account | `svc_sql` | — | Domain service account with SPN `MSSQLSvc/DC01.soclab.local:1433` |

**Lab setup (not attacker activity):**
- **`ahmed` credential for Kerberoasting (Decision 3).** Kerberoasting only requires any valid domain authentication. Scenario 4's realistic output for `ahmed` was a cached **MsCacheV2** credential, which is crackable only offline. To keep the lab simple and keep the focus on detection, I completed the Kerberoasting step using `ahmed`'s known lab password (`Welcome@2026`), while documenting honestly that a real attacker would either crack the MsCacheV2 offline or obtain an NTLM hash with a build-compatible tool. This is a labeled convenience, not an attacker capability.
- **`svc_sql` is a local Administrator on WS02 (Decision 4).** I added `SOCLAB\svc_sql` to the local Administrators group on WS02 (`Add-LocalGroupMember`). This models a very common real-world misconfiguration: a service account over-privileged across machines, which is exactly what makes PsExec lateral movement possible.
- **Inbound SMB opened on WS02.** I enabled the File and Printer Sharing firewall group on WS02 (`Enable-NetFirewallRule -DisplayGroup "File and Printer Sharing"`) so the PsExec SMB connection could reach the target. Without it, PsExec failed with `network path not found`.
- **`svc_sql` SPN.** Confirmed as `MSSQLSvc/DC01.soclab.local:1433` and configured to allow RC4, which is why the service ticket came back RC4-encrypted (`msDS-SupportedEncryptionTypes`).
- **Velociraptor client + pre-attack baseline on WS02 (Decision 5).** Before any attack, I installed the Velociraptor client on WS02 (the same MSI built with `Server.Utils.CreateMSI`, transferred from SIEM01 over a temporary web server and installed with `msiexec /i`) and captured a baseline: scheduled tasks = 225, Run keys clean (`SecurityHealth`, `VMware User Process`, `msedge_cleanup`). This baseline is the reference for the persistence diff later in this scenario.
- **DC01 agent tuning (did not resolve the gap).** In an attempt to fix the 4769 ingestion problem, I added an explicit localfile subscription `<query>Event/System[EventID=4769]</query>` to the Wazuh agent's `ossec.conf` on DC01. It had no effect, because the event was already being ingested (see §5, Finding 1).
- **Attack commands** for all three techniques were taken from an external educational source (Atomic Red Team / tool documentation). My role was detection and analysis, not authoring offensive commands.

## 3. Attack

All attacker activity originated from KALI (10.10.99.10): the Kerberoasting request was sent from KALI to DC01 through FW01, and the lateral-movement and persistence commands were run inside the RDP session on WS01 (the foothold) and from there onto WS02. No attacker action was run from a VM console.

**Technique 1 — Kerberoasting (T1558.003).** From KALI, authenticated as `ahmed`, I requested a Kerberos service ticket for the SPN registered to `svc_sql` using a tool's built-in Kerberoasting function against DC01 (LDAP + Kerberos, port 88). The tool returned a `$krb5tgs$23$...` ticket for `svc_sql` — the `$23$` marks it as RC4-encrypted, the crackable form. The request was run with an SMB-less option to reduce footprint (an authentic tradecraft choice). From the attacker's perspective, the output is an offline-crackable service-account ticket; in a real engagement it would be fed to a cracking tool to recover the `svc_sql` password.

**Technique 2 — Lateral Movement with PsExec (T1021.002 + T1569.002).** At approximately 23:30 (+03) on 2026-12-02 (the exact time is preserved in the WS02 Event 7045 and 4624 timestamps), from the RDP session on WS01 and holding valid `svc_sql` credentials, I used Sysinternals **PsExec** to execute against WS02:

```
PsExec.exe \\10.10.10.22 -u SOCLAB\svc_sql -p <redacted> -accepteula cmd
```

This returned an interactive command shell on WS02. Two implementation details mattered: the username had to be in domain form `SOCLAB\svc_sql` (a bare `svc_sql` is treated as a local account and fails), and inbound SMB had to be open on WS02 (the labeled Lab setup above). PsExec works by copying a service binary (`PSEXESVC.exe`) to the target over the ADMIN$ share and starting it as a Windows service — which is why this stage maps to both Remote Services: SMB/Windows Admin Shares (T1021.002) and System Services: Service Execution (T1569.002). From the attacker's perspective, the result is SYSTEM-level code execution on a second host.

**Technique 3 — Persistence (T1053.005 + T1547.001).** From the PsExec shell on WS02, run as SYSTEM (`PsExec -s`, which was necessary because the `svc_sql` token was not elevated and `schtasks` otherwise failed with Access denied), I established two persistence mechanisms, taken from the educational source:

```
schtasks /create /tn "T1053_005_onlogon" /sc onlogon /tr "cmd.exe /c calc.exe" /ru SYSTEM /f
REG ADD "HKCU\...\CurrentVersion\Run" /V "Atomic Red Team" /t REG_SZ /D "notepad.exe" /F
```

The scheduled task `T1053_005_onlogon` was created at 02:27 (+03) to run `calc.exe` at every logon as SYSTEM (T1053.005). The Run key `Atomic Red Team` → `notepad.exe` was added at 02:34 (+03) (T1547.001); because `reg.exe` ran as SYSTEM, the value landed under `HKU\.DEFAULT` rather than a real user hive — an honest artifact of running the command as SYSTEM. Both payloads (`calc.exe`, `notepad.exe`) are harmless placeholders standing in for a real persistence payload.

**Output of this scenario.** The attacker ended the kill chain with the `svc_sql` service-account credential, SYSTEM-level execution on WS02, and two persistence footholds on WS02. This is the final output of the intrusion; the full timeline and incident report are produced in the closing conversation (5.6).

## 4. Detection

This scenario is the clearest demonstration in the lab of **native detection versus a visibility gap**. The lateral-movement and persistence stages were caught by built-in Wazuh rules with no custom rule needed; the Kerberoasting stage was caught only at the domain controller and (partially, misclassified) at the network layer, because its key event is not ingested by the SIEM.

**Technique 1 — Kerberoasting (T1558.003).**
- **DC01 Event 4769 — the decisive evidence.** The domain controller logged Event 4769 (Kerberos service-ticket request) for the `svc_sql` service, with **Ticket Encryption Type 0x17 (RC4)** and Client Address `::ffff:10.10.99.10` (KALI), at 2026-12-02 17:04:42 (+03). RC4 for a service ticket is the canonical Kerberoasting signal. This was confirmed directly in the DC01 Event Viewer. ✅
- **Snort — right signal, wrong label.** Snort generated `1:2019922 ET EXPLOIT Possible GoldenPac Priv Esc in-use` (priority 1) from 10.10.99.10 to DC01:88 at the time of the attack. The timing and source are correct, but the **technique label is wrong** — the actual activity was Kerberoasting, not GoldenPac. Alongside it, the usual `http_inspect` noise (`120:18` / `120:3`) appeared on port 88, a known false positive on Kerberos traffic.
- **Wazuh custom rule 100500 — correct but silent.** I authored rule 100500 (level 12): `eventID 4769` + `ticketEncryptionType 0x17`, with an exception for `krbtgt` and machine accounts. It **did not fire live** during the attack because it was chained to the wrong parent rule; after the Phase 6 fix it fires (see §5, Finding 1).

**Technique 2 — Lateral Movement with PsExec (T1021.002 + T1569.002).** Unlike 4769, **all of this stage's telemetry reached Wazuh.**
- **WS02 Event 7045** — a new service `PSEXESVC` was installed (`%SystemRoot%\PSEXESVC.exe`, LocalSystem, created by `SOCLAB\svc_sql`). ✅
- **WS02 Event 4624 type 3** — network logon for `svc_sql`, with `Workstation Name: WS01` (the source) and Elevated Token = Yes. ✅
- **Wazuh native rule 92650, level 12 — fired automatically.** The built-in rule *"New Windows Service Created to start from windows root path. Suspicious event as the binary may have been dropped using Windows Admin Shares"* fired at level 12 with no tuning. (Legitimate service installs fire 61138 at level 5.) Its logic — a service running from the Windows root with a binary delivered over Admin Shares — is exactly the logic of a hand-written PsExec rule, so no custom rule was warranted.
- **Supporting Wazuh rules:** 92652 (Successful Remote Logon via NTLM — possible Pass-the-Hash) for the authentication, 67017 (ADMIN$ / network share access), 67027 (process created), 67028 (special privileges assigned).

**Technique 3 — Persistence (T1053.005 + T1547.001).** Also fully covered natively.
- **WS02 Event 4698** — scheduled task `\T1053_005_onlogon` created by SYSTEM, matched Wazuh rule **60228 (level 4)**, which is natively mapped to `rule.mitre.id T1053`. ✅
- **WS02 Sysmon Event 13** — registry value set, `RuleName: T1060,RunKey`, Image `reg.exe`, TargetObject `...\Run\Atomic Red Team` = `notepad.exe`. The Sysmon config itself classified this as a Run-key modification. ✅
- **Velociraptor baseline diff** — re-running the TaskScheduler collection on WS02 surfaced the anomalous task `\T1053_005_onlogon` (outside `\Microsoft\`, principal S-1-5-18/SYSTEM, action cmd → calc). The raw task count fluctuated (248 vs the 225/226 baseline) due to Windows' own automatic tasks, so the detection value is in **spotting the anomalous task**, not in the raw count difference.
- **Microsoft Defender (found later, in the 5.6 Hayabusa timeline).** At 2026-12-03 02:25:34 (+03), Defender on WS02 flagged the `schtasks /create ... T1053_005_onlogon` command line as `Trojan:Win32/Commando.C!ml` (Severe, Event 1116). The task was still created at 02:27, so this was **detection without prevention**.

Detection chain for the stages that worked: host event (7045 / 4624 / 4698 / Sysmon 13) → Wazuh agent → decoder → rule → alert. For Kerberoasting, the event was ingested but classified at level 0, so no alert was raised (see §5).

## 5. Investigation & Findings

**Finding 1 — Event 4769 reached Wazuh but was classified at level 0 (the strongest finding).** The Kerberoasting attack succeeded and the decisive event (4769, RC4) was generated correctly on DC01. No alert appeared in Wazuh, and custom rule 100500 never fired. During the scenario I treated this as an ingestion gap, and I added an explicit 4769 subscription on the DC01 agent, which had no effect. The real cause was found in Phase 6, during a configuration review before publishing:

1. **Rule chain** — Event 4769 is matched by 60000 → 60106 → **92651**, and 92651 has **level 0**. Level 0 means the event is processed but never becomes an alert, so it is invisible in the dashboard.
2. **Wrong parent** — rule 100500 used `if_sid 60100`, which 4769 never passes through, so the rule could not match.
3. **Overstated test** — the earlier claim that `wazuh-logtest` validated 100500 was too strong. logtest decodes a pasted eventchannel event as `json`, so the Windows rules never run. A proper test required temporarily pointing rule 60000 at the `json` decoder.
4. **Fix and validation** — I re-parented 100500 to `60106, 92651`. In logtest, an RC4 ticket now hits 100500 (level 12), while AES, `krbtgt` and machine-account tickets stay at 92651 (level 0). A live positive control on 2026-12-04 (`klist get MSSQLSvc/DC01.soclab.local:1433` as `ahmed` on WS01) fired 100500 at level 12 in Wazuh.

**Root cause:** a detection-engineering error (wrong parent rule) combined with a native rule that classifies 4769 at level 0. It was not an ingestion problem. The practical lesson: **an event that reaches the SIEM is not the same as an alert**. Check the rule chain and levels with a real positive control before concluding that data is missing.

**Finding 2 — a network signature can misclassify the technique.** Snort's only relevant alert for the Kerberoasting request was `ET EXPLOIT Possible GoldenPac Priv Esc in-use`. The timing (attack time), source (10.10.99.10), and destination (DC01:88) are all correct, but the labeled technique is wrong — this was Kerberoasting, not GoldenPac. Correlating the network signal with identity telemetry (4769 RC4 on the DC) is what resolves the true technique. The lesson: a single network signature is a timing/source indicator, not an authoritative technique label.

**Finding 3 — PsExec lateral movement is covered natively at level 12.** I had pre-written custom rule 100501 (keyed on `if_sid 67017` + ADMIN$ share name) to catch the lateral movement. During analysis I found it **redundant**: the built-in rule 92650 already fires at level 12 on the same underlying behavior (a service running from the Windows root, binary delivered over Admin Shares). My rule logic was sound — it matched the built-in's logic — but writing it added no coverage, so I retired it. The lesson: check the native ruleset before authoring a custom rule; sometimes the right engineering decision is to delete your own rule.

**Finding 4 — custom escalation of a persistence task needs field tuning.** I wrote custom rule 100502 to escalate any scheduled task created outside `\Microsoft\` to level 12 (`if_sid 60228` + a negated `taskName` match on `^\\Microsoft\\`). It **did not fire** — the Phase 6 review found three defects: the type was misspelled (`prce2`), the pattern had a trailing space, and the rule had no working parent. Rather than keep iterating (we had agreed on a single attempt here, to keep the focus on detection), I closed it as a **tuning recommendation** and retired it. The persistence was already detected natively (4698 → 60228 with MITRE mapping, plus Sysmon 13), so this is an enhancement, not a gap.

**Finding 5 — baseline value is in the anomaly, not the count.** The Velociraptor scheduled-task count on WS02 fluctuated between the 225-task baseline and 248 after the attack, purely because Windows creates and removes its own tasks over time. Chasing the raw delta would have been misleading; the signal was the single anomalous task (`\T1053_005_onlogon`, outside `\Microsoft\`, SYSTEM, cmd → calc). A baseline is a tool for spotting the anomalous entry, not for matching exact counts.

**Implementation notes (honest record).**
- RC4 (0x17) came back automatically because `svc_sql`'s `msDS-SupportedEncryptionTypes` permits it. Forcing AES and disabling RC4 for service accounts is the chain-breaking recommendation here.
- PsExec with a domain account requires the `DOMAIN\user` form; a bare `user` is treated as local and fails with "username or password incorrect". `network path not found` meant inbound SMB was blocked on the target (fixed by enabling File and Printer Sharing).
- `schtasks /create` as `svc_sql` (non-elevated token) failed with Access denied; running via `PsExec -s` (SYSTEM) or `/ru SYSTEM /f` resolved it.

**Ingestion pattern (corrected).** All relevant events reached Wazuh, including 4769. The difference was classification: 4769 lands on a level-0 native rule, so it was silent until a correctly chained custom rule (100500) raised it to level 12.

## 6. MITRE ATT&CK Mapping

| Tactic | Technique | Detection Strategy | Evidence |
|---|---|---|---|
| Credential Access (TA0006) | T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting | Domain controller Event 4769 with RC4 encryption type (0x17) for a service account; correlate with network Kerberos traffic | DC01 Event 4769 (RC4), 17:04:42 (+03); Snort 1:2019922 (misclassified); Wazuh custom rule 100500 (level 12 after the Phase 6 fix, validated live; Finding 1) |
| Lateral Movement (TA0008) | T1021.002 Remote Services: SMB/Windows Admin Shares | Service-install event (7045) + network logon (4624 type 3) from a source workstation; service binary from Windows root via Admin Shares | WS02 Event 7045 (PSEXESVC) + 4624 type 3 (src WS01); Wazuh native rule 92650 (level 12) |
| Execution (TA0002) | T1569.002 System Services: Service Execution | Same service-install telemetry; service created by a non-admin service account | WS02 Event 7045; Wazuh rule 92650 |
| Persistence (TA0003) | T1053.005 Scheduled Task/Job: Scheduled Task | Scheduled-task creation event (4698) outside `\Microsoft\`; baseline diff; AV behavioral detection | WS02 Event 4698 (`\T1053_005_onlogon`); Wazuh rule 60228 (MITRE T1053); Velociraptor baseline diff; Defender 1116 |
| Persistence (TA0003) | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Registry Run-key modification via Sysmon Event 13 (no clear preventive mitigation; detection-led) | WS02 Sysmon Event 13 (`...\Run\Atomic Red Team`) |

T1021.002 and T1569.002 are mapped to the same PsExec action (binary over Admin Shares, started as a service); its tactical effect here was Lateral Movement. T1053.005 is placed under Persistence in this kill chain (onlogon trigger), consistent with the attacker's goal at this step.

## 7. Recommendations

| # | Type | Observation | Recommendation | MITRE |
|---|---|---|---|---|
| 1 | Prevent (chain-breaker) | The `svc_sql` service ticket was issued RC4-encrypted, making it offline-crackable | Force AES and disable RC4 for service accounts (`msDS-SupportedEncryptionTypes`); use long, random service-account passwords (or gMSA) so an offline crack is infeasible | M1041 Encrypt Sensitive Information · M1027 Password Policies |
| 2 | Detect (highest priority) | The decisive Kerberoasting event (4769) reached Wazuh but was classified at level 0, and custom rule 100500 had the wrong parent | Done in Phase 6: 100500 re-parented to 60106/92651 and validated with a live positive control. Keep a positive control for every custom rule, and review native level-0 rules for high-value events | M1047 Audit |
| 3 | Prevent (chain-breaker) | `svc_sql` was a local Administrator on WS02, enabling PsExec lateral movement | Remove service accounts from local Administrators; apply least privilege; restrict which accounts can log on to which hosts; block service accounts from interactive/network logon where not required | M1026 Privileged Account Management · M1018 User Account Management |
| 4 | Prevent | PsExec reached WS02 over SMB/ADMIN$ | Filter SMB between workstations (host firewall / segmentation); limit access to administrative shares | M1037 Filter Network Traffic · M1035 Limit Access to Resource Over Network |
| 5 | Detect | PsExec and the persistence task were caught by native rules; the Kerberoasting network signature was misclassified | Rely on host identity telemetry (4769 on the DC, 7045/4624 on the endpoint) as primary; treat network signatures as timing/source indicators and correlate rather than trust their technique label | M1047 Audit |
| 6 | Detect | Registry Run-key persistence (T1547.001) has no strong preventive mitigation; Defender detected the scheduled-task command but did not block it | Detection-led: Sysmon Event 13 on Run keys + periodic autostart baselining (Velociraptor); configure Defender to block (not only report) high-severity behavioral detections | M1040 Behavior Prevention on Endpoint |
| 7 | Remediate | Lab setup and attacker actions left WS02 weakened | Remove `svc_sql` from local Administrators on WS02, re-close inbound SMB, delete the scheduled task `T1053_005_onlogon` and the `Atomic Red Team` Run key, and remove the dropped PsExec/PSEXESVC artifacts (done in 5.6) | — |

Recommendations 1 and 3 are chain-breakers: enforcing AES on service accounts makes the Kerberoasting ticket useless, and removing `svc_sql` from local Administrators removes the lateral-movement path — either one stops the attacker from reaching WS02. Recommendation 2 is the highest-priority **detection** fix for the lab, because before the fix the SIEM raised no Kerberoasting alert at all.

## 8. Lessons Learned

- I learned that an event reaching the SIEM is not the same as an alert: 4769 was ingested all along, but native rule 92651 classifies it at level 0 and my rule 100500 had the wrong parent. I first misdiagnosed this as an ingestion gap. A configuration review and a live positive control found the real cause, and the fixed rule now fires at level 12.
- I learned that a network signature can be right about *when* and *where* but wrong about *what*: Snort's GoldenPac alert fired at the correct time and source but mislabeled Kerberoasting. Correlating it with identity telemetry (4769 RC4) is what established the true technique.
- I learned to check the native ruleset before writing a custom rule. Wazuh already detects PsExec lateral movement at level 12 (rule 92650) and scheduled-task persistence with a MITRE mapping (rule 60228), so my custom rules 100501 and 100502 were redundant or needed tuning — and retiring 100501 was the correct engineering decision, even though its logic was sound.
- I learned that a baseline's value is in surfacing the anomalous entry (a task outside `\Microsoft\`, run as SYSTEM, cmd → calc), not in matching raw counts, which fluctuate as Windows manages its own tasks.
- I learned that detection is not prevention: Defender flagged the persistence command on WS02, and the task was still created two minutes later.
- Implementation lessons I will carry forward: PsExec with a domain account needs the `DOMAIN\user` form; `network path not found` means inbound SMB is blocked on the target; and `schtasks` as a non-elevated service account fails with Access denied, so SYSTEM context (`PsExec -s` or `/ru SYSTEM`) is required.
- I kept the attack minimal and honest: RC4 came back automatically because the service account permits it, the `ahmed` credential step used a labeled lab password while documenting the realistic MsCacheV2 path, and no real hashes appear in any screenshot, report, or evidence file.

## 9. Evidence

Screenshots (`Organized/phase 5.5/`; every hash and password covered before use, per rule 8). Listed in narrative order:

| Screenshot | Stage | What it shows |
|---|---|---|
| 05-s5-00-velociraptor-ws02-baseline-tasks.png | Lab setup | Velociraptor baseline on WS02 — scheduled tasks = 225 before the attack |
| 05-s5-00b-ws02-runkeys-baseline.png | Lab setup | WS02 Run-keys baseline (SecurityHealth / VMware User Process / msedge_cleanup) |
| 05-s5-00c-velociraptor-ws01-ws02-clients.png | Lab setup | Velociraptor clients connected — WS01 and WS02 (both Windows 11 LTSC 2024) |
| 05-s5-02-kerberoast-ticket-redacted.png | T1558.003 | Kerberoasting output — `$krb5tgs$23$` (RC4) service ticket for svc_sql (hash and lab password covered) |
| 05-s5-03-dc01-4769-rc4.png | T1558.003 | DC01 Event 4769, Ticket Encryption Type 0x17 (RC4), Service svc_sql, Client ::ffff:10.10.99.10, 17:04:42 (+03) |
| 05-s5-04-snort-goldenpac-misclassified.png | T1558.003 | Snort 1:2019922 ET EXPLOIT GoldenPac from 10.10.99.10 → DC01:88 (correct timing/source, wrong technique) — the Snort evidence for this scenario |
| 05-s5-05-rule-100500-kerberoast.png | T1558.003 | Custom rule 100500 definition (4769 + RC4, krbtgt/machine exception) |
| 05-s5-07-4769-ingestion-gap.png | Finding 1 | Wazuh query for svc_sql showing no 4769 alert during the attack (the event was classified at level 0 by rule 92651) |
| 05-s5-07b-psexec-download-pstools.png | T1021.002 | WS01 — Sysinternals PSTools (PsExec) downloaded and expanded (lateral-movement prep) |
| 05-s5-08-psexec-shell-ws02-redacted.png | T1021.002 | PsExec shell obtained on WS02 as `SOCLAB\svc_sql`, ~23:30 (+03) (lab password covered; `DOMAIN\user` vs local shown) |
| 05-s5-09-ws02-7045-psexesvc.png | T1021.002/T1569.002 | WS02 Event 7045 — PSEXESVC service installed, LocalSystem, created by svc_sql |
| 05-s5-10-ws02-4624-type3-ws01.png | T1021.002 | WS02 Event 4624 type 3 for svc_sql, Workstation Name WS01, Elevated Token Yes |
| 05-s5-11-wazuh-92650-level12.png | Detection | Wazuh native rule 92650 (level 12) alert for the PSEXESVC service (MITRE T1021.002 / T1569.002) |
| 05-s5-12-ws02-4698-scheduled-task.png | T1053.005 | WS02 Event 4698 — scheduled task `\T1053_005_onlogon` created by SYSTEM, 02:27 (+03) |
| 05-s5-12b-psexec-persistence-commands-redacted.png | T1053.005/T1547.001 | WS02 SYSTEM shell — `schtasks` (Access denied → SUCCESS with /ru SYSTEM) + Run-key `Atomic Red Team`, 02:27–02:34 (+03) (lab password covered) |
| 05-s5-13-wazuh-60228-mitre-t1053.png | T1053.005 | Wazuh rule 60228 (level 4) with native MITRE T1053 mapping |
| 05-s5-14-ws02-sysmon13-runkey.png | T1547.001 | WS02 Sysmon Event 13, RuleName T1060/RunKey, reg.exe → `...\Run\Atomic Red Team` = notepad.exe, 02:34 (+03) |
| 05-s5-15-velociraptor-ws02-anomalous-task.png | Detection | Velociraptor re-collection on WS02 showing the anomalous task outside `\Microsoft\` (248 vs 225 baseline) |

Raw evidence (exported to `evidence\scenario-5\`, SHA256 in `evidence-hashes.txt`; no real account hashes exposed):

| File | Source | What it contains |
|---|---|---|
| dc01-4769-rc4.csv | DC01 | Event 4769 (RC4) for svc_sql with timestamp and client address |
| wazuh-scenario5-DC01-alerts.csv | Wazuh | DC01 alerts for the scenario window (no 4769 alert — level 0, Finding 1) |
| wazuh-scenario5-ws02-alerts.csv | Wazuh | WS02 alerts: 92650 / 60228 and supporting rules |
| kerb0.txt | KALI | Kerberoasting ticket output (hash **redacted**) |
| ws02-runkeys-baseline.txt | WS02 | Pre-attack Run-keys baseline |
| ws02-tasks-baseline.csv / ws02-tasks-after.csv | Velociraptor | `Windows.System.TaskScheduler` results before (225) and after the attack |
| pstools-hash-WS01.txt | WS01 | SHA256 of `PsExec.exe`, recorded before removal in 5.6 |
| local_rules.xml | SIEM01 | Final custom rules file (contains 100500; 100501/100502 retired) |
| evidence-hashes.txt | — | SHA256 manifest of all files above |

The raw EVTX for WS01, WS02 and DC01 (including Events 7045, 4624, 4698, Sysmon 13 and 4769) were collected in 5.6 and are analyzed in `timelines/attack-timeline.md`.

> Note on screenshot numbering: there is no standalone screenshot for the `svc_sql` SPN (its SPN is visible in the Kerberoasting output, 05-s5-02) or for the `wazuh-logtest` run (described in §5, Finding 1); those numbers are intentionally skipped. `00c`, `07b`, and `12b` are supplementary captures.

Custom rules authored in this scenario (range 100500–100599):
- **100500** — Kerberoasting (4769 + RC4), level 12. Had the wrong parent (60100) and did not fire during the attack. Re-parented to 60106/92651 in Phase 6; validated in logtest and with a live positive control (fires at level 12).
- **100501** — ADMIN$ lateral movement. **Redundant** — native rule 92650 covers it; retired.
- **100502** — scheduled task outside `\Microsoft\`. Did **not** fire (misspelled `prce2` type, trailing space, no parent); removed from the deployed rules in Phase 6.
