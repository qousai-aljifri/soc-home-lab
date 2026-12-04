# Incident Report — soclab.local Intrusion (Kill Chain, Scenarios 1–5)

**Date:** 2026-12-03 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: incident-report/incident-report.md · Timeline: timelines/attack-timeline.md

## 1. Executive Summary
Between 2026-11-16 and 2026-12-03, a single external attacker operating from an untrusted network segment (KALI, 10.10.99.10) moved from network reconnaissance to SYSTEM-level persistence on a second workstation in the `soclab.local` domain. The attacker brute-forced a weak local account over RDP (WS01), staged tooling with PowerShell, found a local-admin password in a script, disabled Microsoft Defender, dumped LSASS, Kerberoasted a service account, moved laterally to WS02 with PsExec, and installed two persistence mechanisms.

Every stage was detected and documented. Network detection (Snort) covered reconnaissance and parts of initial access. Host telemetry (Sysmon, Windows Security, Defender) through Wazuh, plus six custom rules, covered execution, credential access, lateral movement and persistence. The most significant weaknesses were a weak password exposed over RDP, a plaintext admin secret in a script, an over-privileged service account, and **Domain Admin credentials cached on an ordinary workstation**. The most significant detection gap was that **Kerberos Event 4769 produced no SIEM alert**: Wazuh classified it at level 0 and the custom rule had the wrong parent. This was fixed and validated live on 2026-12-04.

This is a lab exercise: configuration weaknesses were introduced deliberately and are labeled **Lab setup**. The success criterion was detection, analysis and documentation, not exploitation.

## 2. Scope and Environment
| Host | Role | IP |
|---|---|---|
| KALI | Attacker (ATTACKER segment) | 10.10.99.10 |
| FW01 | pfSense + Snort IDS | 10.10.10.1 / 10.10.99.1 |
| DC01 | Domain controller, soclab.local | 10.10.10.10 |
| WS01 | Workstation, initial foothold | 10.10.10.21 |
| WS02 | Workstation, lateral-movement target | 10.10.10.22 |
| SIEM01 | Wazuh 4.14 + Velociraptor | 10.10.10.50 |

## 3. Attack Narrative (kill chain)
| # | Stage | ATT&CK | Outcome | Primary detection |
|---|---|---|---|---|
| 1 | Network service discovery | T1046 | Nothing gained (all ports filtered) | Snort `122:5`, `1:2018489`; Wazuh 20151 |
| 2 | RDP brute force | T1110 | `victim` foothold on WS01 | Wazuh 60204 → custom **100200** |
| 3 | PowerShell download cradle | T1059.001, T1105 | Tools staged on WS01 | 4104; Sysmon 3 → custom **100300** |
| 4 | Credentials in files → disable Defender → LSASS dump | T1552.001, T1562.001, T1003.001/.005 | `itadmin` local admin; MsCacheV2 for `ahmed` (no NT hash) | Custom **100400**, **100401**, **100404** |
| 5 | Kerberoasting → PsExec → persistence | T1558.003, T1021.002, T1569.002, T1053.005, T1547.001 | `svc_sql` password; SYSTEM on WS02; scheduled task + Run key | DC01 4769 (no SIEM alert at the time; 100500 fixed later); Wazuh **92650**, **60228**; Sysmon 13; Defender |

The full minute-level sequence is in the attack timeline.

## 4. Key Findings
1. **Domain Admin credentials on a workstation (critical).** WS01 cached MsCacheV2 entries for three domain accounts, two of them Domain Admins: the built-in Administrator (RID 500, logon 2026-11-15) and `khalid` (RID 1105, Domain Admin since Phase 2). Compromising one workstation exposes a direct path to the whole domain through offline cracking.
2. **SIEM classification gap for Kerberoasting (high).** Event 4769 with RC4 (0x17) was generated on DC01 at 2026-12-02 17:04:42 and reached Wazuh, but native rule 92651 classifies it at level 0, so no alert was raised. Custom rule 100500 was chained to the wrong parent (60100) and could not match. At the time I misdiagnosed this as an ingestion gap. In Phase 6 the rule was re-parented to 60106/92651, and a live positive control fired it at level 12. During the attack, the decisive detection came from the domain controller itself.
3. **Attacker tooling served over RDP drive redirection (medium).** mimikatz ran from `\\tsclient\me_q\` on KALI, so it never touched WS01's disk. The only traces were process and Defender telemetry, and a disk search at cleanup found nothing.
4. **Defender detected but did not prevent (medium).** Defender flagged mimikatz on WS01 once it was running again (2026-12-02 01:10), which confirms that disabling it was necessary for the attack. On WS02, Defender's ML flagged the persistence `schtasks` command (02:25:34), but the task was created two minutes later.
5. **LSA Protection worked when enabled.** The LSASS dump was blocked with RunAsPPL = 2 and succeeded only after it was disabled. Even then, the build (Windows 11 24H2) defeated NT-hash extraction, and only MsCacheV2 was recovered.
6. **Native rules covered lateral movement and persistence.** Wazuh 92650 (level 12) caught PsExec, and 60228 (with MITRE T1053) caught the scheduled task. My custom rules 100501 and 100502 were redundant or needed tuning and were retired.
7. **Network signatures are indicators, not verdicts.** Snort gave the right time and source for the Kerberoasting traffic but labeled it GoldenPac. It also missed the download cradle completely.

## 5. Detection Coverage
| Layer | Worked | Gaps |
|---|---|---|
| Network (Snort) | Scan, RDP admin logon, Kerberos traffic (mislabeled) | Download cradle; all host-side actions |
| SIEM (Wazuh) | 4104, 4624/4625, 4688, 5001, 7045, 4698, Sysmon 1/3/13; custom 100100–100404 | **4769 at level 0 (fixed with 100500)**; Sysmon 10 never fired; 4657 not forwarded |
| Endpoint AV (Defender) | mimikatz signature; ML on persistence command | Detection without prevention on WS02; disabled by the attacker on WS01 |
| DFIR (Velociraptor, Hayabusa) | RDP 1149, baseline diff, raw EVTX timeline | Noise from Wazuh SCA checks |

## 6. Recommendations (prioritized)
| # | Type | Recommendation | Breaks chain at | MITRE |
|---|---|---|---|---|
| 1 | Prevent | Tiered admin model: block Domain Admins from workstation logon (GPO deny logon, Authentication Policy Silos), use PAWs, and remove standing DA membership (`khalid`) | S4 → domain compromise | M1026, M1015 |
| 2 | Prevent | Strong password policy, account lockout and MFA for remote access; remove RDP exposure on workstations | S2 | M1027, M1036, M1032, M1035 |
| 3 | Prevent | Remove secrets from scripts; manage local admin passwords with LAPS | S4 (privilege escalation) | M1022, M1026 |
| 4 | Prevent | Defender Tamper Protection, LSA Protection with UEFI lock, Credential Guard | S4 | M1040, M1025, M1043 |
| 5 | Prevent | AES only for service accounts (disable RC4); gMSA or long random passwords; remove `svc_sql` from local Administrators | S5 | M1041, M1027, M1026 |
| 6 | Prevent | Disable RDP drive redirection; Constrained Language Mode + WDAC; egress filtering | S3–S4 tooling | M1042, M1038, M1037 |
| 7 | Detect | Done in Phase 6: rule 100500 re-parented and validated with a live positive control. Keep positive controls for every custom rule | S5 visibility | M1047 |
| 8 | Detect | Reinstall Sysmon to restore Event 10; forward 4657; tune 92213, 100400 and Hayabusa for SCA noise; rebuild 100502 (removed: misspelled type, trailing space, no parent) | Detection quality | M1047 |

## 7. Remediation Performed (2026-12-03)
**WS01:**
- Removed `PSTools`, `recon.ps1` / `recon_output.txt` and `manintenance.ps1`; no mimikatz or dump files were present (tools had run from `\\tsclient`).
- Deleted the local accounts `itadmin` and `victim`.
- Re-enabled Defender real-time protection and set RunAsPPL = 2.
- Disabled RDP (`fDenyTSConnections = 1`, firewall rule off) and inbound SMB.
- Rebooted.

**WS02:**
- Removed `SOCLAB\svc_sql` from local Administrators and disabled inbound SMB.
- Deleted the scheduled task `\T1053_005_onlogon` and the `Atomic Red Team` Run key.
- Removed the Velociraptor installer (the client remains).

**Left in place (documented):**
- DC01 keeps the explicit 4769 subscription in the agent config (redundant; the event was already ingested).
- The Sysmon reinstall and the tuning of 100400/100502 remain as recommendations.

**Evidence preserved before cleanup:**
- Raw EVTX from WS01, WS02 and DC01.
- PsExec SHA256 from WS01.
- Scenario evidence folders 1–5, each with a SHA256 manifest.

## 8. Lessons Learned
- Detection in depth works: every stage was caught by at least one layer, and no single layer caught everything.
- An ingested event is not necessarily an alert. Check the source, the forwarding, the rule chain and the rule levels, and confirm with a live positive control before calling it a data gap.
- The biggest risk in the chain was not a tool but a hygiene failure: Domain Admin credentials on a workstation.
- Check native rules before writing custom ones, and validate every rule with a positive control.
