# Attack Timeline — SOC Home Lab Kill Chain (Scenarios 1–5)

**Date:** 2026-12-03 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: timelines/attack-timeline.md · Sources: Hayabusa 4.5.1 (`dfir-timeline`) over raw EVTX from WS01, WS02, DC01 (collected with Velociraptor `Windows.Search.FileFinder` and `wevtutil epl`), reviewed in Timeline Explorer; Wazuh and Snort alerts; scenario write-ups 1–5.

All times are `YYYY-MM-DD HH:MM:SS (+03)`. **Lab setup** rows are configuration changes I made to enable a scenario, not attacker activity.

## Hayabusa summary (101,649 detections)
| Level | Top detections | Meaning |
|---|---|---|
| Critical | Antivirus – Password Dumper Signature (2) · Defender Alert (Severe) (1) | Defender detected mimikatz on WS01 and the persistence command on WS02 |
| High | Process Memory Dump Via Comsvcs.DLL (22) · Suspicious Binaries and Scripts in Public (28) · PUA – Suspicious AD Enumeration (117) | LSASS dump (S4); attacker files in `C:\Users\Public` (S3/S4); the AD-enumeration hits are Wazuh SCA `secedit` checks on DC01 (false positive) |
| Medium | Elevated System Shell Spawned (522) · Potential Suspicious Activity Using SeCEdit (950) | PsExec `-s` SYSTEM shell (S5); SCA noise |

## Timeline
| Time (+03) | Host | Stage | Event | Evidence |
|---|---|---|---|---|
| 2026-11-15 02:29:09 / 02:56:18 | DC01 | Lab baseline (Phase 2) | Accounts added to Domain Admins, including `khalid` (RID 1105) | 4728 / 4732 (Hayabusa high) |
| 2026-11-15 04:52:04 | DC01 | Lab baseline (Phase 2) | Audit policy re-applied by `DC01$` during GPO setup (not tampering) | 4719 ×11 |
| 2026-11-15 | WS01 | Lab baseline | Built-in Domain Admin (RID 500) logs on interactively to WS01 → cached DCC2 | `lsadump::cache` (S4, Finding 4) |
| 2026-11-16 23:15:55 – 23:17:49 | KALI → WS01 | S1 Discovery (T1046) | nmap SYN/version/OS scan; all 1,000 ports filtered | Snort `122:5`, `1:2018489` (first alert 23:16:05); Wazuh 20151 @ 23:17:43 |
| 2026-11-18 | WS01 | Lab setup | SMB/RDP opened, local account `victim` created, lockout = Never | S2 write-up |
| 2026-11-18 10:15:56 – 10:16:21 | KALI → WS01 | S2 Initial Access (T1110) | hydra RDP brute force succeeds on `victim` | Wazuh 60122/60204/92657 → custom 100200 (level 12) |
| 2026-11-19 00:42 | KALI → WS01 | S2 | RDP logon (second round) | Snort `1:2012709`; Velociraptor Event 1149 |
| 2026-11-25 | WS01 | Lab setup | `ahmed` console logon, session locked (credential in LSASS) | S3 write-up |
| 2026-11-25 17:46:31 | WS01 (victim, RDP from KALI) | S3 Execution / C2 (T1059.001, T1105) | In-memory download cradle from `10.10.99.10/recon.ps1` | 4104 (91816/91837); Sysmon 3 → 10.10.99.10:80 |
| 2026-11-25 17:47:00 | WS01 | S3 | `recon.ps1` written to `C:\Users\Public` | KALI http log; Hayabusa "Suspicious Binaries and Scripts in Public" |
| 2026-11-26 16:44:08 | WS01 | S3 detection validation | Positive control fires custom rule 100300 (level 12) | Wazuh |
| 2026-11-30 | WS01 (victim) | S4 Credential Access (T1552.001) | `findstr` finds `itadmin` password in `manintenance.ps1` | 4688 → custom 100400 |
| 2026-11-30 | WS01 (itadmin) | S4 Defense Evasion (T1562.001) | Defender real-time protection disabled | Defender 5001 → custom 100401 |
| 2026-11-30 17:27:16 | WS01 | S4 pre-check | `RunAsPPL` queried (value = 2, LSA Protection on) | PowerShell 4103/4104 (Hayabusa "PwSh Pipeline Exec") |
| 2026-11-30 18:24:35 | WS01 | S4 Credential Access (T1003.001) | comsvcs MiniDump of LSASS — **blocked** (RunAsPPL = 2) | Sysmon 1 → custom 100404; Hayabusa "Process Memory Dump Via Comsvcs.DLL" |
| 2026-11-30 19:35:27 – 19:35:49 | WS01 | Lab setup | RunAsPPL set to 0 (then reboot; `ahmed` logs on again). Windows keeps writing `RunAsPPLBoot = 2` at boot | PowerShell 4103/4104; Sysmon 13 |
| 2026-11-30 19:47 – 19:54 | WS01 | S4 (T1003.001) | LSASS dump **succeeds** (83,764,877 bytes) | 100404; Hayabusa |
| 2026-12-01 00:24:44 | WS01 | Lab setup (repeat) | `reg add ... RunAsPPL /d 0` re-applied before a later dump attempt | 4688 / Sysmon 1 (Hayabusa "Possible LOLBIN") |
| 2026-12-02 01:10:01 / 01:10:10 | WS01 (itadmin) | S4 (T1003.005) | mimikatz run from `\\tsclient\me_q\mimikatz.exe` (RDP drive redirection from KALI); Defender, back on after reboot, detects `HackTool:Win32/Mimikatz!pz` | Defender 1116 (Hayabusa critical) |
| 2026-12-02 | WS02 | Lab setup | Velociraptor client + baseline (225 tasks); `svc_sql` added to local Administrators; inbound SMB opened | S5 write-up |
| 2026-12-02 17:04:42 | KALI → DC01 | S5 Credential Access (T1558.003) | Kerberoasting `svc_sql` as `ahmed`; RC4 service ticket issued | DC01 4769 (0x17) — reached Wazuh but classified level 0 by rule 92651 (no alert); Snort `1:2019922` (misclassified GoldenPac) |
| 2026-12-02 ~23:30 | WS01 → WS02 | S5 Lateral Movement (T1021.002, T1569.002) | PsExec as `SOCLAB\svc_sql`; `PSEXESVC` installed | WS02 7045 + 4624 type 3 (src WS01) → Wazuh 92650 (level 12) |
| 2026-12-03 02:25:34 | WS02 (SYSTEM) | S5 Persistence attempt | Defender ML flags the `schtasks /create ... T1053_005_onlogon` command as `Trojan:Win32/Commando.C!ml` (Severe) — **detected, not prevented** | Defender 1116 (Hayabusa critical) |
| 2026-12-03 02:27 | WS02 | S5 Persistence (T1053.005) | Scheduled task `\T1053_005_onlogon` created (SYSTEM, cmd → calc) | 4698 → Wazuh 60228; Velociraptor baseline diff |
| 2026-12-03 02:34 | WS02 | S5 Persistence (T1547.001) | Run key `Atomic Red Team` → notepad.exe (under `HKU\.DEFAULT`) | Sysmon 13 (RunKey) |
| 2026-12-03 ~16:00 | WS01, WS02, DC01 | Phase 5.6 collection | Raw EVTX collected before cleanup | Velociraptor FileFinder; `wevtutil epl` |
| 2026-12-03 ~17:00 | WS01, WS02 | Remediation | Lab setup and attacker artifacts removed (see incident report) | — |
| 2026-12-04 02:49 | WS01 → DC01 | Phase 6 detection validation | Positive control (`klist get` for the `svc_sql` SPN as `ahmed`) fires the fixed custom rule 100500 (level 12) | Wazuh |

## New findings from the timeline (not in the scenario write-ups)
1. **Attacker tools ran from KALI over RDP drive redirection.** mimikatz executed from `\\tsclient\me_q\`, so the binary never landed on WS01's disk; the only host traces are process and Defender telemetry. A search of WS01 at cleanup found no mimikatz or dump files. Recommendation: disable RDP drive redirection by GPO ("Do not allow drive redirection").
2. **Defender detected mimikatz as soon as it was running again.** After the reboot re-enabled real-time protection, Defender flagged mimikatz by signature at 2026-12-02 01:10. This confirms that the evasion step (T1562.001) was required for the credential theft.
3. **Defender on WS02 detected the persistence command but did not stop it.** The ML detection at 02:25:34 preceded the successful task creation at 02:27. Detection without blocking is not prevention.
4. **Two Domain Admin accounts exposed on WS01.** `khalid` (RID 1105) has been a Domain Admin since Phase 2, and it is one of the three accounts cached on WS01, together with the built-in Administrator (RID 500). This strengthens S4 Finding 4.
5. **Detection-engineering noise.** The Wazuh agent's own SCA `secedit` checks generate high- and medium-severity Hayabusa hits (PUA AD Enumeration, SeCEdit), the same false-positive source as custom rule 100400. Both the SIEM and the timeline tooling need tuning to exclude it.
6. **Windows re-asserts LSA Protection at boot.** Even after `RunAsPPL` was set to 0, the system kept writing `RunAsPPLBoot = 2`. With a UEFI lock, the setting could not have been turned off from the OS at all, which supports the "LSA Protection with UEFI lock" recommendation.
