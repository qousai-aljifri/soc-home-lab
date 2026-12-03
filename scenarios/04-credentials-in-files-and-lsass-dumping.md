# Scenario 4: Credentials in Files → Impair Defenses → LSASS Memory Dumping (T1552.001 → T1562.001 → T1003.001)

**Date:** 2026-11-30 / 12-01 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: scenarios/04-credentials-in-files-and-lsass-dumping.md · Kill chain step 4 of 5

## 1. Summary

Building on scenario 3, where the attacker gained code execution on WS01 as the local user `victim` (RDP from KALI), I simulated a three-stage credential-access chain: (1) discovering a local-admin password stored in plaintext inside a maintenance script (T1552.001), (2) using that admin account to disable Microsoft Defender (T1562.001), and (3) dumping LSASS memory to harvest a domain credential (T1003.001).

All three stages were detected by Wazuh through custom rules I authored (100400, 100401, 100404), each level 12. The key result is a controlled contrast: the LSASS dump was **blocked** while LSA Protection (RunAsPPL) was enabled, and **succeeded** only after it was disabled as a labeled Lab setup — directly demonstrating the value of that hardening.

A notable finding closes the scenario, and it is a defender's win. The ~80 MB dump was produced, but no usable NT hash for `ahmed` came out of it. I ran pypykatz offline first; it failed on this build (Windows 11 LTSC 2024, Build 26100 / 24H2) with `Signature was not found in module lsasrv.dll`. On the host, `mimikatz sekurlsa::logonpasswords` failed too (`ERROR kuhl_m_sekurlsa_acquireLSA`). The only `ahmed` material I recovered was a **cached domain credential in MsCacheV2 (DCC2) format**, via `lsadump::cache` — and the same cache also exposed a far more serious hygiene problem: a built-in Domain Admin had logged on to this workstation (see §5, Finding 4). MsCacheV2 cannot be used for Pass-the-Hash — it can only be cracked offline — so the artifact is far weaker than a live NT hash. Detection held throughout: rule 100404 fired on both the blocked and the successful pass, independent of extraction. The source of `ahmed`'s credential for scenario 5 is deferred to that scenario's conversation.

## 2. Environment

The attacker controls KALI (10.10.99.10) on a separate, untrusted network segment (ATTACKER, 10.10.99.0/24) that can reach the corporate LAN through the pfSense firewall (FW01). Snort monitors both FW01 interfaces in IDS mode (alert only, no blocking). All five scenarios are one continuous intrusion by the same attacker; each scenario starts from what the attacker gained in the previous one. Configuration changes I made to enable a scenario are labeled **Lab setup** and are not attacker activity.

| Role | Host | IP | Notes |
|---|---|---|---|
| Attacker | KALI | 10.10.99.10 | ATTACKER network; all activity via RDP into WS01 |
| Target | WS01 | 10.10.10.21 | Windows 11 Enterprise LTSC 2024 (Build 26100), domain-joined |
| Domain / session | DC01 | 10.10.10.10 | soclab.local; source of the `ahmed` domain session |
| Sensors | FW01 (Snort), SIEM01 (Wazuh) | 10.10.10.1 / 10.10.10.50 | Snort IDS; Wazuh 4.14 + Sysmon telemetry |

**Lab setup (not attacker activity):**
- A local admin account `itadmin` exists on WS01, and its password is stored in plaintext in a world-readable script `C:\Users\Public\Scripts\manintenance.ps1` (the filename typo is the actual filename). This models the real-world mistake of secrets committed to scripts.
- The built-in Administrator on WS01 is disabled (Enabled = False), verified 2026-11-25, so it is not a usable path for the attacker.
- The `ahmed` domain user had an interactive console logon on WS01 with the session locked (Win+L), leaving its credential material resident in LSASS.
- WS01 shipped with LSA Protection enabled: `RunAsPPL = 2` under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`. Midway through the scenario I disabled it (`RunAsPPL = 0`) and rebooted WS01, as a clearly labeled Lab setup, to demonstrate the blocked-vs-successful contrast. This represents "if an attacker or a weak admin disables the hardening."
- Attack commands for the LSASS stage were taken from an external educational source (Atomic Red Team T1003.001, Test #3 — comsvcs.dll MiniDump). My role was detection and analysis, not authoring offensive commands.

## 3. Attack

All stages were executed inside an RDP session originating from KALI (10.10.99.10); no attacker action was run from the VM console.

**Stage 1 — Credentials in Files (T1552.001).** As `victim`, I searched public scripts for secrets:

```
findstr /sin "pass pwd secret credential" C:\Users\Public\*.ps1
```

This returned a plaintext local-admin password (redacted) at line 4 of `C:\Users\Public\Scripts\manintenance.ps1`, yielding the `itadmin` local administrator account. From the attacker's perspective, this was privilege escalation from a standard user to local admin.

**Stage 2 — Impair Defenses (T1562.001).** As `itadmin` (elevated), I disabled Defender real-time protection (the Security GUI is unavailable on LTSC, so this was done via PowerShell):

```
Set-MpPreference -DisableRealtimeMonitoring $true
```

Defender re-enables itself after each reboot, so I re-disabled it before each dump attempt — consistent with an attacker re-applying evasion.

**Stage 3 — LSASS Memory Dumping (T1003.001), two passes.**

*Pass 1 (LSA Protection ON).* As `itadmin` (High integrity, parent `powershell.exe`), at 2026-11-30 18:24:35 (+03) I ran Atomic Red Team T1003.001 Test #3 (comsvcs.dll MiniDump). The dump was **blocked** by LSA Protection (RunAsPPL = 2); `Test-Path` on the output returned False — no dump file was produced.

*Lab setup (labeled).* I disabled LSA Protection (`RunAsPPL = 0`) and rebooted WS01. The reboot cleared the resident `ahmed` session, so `ahmed` logged on again at the console and locked the session to restore it in memory.

*Pass 2 (LSA Protection OFF).* As `itadmin`, with Defender re-disabled, I re-ran the same technique. This time it **succeeded**, producing `lsass-comsvcs.dump` of 83,764,877 bytes (~80 MB) between ~19:47 and ~19:54 (+03).

**Output of this scenario (honest).** The technique was demonstrated end-to-end and detected, and a full LSASS dump was produced. However, credential extraction yielded only a cached domain credential for `ahmed` in MsCacheV2 (DCC2) format, not a usable NT hash (see §5, Finding 2). The decision on where `ahmed`'s credential for scenario 5 comes from is deferred to that scenario's conversation; the objective of this step — demonstrating the technique and detecting it — was achieved.

## 4. Detection

Credential access and defense evasion here are host-side actions, so Snort (network IDS) produced no alert for them — expected, and noted as an architecture point. Detection came from Wazuh via Sysmon and Windows event channels.

- **Stage 1 (T1552.001):** process-creation Event 4688 for the `findstr` search (base rule 67027, level 3) was escalated by **custom rule 100400** (level 12).
- **Stage 2 (T1562.001):** the Microsoft-Windows-Windows Defender/Operational channel logged **Event 5001** (real-time protection disabled), base rule 62152, escalated by **custom rule 100401** (level 12). (I first had to add this channel to the Wazuh agent config as a Lab setup — it was not collected by default.)
- **Stage 3 (T1003.001):** Sysmon Event 1 (process creation) for the comsvcs MiniDump command matched **custom rule 100404** (level 12), which keys on the command-line signature via pcre2. Crucially, 100404 fired on **both** passes — the blocked attempt and the successful one — because it matches the command line, independent of whether a dump is produced.

Detection chain: Sysmon / Defender event → Wazuh agent → decoder → custom rule → level-12 alert. All three custom rules were deployed with backups and validated with a positive control.

## 5. Investigation & Findings

**Finding 1 — Sysmon Event 10 (ProcessAccess) did not fire.** The classic LSASS-dump detection is Sysmon Event 10 (ProcessAccess on lsass.exe with a high GrantedAccess). It never fired — in either pass, and not even for normal lsass access. The config is correct and applied (confirmed in the running config via `Sysmon64.exe -c`), with a single ProcessAccess include group. Restarting the Sysmon service failed because Sysmon's own anti-tamper protects its service (a useful tie-in to T1562.001), and a full reboot did not help either. Root cause: the Sysmon ProcessAccess driver callback is not engaging in this environment (likely requires a full Sysmon reinstall). I therefore rely on the command-line signature (100404), which is more robust anyway — it is independent of dump success and of ProcessAccess telemetry. (I also corrected an earlier wrong hypothesis that Pass 1's lack of Event 10 was due to PPL; since Pass 2 also had no Event 10, the cause is the ProcessAccess limitation, not PPL.)

**Finding 2 — the only `ahmed` credential I recovered was a cached MsCacheV2 hash, not a usable NT hash.** After the successful Pass 2 dump I tried several extraction paths. I record them in the order I ran them, straight from the evidence:

1. **pypykatz (offline, on the dump) — failed.** I moved the ~80 MB `lsass-comsvcs.dump` to KALI and ran `pypykatz lsa minidump`. It raised `Signature was not found in module lsasrv.dll`. The minidump itself parsed (it read the module list and reached the decryptors), but the credential signatures did not match Windows 11 LTSC 2024 (Build 26100 / 24H2). This is a documented tool-vs-OS-build gap, not a target misconfiguration.
2. **mimikatz `lsadump::cache` (on WS01, elevated to SYSTEM) — succeeded, MsCacheV2 only.** It returned cached domain logons in **MsCacheV2 (DCC2)** format for the domain users who had signed in to WS01, `ahmed` among them, at the default 10,240 iterations. `lsadump::secrets` on the same host returned LSA secrets (`$MACHINE.ACC`, `DefaultPassword`, `DPAPI_SYSTEM`, `NL$KM`) — machine and local secrets, not `ahmed`'s domain password.
3. **mimikatz `lsadump::sam` — local accounts only.** It returned the local SAM accounts (`Administrator`, `Guest`, `DefaultAccount`, `WDAGUtilityAccount`, `ws01admin`). `ahmed` is a **domain** account, so by design it is absent from the local SAM. This is expected, and it confirms the only `ahmed` artifact available on the host was the MsCacheV2 cache.
4. **mimikatz `sekurlsa::logonpasswords` (live LSASS) — failed.** It returned `ERROR kuhl_m_sekurlsa_acquireLSA ; Logon list`. The live logon-session path (the one that yields an NT hash or plaintext) did not return `ahmed`.

So the output for `ahmed` was a MsCacheV2 cached credential — nothing more. Why this matters (defender view): MsCacheV2 **cannot be used for Pass-the-Hash** and cannot be replayed directly; it is only recoverable as plaintext by **offline cracking**, which is feasible only against a weak password (it is salted with the username and runs 10,240 iterations). Two things blunted the credential theft here: the modernity of the 24H2 build, which broke both the offline (pypykatz) and the live (`sekurlsa`) NT-hash paths, and the fact that the surviving artifact was a slow, salted cache entry rather than a live NT hash. Even with local admin, Defender off, LSA Protection off, and a full dump in hand, the attacker walked away with a far less dangerous artifact. The build's modernity and its hardening together raised the cost of the credential theft. (All real account hashes are covered in the evidence screenshots, per rule 8.)

**Finding 3 — Dump overwrite via a reused output path.** The successful `ahmed` dump (83,764,877 bytes, ~19:47) was later overwritten by test dumps written to the same path while `ahmed` was not logged on. Lesson: write each collection to a unique, timestamped filename to preserve evidence.

**Finding 4 — WS01 cached three domain accounts, including the built-in Domain Admin (RID 500).** Reading the `lsadump::cache` output more closely, WS01 held cached MsCacheV2 (DCC2) entries for three `SOCLAB` domain accounts:

| Account | RID | Note |
|---|---|---|
| `SOCLAB\ahmed` | 1103 | Standard domain user; the session targeted in this scenario |
| `SOCLAB\khalid` | 1105 | A second domain user who had signed in to WS01 |
| `SOCLAB\Administrator` | 500 | Built-in **Domain Admin**; interactive logon on WS01 on 2026-11-15 |

(`ws01admin`, seen in `lsadump::sam`, is a **local** account, not a domain one — noted for completeness.) Two problems stand out, and both are common in real environments:

1. **A Domain Admin (RID 500) logged on interactively to an ordinary workstation.** This is a serious, widespread hygiene failure: a DA logon caches that account's credential material on the endpoint, so a single compromised workstation turns into a path to full domain compromise. The highest-value account in the domain was left exposed on a low-trust host.
2. **WS01 is a shared host.** Three different domain accounts have signed in to it, so its cached-credential attack surface is larger than a single-user workstation's — every cached account is a separate offline-cracking target, and the pool scales with every extra user who logs on.

No real hashes are shown — account names and RIDs only (rule 8). This finding is **Credential Access telemetry** and carries forward to the final incident report (scenario 5.6), because the DA-on-workstation exposure is the single most impactful privilege-escalation lesson in the whole chain.

**Contrast (the scenario's key point).** Pass 1 (PPL on) = blocked, no dump. Pass 2 (PPL off) = full ~80 MB dump. This directly demonstrates the protective value of LSA Protection, and is the strongest single piece of evidence in this scenario.

**Detection-engineering note / FP (100400).** The Wazuh agent's own SCA check (a `powershell secedit /export … Select-String "MinimumPasswordLength"`) matches 100400 (parent wazuh-agent.exe, user SYSTEM). Tuning: exclude wazuh-agent.exe / SYSTEM.

**Detection-engineering note — rule 92213 (Sysmon Event 11, "executable file dropped in a folder commonly used by malware").** This built-in rule fired at level 15 on benign `__PSScriptPolicyTest_*.ps1` files that PowerShell writes to Temp on startup — a false positive, the same noisy rule family seen in scenario 3 (it fired there on SDIAG diagnostic scripts). Separately, I also dropped `mimikatz.exe` onto WS01; that write is itself a Sysmon Event 11, so it surfaces through the same rule — but as a true positive. The key point for the defense: the mimikatz binary only landed on disk because Defender had been disabled (T1562.001); with Defender enabled it would have been quarantined on write by signature (mimikatz is one of the most heavily signatured tools). Tuning: scope 92213 to real executable paths/extensions and exclude the PowerShell policy-test artifacts so the true positives (like a dropped tool) aren't buried in noise.

## 6. MITRE ATT&CK Mapping

| Tactic | Technique | Detection Strategy | Evidence |
|---|---|---|---|
| Credential Access (TA0006) | T1552.001 Unsecured Credentials: Credentials In Files | Process-creation / command-line monitoring for secret-search patterns (`findstr`) | Event 4688 + Wazuh rule 100400 (level 12) |
| Defense Evasion (TA0005) | T1562.001 Impair Defenses: Disable or Modify Tools | Defender Operational channel, Event 5001 | Wazuh rule 100401 (level 12) |
| Credential Access (TA0006) | T1003.001 OS Credential Dumping: LSASS Memory | Command-line signature for comsvcs.dll MiniDump (Sysmon Event 1); ProcessAccess (Event 10) attempted but unavailable | Wazuh rule 100404 (level 12), both passes |
| Credential Access (TA0006) | T1003.005 OS Credential Dumping: Cached Domain Credentials (MsCacheV2/DCC2) | Registry/LSA cache access via `lsadump::cache`; audit DA logons on workstations | `lsadump::cache` output — Finding 2 & Finding 4 |

T1552.001 is mapped under Credential Access (its MITRE tactic); in this kill chain its effect was privilege escalation to local admin. The actual artifact recovered was a cached domain credential (T1003.005), even though the technique executed was LSASS dumping (T1003.001).

## 7. Recommendations

| # | Type | Observation | Recommendation | MITRE |
|---|---|---|---|---|
| 1 | Prevent (chain-breaker) | A local-admin password was stored in plaintext in a world-readable script | Remove secrets from scripts; restrict file/directory permissions; manage local-admin passwords with LAPS | M1022 Restrict File and Directory Permissions · M1026 Privileged Account Management |
| 2 | Prevent | A local admin could disable Defender | Enforce Tamper Protection; limit who holds local admin; apply ASR rules | M1018 User Account Management · M1040 Behavior Prevention on Endpoint |
| 3 | Prevent (chain-breaker) | The LSASS dump succeeded only after LSA Protection was disabled; and even then only a cached credential was exposed | Keep LSA Protection (RunAsPPL) enabled with a UEFI lock; enable Credential Guard | M1025 Privileged Process Integrity · M1043 Credential Access Protection |
| 4 | Prevent | A weak cached domain credential could be cracked offline | Enforce a strong domain password policy (length/complexity) so MsCacheV2 cracking is infeasible; limit cached logons on shared hosts | M1027 Password Policies · M1028 Operating System Configuration |
| 5 | Detect | The command-line signature (100404) caught both passes while Sysmon Event 10 did not | Treat command-line / process-creation detection as primary for LSASS dumping; reinstall Sysmon to restore ProcessAccess as a secondary layer | M1047 Audit |
| 6 | Remediate | Lab setup left WS01 weakened, and a `mimikatz.exe` binary was dropped on it | Restore `RunAsPPL = 2`, re-enable Defender, remove the maintenance script / fix its ACL, and delete the dropped `mimikatz.exe` and the LSASS dump files from WS01 (record their SHA256 first; the mimikatz binary is never kept in evidence or the repo) | — |
| 7 | Prevent (chain-breaker) | A built-in Domain Admin (RID 500) had logged on interactively to a workstation (WS01), caching DA credentials on a low-trust host; WS01 cached three domain accounts | Adopt a Tiered Admin model; block Domain Admins from logging on to workstations via logon restrictions ("Deny log on locally / through RDP" GPO) and Authentication Policy Silos; use Privileged Access Workstations (PAW) for Tier-0 admin; deploy LAPS; limit cached logons on shared hosts | M1026 Privileged Account Management · M1018 User Account Management · M1015 Active Directory Configuration |

Recommendations 1, 3, 4 and 7 are chain-breakers: any one of them stops the attacker from reaching a usable, high-value domain credential, which would prevent scenario 5. Recommendation 7 is the strongest of them — keeping Domain Admin credentials off ordinary workstations removes the most dangerous prize entirely.

## 8. Lessons Learned

- I learned that credential-dumping tools are tightly coupled to Windows build internals: both the offline (pypykatz) and the live (`sekurlsa`) NT-hash paths could not parse LSASS on Windows 11 LTSC 2024 (Build 26100), because 24H2 changed the MSV structures. Documenting a tool's limit honestly — and understanding its root cause — is itself a finding, and here it reflects the defender's advantage of OS hardening.
- I learned the difference between what each extraction source yields: SAM holds local accounts only, LSASS live sessions hold logon credentials (NT hash / plaintext), and the registry cache holds cached **domain** logons as MsCacheV2. A domain user like `ahmed` never appears in SAM, and when the live path fails, the fallback (MsCacheV2) is a weaker artifact — no Pass-the-Hash, offline cracking only.
- I learned that the cache is also a telemetry source in its own right: reading `lsadump::cache` by account (names and RIDs) revealed that a Domain Admin (RID 500) had logged on to a workstation and that three domain accounts were cached on one shared host — a privilege-escalation exposure that nothing else in the chain surfaced. Enumerating *who* is cached matters as much as *what* was extracted.
- A mistake I made was reusing the same dump output path, which let a later test dump overwrite the evidence that contained the `ahmed` session. Next time I will write each collection to a unique, timestamped filename.
- I learned not to rely on a single detection telemetry source: Sysmon Event 10 (ProcessAccess) never engaged in this environment, so the command-line signature (100404) carried the detection — and it is more robust because it is independent of dump success.
- The blocked-vs-successful contrast (PPL on vs off) is the clearest way to evidence a hardening control's value, and I will reuse that two-pass pattern.
- Deploying custom rule 100404 I hit XML pitfalls (an unclosed `<mitre>` tag, the rule placed outside the group, and a pcre2 `(?i)` typo); I fixed them by restoring the backup and correcting placement.

## 9. Evidence

Screenshots (`Organized/phase 5.4/`; all real account hashes and passwords covered before use). Listed in narrative order:

| Screenshot | Stage | What it shows |
|---|---|---|
| 05-s4-00-findstr-credential-redacted.png | T1552.001 | `findstr` reveals the plaintext admin password in `manintenance.ps1` (password covered) |
| 05-s4-00b-rule-100400-credfile.png | T1552.001 | Custom rule 100400 definition in `local_rules.xml` |
| 05-s4-00c-wazuh-100400-alert.png | T1552.001 | Wazuh rule 100400 alert (findstr command line) |
| 05-s4-01-defender-disabled-t1562.png | T1562.001 | Defender real-time protection disabled via `Set-MpPreference` |
| 05-s4-02-rule-100401-defender.png | T1562.001 | Custom rule 100401 definition (Defender 5001) |
| 05-s4-02b-wazuh-100401-alert-5001.png | T1562.001 | Wazuh rule 100401 alert (Defender Event 5001) |
| 05-s4-02c-defender-5001-detail.png | T1562.001 | Defender Event 5001 detail (real-time protection disabled) |
| 05-s4-03-pass1-blocked-testpath-false.png | T1003.001 | Pass 1 — comsvcs MiniDump at 18:24:35, `Test-Path` False (blocked by LSA Protection) |
| 05-s4-04-sysmon-event1-comsvcs.png | T1003.001 | Sysmon Event 1 for the comsvcs.dll MiniDump command line (basis of rule 100404) |
| 05-s4-05-rule-100404-comsvcs.png | T1003.001 | Custom rule 100404 definition (comsvcs command-line signature) |
| 05-s4-08-labsetup-runasppl-disabled.png | Lab setup | `RunAsPPL = 0` set under `HKLM\...\Lsa` |
| 05-s4-09-pass2-success-dump-83mb.png | T1003.001 | Pass 2 — successful dump at 19:54, `lsass-comsvcs.dump` 83,764,877 bytes |
| 05-s4-10-wazuh-100404-5hits-level12.png | Detection | Wazuh rule 100404, 5 hits at level 12 across both passes |
| 05-s4-11-wazuh-alert-comsvcs-detail.png | Detection | Wazuh alert detail for the comsvcs MiniDump command line |
| 05-s4-12-sysmon-processaccess-config.png | Finding 1 | Sysmon ProcessAccess config check for lsass.exe (Event 10 did not fire) |
| 05-s4-06-mimikatz-sam-redacted.png | Finding 2 | `lsadump::sam` — local SAM accounts only (ahmed absent); all hashes covered |
| 05-s4-07-mimikatz-kerberos-redacted.png | Finding 2 | `lsadump` supplemental-credential / Kerberos keys; all hashes and keys covered |
| 05-s4-13-lsadump-cache-mscachev2-redacted.png | Finding 2 & 4 | `lsadump::cache` — MsCacheV2 (DCC2) cached credentials for three domain accounts (ahmed RID 1103, khalid RID 1105, Administrator RID 500); all hashes covered |

Raw evidence (exported to `evidence\scenario-4\`, SHA256 in `evidence-hashes.txt`; no real account hashes exposed):

| File | Source | What it contains |
|---|---|---|
| wazuh-scenario4-alerts.csv | Wazuh | Alerts for rules 100400 / 100401 / 100404 with timestamps |
| local_rules.xml | SIEM01 | Custom rules 100400, 100401, 100404 (backups .bak4 / .bak5 / .bak7) |
| credential-extraction-output.txt | WS01 / KALI | pypykatz failure (`Signature was not found`), `sekurlsa::logonpasswords` failure (`acquireLSA`), and `lsadump::cache` MsCacheV2 output (three cached domain accounts by name + RID) — Finding 2 & 4 evidence; all hashes redacted |
| ws01-eventlogs.csv | WS01 | 4688 / Defender 5001 / Sysmon 1 events |
| mimikatz-drop-note.txt | WS01 | SHA256 (and Defender detection name, once re-enabled) of the dropped `mimikatz.exe`; the binary itself is not included |

Custom rules authored in this scenario (range 100400–100499):
- 100400 — credential hunting in files (T1552.001), level 12, backup `.bak4` (FP to tune: SCA check).
- 100401 — Defender real-time disabled (T1562.001), level 12, backup `.bak5`.
- 100402 — Sysmon Autologger tamper via Event 4657 (T1562.001) — incomplete (4657 not forwarded by the agent), backup `.bak6`, deferred.
- 100404 — LSASS dump via comsvcs.dll MiniDump, command-line signature (T1003.001), level 12, backup `.bak7`; fires on both passes.
