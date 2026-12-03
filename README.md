# SOC Home Lab — Detection, Investigation and Incident Response

An end-to-end SOC lab built from scratch: an isolated attacker network, a pfSense firewall with Snort IDS, an Active Directory domain with audit logging, Sysmon and Wazuh SIEM, and Velociraptor for DFIR. A single attacker runs a five-step kill chain against the domain; every step is detected, investigated, mapped to MITRE ATT&CK, and documented, ending in a full timeline and incident report.

**Success criterion:** detection, analysis and documentation — not exploitation.

## Architecture

```mermaid
flowchart LR
    subgraph ATTACKER["ATTACKER 10.10.99.0/24 (VMnet3)"]
        KALI["KALI<br/>10.10.99.10"]
    end
    subgraph FW["FW01 — pfSense + Snort IDS"]
        PF["em2 10.10.99.1 | em1 10.10.10.1 | em0 WAN"]
    end
    subgraph LAN["Corporate LAN 10.10.10.0/24 (VMnet2)"]
        DC01["DC01<br/>AD DS + DNS<br/>10.10.10.10"]
        WS01["WS01<br/>Windows 11<br/>10.10.10.21"]
        WS02["WS02<br/>Windows 11<br/>10.10.10.22"]
        SIEM01["SIEM01<br/>Wazuh + Velociraptor<br/>10.10.10.50"]
    end
    KALI --> PF --> LAN
    PF -- "Snort alerts (syslog RFC 5424)" --> SIEM01
    DC01 & WS01 & WS02 -- "Wazuh agent + Sysmon" --> SIEM01
    WS01 & WS02 -- "Velociraptor client" --> SIEM01
```

| Host | Role | OS |
|---|---|---|
| FW01 | Firewall, gateway, Snort IDS | pfSense CE 2.9.0 |
| DC01 | Domain controller (`soclab.local`) | Windows Server 2022 |
| WS01 / WS02 | Workstations (victim / lateral target) | Windows 11 Enterprise LTSC 2024 |
| SIEM01 | Wazuh 4.14 all-in-one + Velociraptor 0.77.3 | Ubuntu Server 24.04 |
| KALI | Attacker | Kali Linux 2025 |

## Kill chain

| # | Scenario | ATT&CK | Key detection | Write-up |
|---|---|---|---|---|
| 1 | Network service discovery (nmap) | T1046 | Snort `122:5`, `1:2018489`; Wazuh 20151; tuned a Velociraptor false positive (rule 100100) | [01](scenarios/01-network-service-discovery.md) |
| 2 | RDP brute force | T1110 | Wazuh 60204 → custom correlation rule **100200**; Velociraptor Event 1149 | [02](scenarios/02-rdp-brute-force.md) |
| 3 | PowerShell download cradle | T1059.001, T1105 | Script Block Logging 4104; Sysmon 3 → custom rule **100300** (Snort was blind) | [03](scenarios/03-powershell-download-cradle.md) |
| 4 | Credentials in files → disable Defender → LSASS dump | T1552.001, T1562.001, T1003.001 | Custom rules **100400**, **100401**, **100404**; blocked vs. successful dump with LSA Protection on/off | [04](scenarios/04-credentials-in-files-and-lsass-dumping.md) |
| 5 | Kerberoasting → PsExec → persistence | T1558.003, T1021.002, T1569.002, T1053.005, T1547.001 | DC01 4769 (RC4); native Wazuh 92650 and 60228; Sysmon 13; Velociraptor baseline diff | [05](scenarios/05-ad-lateral-movement-and-persistence.md) |

- [Attack timeline](timelines/attack-timeline.md) — Hayabusa over raw EVTX from three hosts, reviewed in Timeline Explorer
- [Incident report](incident-report/incident-report.md) — findings, detection coverage, prioritized recommendations, remediation

## Key findings
- **Domain Admin credentials cached on a workstation** — the highest-impact weakness in the chain; fixed by a tiered admin model.
- **LSA Protection works:** the LSASS dump was blocked with RunAsPPL enabled and succeeded only after it was disabled. Even then, Windows 11 24H2 defeated NT-hash extraction.
- **Visibility is not detection:** Snort saw the download cradle but had no signature; host telemetry caught it. A level-0 base rule hid a real event until a custom rule escalated it.
- **Network signatures are indicators, not verdicts:** Snort labeled Kerberoasting traffic as GoldenPac.
- **Configuration drift caught before publishing:** reviewing the deployed rules against the write-ups exposed a Kerberoasting rule with the wrong parent and missing conditions; it was fixed and re-tested (see `configs/wazuh/local_rules.xml` header).

## Repository layout

| Folder | Contents |
|---|---|
| [`setup/`](setup/) | Build guides for phases 1–4, plus a disk-space troubleshooting case |
| [`scenarios/`](scenarios/) | Five write-ups (summary, environment, attack, detection, investigation, MITRE, recommendations, lessons, evidence) |
| [`configs/`](configs/) | Wazuh custom rules, Snort decoder, agent configuration, Sysmon/GPO/pfSense notes |
| [`timelines/`](timelines/) | Full attack timeline |
| [`incident-report/`](incident-report/) | Final incident report |
| [`screenshots/`](screenshots/) | Evidence screenshots per phase (all credential hashes and passwords redacted) |

Secrets (Velociraptor CA key, Wazuh credentials, pfSense `config.xml`), raw EVTX, memory dumps and attack tools are intentionally excluded. Lab passwords that appear in the write-ups are deliberately weak, used only inside the isolated lab, and part of the findings.

## Acknowledgments & references

**AI assistance:** Claude (Anthropic) was used as a tutor and writing assistant: explaining concepts, reviewing my rules and configurations, and helping draft and translate the write-ups. I built the lab, ran every attack and test, and verified each finding against evidence. Components written by Claude (for example, the Snort syslog decoder and rule 100100) are credited in the relevant documents.

**Learning:** [MyDFIR](https://www.youtube.com/@MyDFIR) (YouTube)

**Attack simulation:** [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (Red Canary) for scenarios 4–5 · [NetExec](https://www.netexec.wiki/) documentation (Kerberoasting) · [Sysinternals PsExec](https://learn.microsoft.com/en-us/sysinternals/downloads/psexec) (lateral movement)

**Framework:** [MITRE ATT&CK](https://attack.mitre.org/) — techniques, mitigations, detection strategies

**Tools & documentation:** [Wazuh](https://documentation.wazuh.com/) · [Microsoft Learn — security auditing, Sysmon, LSA Protection](https://learn.microsoft.com/) · [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) · [Velociraptor](https://docs.velociraptor.app/) · [Snort](https://www.snort.org/) with ET Open and Community rules · [Netgate pfSense](https://docs.netgate.com/pfsense/) · [Hayabusa](https://github.com/Yamato-Security/hayabusa) · [Eric Zimmerman's tools](https://ericzimmerman.github.io/)

---
**Author:** Qousai Aljifri — Security+, BTL1
