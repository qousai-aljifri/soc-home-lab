# Phase 3: Sysmon and Wazuh SIEM

**Date:** 2026-11-16 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: setup/03-sysmon-and-wazuh.md · Previous: [Phase 2](02-active-directory-and-logging.md) · Next: [Phase 4](04-velociraptor.md)

## Goal
Build SIEM01 (Wazuh all-in-one), deploy Sysmon and Wazuh agents on DC01, WS01 and WS02, forward pfSense/Snort alerts to Wazuh over syslog, and see network and endpoint alerts in one dashboard.

## 1. SIEM01 (Ubuntu Server 24.04)

| Setting | Value |
|---|---|
| VM | 4 vCPU, 4 GB RAM, 80 GB thin disk, VMnet2 (LAN), no sound or printer |
| OS | Ubuntu Server 24.04 live-server (no GUI). Wazuh 4.14 supports Ubuntu up to 24.04 |
| Storage | Guided LVM; root logical volume expanded to ~78 GB (Ubuntu allocates only half the disk by default) |
| Network | Static `10.10.10.50/24`, gateway `10.10.10.1`, DNS `10.10.10.10, 10.10.10.1`, search domain `soclab.local` |
| Time zone | Asia/Riyadh |
| Management | SSH from the host laptop (`ssh <admin>@10.10.10.50`) |

Notes:
- A server without a GUI saves about 1–1.5 GB of RAM; the Wazuh dashboard opens from the laptop's browser, and production SIEM servers rarely run a desktop.
- The VMware wizard does not offer "Custom" networks; choose Host-only and change it to VMnet2 after the wizard finishes.
- "Autoconfiguration failed" in the installer is expected, because DHCP is off on VMnet2.
- vCPUs are shared, not reserved like RAM, so giving SIEM01 four cores is safe.
- SIEM01 is not domain-joined and uses pfSense as a secondary DNS, so it keeps internet access even when DC01 is off.

## 2. Wazuh 4.14 (all-in-one)

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
```

Components: **indexer** (stores events, based on OpenSearch), **server/manager** (decodes logs and applies rules), **dashboard** (web UI at `https://10.10.10.50`).

| Item | Detail |
|---|---|
| Indexer heap | 1024m, set automatically by the installer for a 4 GB host (`/etc/wazuh-indexer/jvm.options`) |
| Credentials | The admin password is shown once at the end of the install; all passwords are in `wazuh-install-files.tar`. Neither is stored in this repository |
| Package pinning | Wazuh apt repository disabled after install, so `apt upgrade` cannot upgrade one component and break compatibility |
| Resource use | About 2 GB used, 1.8 GB available, ~400 MB swap after install |

"There was an error accessing the API. Retrying..." during installation is normal on a low-RAM host; the script retries on its own.

## 3. Sysmon (DC01, WS01, WS02)

- Sysmon64 from Sysinternals, configuration **SwiftOnSecurity** `sysmonconfig-export.xml` (lower noise; the sysmon-modular URL returned 404).
- Install: `.\Sysmon64.exe -accepteula -i sysmonconfig.xml`. A configuration change does not need a reinstall: `Sysmon64.exe -c <file>`.
- Key events: 1 process creation, 3 network connection, 10 process access (e.g., LSASS), 11 file creation, 13 registry value set.

## 4. Wazuh agents

- Version 4.14.10 (MSI), generated from the dashboard's **Deploy new agent** wizard so the agent version matches the manager exactly (an agent must be the same version as the manager or older).
- Agent names WS01, DC01, WS02, group `default`.

```powershell
msiexec.exe /i C:\Tools\wazuh-agent.msi /q WAZUH_MANAGER='10.10.10.50' WAZUH_AGENT_NAME='WS01'
# wait 30-60 seconds: msiexec /q returns immediately but keeps installing in the background
NET START WazuhSvc
```

- Agent states: **Pending** = enrolled on 1515 but not yet sending events on 1514; **Disconnected** = host off or service stopped.
- By default the agent collects only Security, System and Application. A centralized `agent.conf` for the `default` group (`os="Windows"`) adds the `Microsoft-Windows-Sysmon/Operational` and `Microsoft-Windows-PowerShell/Operational` channels to every Windows agent, including future ones. See [`configs/wazuh/agent.conf`](../configs/wazuh/agent.conf).
- Wazuh shows only events that match a rule with a high enough level. Opening Paint shows nothing, while `whoami` and `net user /domain` appear as Discovery (T1033, T1087.002).

## 5. pfSense / Snort → Wazuh (syslog)

### Syslog listener on SIEM01
A second `<ossec_config>` block in `/var/ossec/etc/ossec.conf` (backed up first as `ossec.conf.bak`):

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>10.10.10.1</allowed-ips>
  <local_ip>10.10.10.50</local_ip>
</remote>
```

`allowed-ips` accepts syslog only from pfSense, so nobody else can inject forged logs or flood the SIEM (least privilege).

### pfSense remote logging
Status > System Logs > Settings: Remote Logging enabled, **Source Address = LAN** (so packets come from 10.10.10.1, the only allowed IP), server `10.10.10.50:514`, contents = Everything, **Log Message Format = syslog (RFC 5424)**.

`tcpdump -i ens32 -n udp port 514` on SIEM01 proved the logs arrive at the network level before troubleshooting Wazuh.

### Snort on the LAN interface
A second Snort instance was added on LAN (`em1`) with the same rule sets, to watch traffic **leaving** the corporate hosts (for example C2). ATTACKER (`em2`) still covers everything coming from KALI.

## 6. Custom decoder for Snort (RFC 5424)

### The problem
1. **BSD format (RFC 3164)**, the pfSense default, drops the hostname on FreeBSD. Wazuh read `snort[78852]:` as the hostname and found no decoder (`No decoder matched`), so no alert was generated. Adding `FW01` to the same line in `wazuh-logtest` made the built-in Snort decoder match, which proved the missing hostname was the cause.
2. **RFC 5424** restored the hostname (`FW01.soclab.local`), but its layout (`snort 78852 - -`) is not understood by Wazuh's pre-decoder either.

### The fix
A custom decoder in `/var/ossec/etc/decoders/local_decoder.xml` (backup `.bak`). Authorship: written by Claude; I traced the pipeline (Snort → tcpdump → logtest), tested it, and found and fixed the validation issue below with it. Full file: [`configs/wazuh/local_decoder.xml`](../configs/wazuh/local_decoder.xml).

```xml
<decoder name="snort-pfsense">
  <type>ids</type>
  <prematch>snort \d+ - - [</prematch>
</decoder>

<decoder name="snort-pfsense-alert">
  <parent>snort-pfsense</parent>
  <type>ids</type>
  <regex>[(\d+:\d+:\d+)] \.+ {\S+} (\d+.\d+.\d+.\d+):\d+ -> (\d+.\d+.\d+.\d+)|[(\d+:\d+:\d+)] \.+ {\S+} (\d+.\d+.\d+.\d+) -> (\d+.\d+.\d+.\d+)</regex>
  <order>id,srcip,dstip</order>
  <fts>name,id,srcip,dstip</fts>
</decoder>
```

- The parent **recognizes** the message; the child **extracts** `id`, `srcip`, `dstip`.
- `<type>ids</type>` is the key line: it makes Wazuh treat the message as an IDS alert, so the built-in Snort rules fire without new rules — 20100 (first time seen, level 8), 20101 (IDS event, level 6), 20151 (multiple IDS events from the same source, level 10).
- Two regex patterns: one for alerts with ports (`IP:port -> IP:port`) and one for portscan preprocessor alerts, which have no ports (`IP -> IP`).
- Note: in Wazuh's OS_Regex, `\.` means *any character* and `.` is a literal dot — the opposite of standard regex.

### Validation lesson
The first version used a single pattern, `(\d+.\d+.\d+.\d+)\S* -> ...`. The regex engine stopped the last `\d+` early and let `\S*` absorb `0:63748`, producing `srcip = 10.10.99.1` (the pfSense address) instead of `10.10.99.10`. A decoder that returns wrong data is worse than one that fails, because an analyst would investigate the wrong host. Making the port explicit (`:\d+`) fixed it. **Always compare decoded field values with the raw line, not just whether the decoder matched.**

### How to test a decoder
1. Back up `local_decoder.xml`.
2. Add the decoder and restart `wazuh-manager`.
3. Run `sudo /var/ossec/bin/wazuh-logtest` and paste a real log line.
4. Check Phase 2 (your decoder name and correct field values) and Phase 3 (a rule and "Alert to be generated").
5. Test every message shape (here: with and without ports).

## 7. End-to-end validation

From KALI against DC01: `sudo nmap -Pn -sS -sV -O 10.10.10.10` (`-Pn` is required because Windows Firewall drops ping, so nmap would assume the host is down).

| Result | Detail |
|---|---|
| Open ports | 53, 88, 135, 139, 389, 445, 464, 593, 636 — 88 (Kerberos) + 389/636 (LDAP) + 464 (kpasswd) + 53 (DNS) is the fingerprint of a domain controller |
| Snort | Alerts on ATTACKER (`1:2018489` NMAP OS Detection, ...) and on LAN (`http_inspect` on DC01 responses) |
| Wazuh | 26 Snort alerts under `rule.groups:ids` from 10.10.99.10 to 10.10.10.10 with correct fields, including correlation rule 20151 (level 10) |

## 8. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| sysmon-modular config URL returned 404 | | Used the SwiftOnSecurity configuration |
| `NET START WazuhSvc` error 1067 on DC01 | Service started while `msiexec` was still installing in the background | Wait, then start. When a service fails, read its log (`ossec.log`) first |
| `wazuh-manager` failed after adding `<remote>` | A `tee <<'EOF'` heredoc was pasted twice and `EOF` merged into the next line, writing duplicate and broken lines into `ossec.conf` | Restored from `.bak`, found line numbers with `grep -n`, removed the extra lines with `sed -i '350,$d'`. Paste heredocs once and back up before every edit |
| Snort alerts not in Wazuh | Missing hostname in BSD syslog | tcpdump proved delivery, logtest proved the cause; switched to RFC 5424 and wrote the custom decoder |
| Decoded `srcip` was 10.10.99.1 | Greedy `\S*` in the first regex | Two explicit patterns |
| `grep` on Wazuh files: Permission denied | Config files are readable by root only | Use `sudo` |

## 9. Screenshots

### SIEM01 build

| Screenshot | What it shows |
|---|---|
| [`01-SIEM01-vm-hardware.png`](../screenshots/phase-3/01-SIEM01-vm-hardware.png) | SIEM01 VM: 4 vCPU, 4 GB RAM, 80 GB, VMnet2 |
| [`02-SIEM01-installer-static-ip.png`](../screenshots/phase-3/02-SIEM01-installer-static-ip.png) | Static IP, gateway pfSense, DNS DC01 |
| [`03-SIEM01-installer-lvm-storage.png`](../screenshots/phase-3/03-SIEM01-installer-lvm-storage.png) | Guided LVM storage |
| [`04-SIEM01-storage-summary-root-78G.png`](../screenshots/phase-3/04-SIEM01-storage-summary-root-78G.png) | Root volume expanded to ~78 GB |
| [`05-SIEM01-first-login-network-check.png`](../screenshots/phase-3/05-SIEM01-first-login-network-check.png) | First login: interface up, gateway and internet reachable |
| [`06-SIEM01-ping-timezone-disk.png`](../screenshots/phase-3/06-SIEM01-ping-timezone-disk.png) | Connectivity, time zone, root filesystem size |
| [`07-SIEM01-ssh-apt-upgrade-vmtools.png`](../screenshots/phase-3/07-SIEM01-ssh-apt-upgrade-vmtools.png) | Managed over SSH; system upgraded; open-vm-tools active |

### Wazuh installation

| Screenshot | What it shows |
|---|---|
| [`08-Wazuh-install-complete-REDACTED.png`](../screenshots/phase-3/08-Wazuh-install-complete-REDACTED.png) | Installation finished (admin password redacted) |
| [`09-Wazuh-dashboard-first-login.png`](../screenshots/phase-3/09-Wazuh-dashboard-first-login.png) | First login to the dashboard |
| [`10-SIEM01-indexer-heap-services-ram.png`](../screenshots/phase-3/10-SIEM01-indexer-heap-services-ram.png) | Indexer heap 1 GB, repo disabled, services active, RAM |

### Endpoints

| Screenshot | What it shows |
|---|---|
| [`11-WS01-sysmon-modular-404-swiftonsecurity-install.png`](../screenshots/phase-3/11-WS01-sysmon-modular-404-swiftonsecurity-install.png) | sysmon-modular 404; SwiftOnSecurity config installed |
| [`12-WS01-sysmon-service-running.png`](../screenshots/phase-3/12-WS01-sysmon-service-running.png) | Sysmon64 service running on WS01 |
| [`13-Wazuh-deploy-agent-WS01.png`](../screenshots/phase-3/13-Wazuh-deploy-agent-WS01.png) | Deploy new agent wizard |
| [`14-WS01-sysmon-events-wazuh-agent-install.png`](../screenshots/phase-3/14-WS01-sysmon-events-wazuh-agent-install.png) | Sysmon events locally; agent installed and started |
| [`15-Wazuh-agent-WS01-active.png`](../screenshots/phase-3/15-Wazuh-agent-WS01-active.png) | WS01 agent active (v4.14.10) |
| [`16-Wazuh-agent-conf-sysmon-powershell.png`](../screenshots/phase-3/16-Wazuh-agent-conf-sysmon-powershell.png) | Centralized agent.conf collecting Sysmon and PowerShell channels |
| [`17-Wazuh-WS01-discovery-alerts.png`](../screenshots/phase-3/17-Wazuh-WS01-discovery-alerts.png) | Discovery activity from WS01 detected (T1033 / T1087.002) |
| [`18-DC01-sysmon-installed.png`](../screenshots/phase-3/18-DC01-sysmon-installed.png) | Sysmon on the domain controller |
| [`19-DC01-wazuh-agent-error-1067-fixed.png`](../screenshots/phase-3/19-DC01-wazuh-agent-error-1067-fixed.png) | Error 1067, fixed by waiting for msiexec |
| [`20-Wazuh-agents-WS01-DC01-active.png`](../screenshots/phase-3/20-Wazuh-agents-WS01-DC01-active.png) | WS01 and DC01 agents active |
| [`21-WS02-sysmon-wazuh-agent.png`](../screenshots/phase-3/21-WS02-sysmon-wazuh-agent.png) | Sysmon and agent on WS02 |
| [`22-Wazuh-agents-all-three.png`](../screenshots/phase-3/22-Wazuh-agents-all-three.png) | All three Windows agents enrolled |

### pfSense / Snort → Wazuh

| Screenshot | What it shows |
|---|---|
| [`23-SIEM01-ossec-conf-fix-syslog-listener.png`](../screenshots/phase-3/23-SIEM01-ossec-conf-fix-syslog-listener.png) | Fixed duplicated heredoc; syslog listener restricted to pfSense |
| [`24-pfSense-remote-logging-settings.png`](../screenshots/phase-3/24-pfSense-remote-logging-settings.png) | pfSense remote logging to SIEM01 from the LAN address |
| [`25-SIEM01-tcpdump-pfsense-syslog.png`](../screenshots/phase-3/25-SIEM01-tcpdump-pfsense-syslog.png) | tcpdump proves syslog reaches SIEM01 |
| [`26-Snort-LAN-categories.png`](../screenshots/phase-3/26-Snort-LAN-categories.png) | Snort rule sets on the LAN interface |
| [`27-Snort-interfaces-ATTACKER-LAN.png`](../screenshots/phase-3/27-Snort-interfaces-ATTACKER-LAN.png) | Snort in IDS mode on ATTACKER and LAN |

### End-to-end test and custom decoder

| Screenshot | What it shows |
|---|---|
| [`28-KALI-nmap-DC01.png`](../screenshots/phase-3/28-KALI-nmap-DC01.png) | KALI scan of DC01 revealing a domain controller |
| [`29-Snort-alerts-ATTACKER.png`](../screenshots/phase-3/29-Snort-alerts-ATTACKER.png) | Snort alerts on ATTACKER |
| [`30-Snort-alerts-LAN.png`](../screenshots/phase-3/30-Snort-alerts-LAN.png) | Snort alerts on LAN (http_inspect on DC01 responses) |
| [`31-wazuh-logtest-custom-decoder-port-alert.png`](../screenshots/phase-3/31-wazuh-logtest-custom-decoder-port-alert.png) | Custom decoder parsing an alert with ports → rule 20101 |
| [`32-wazuh-logtest-custom-decoder-portscan-alert.png`](../screenshots/phase-3/32-wazuh-logtest-custom-decoder-portscan-alert.png) | Same decoder handling a portscan alert without ports |
| [`33-SIEM01-tcpdump-snort-rfc5424.png`](../screenshots/phase-3/33-SIEM01-tcpdump-snort-rfc5424.png) | Raw Snort syslog in RFC 5424 with hostname |
| [`34-Wazuh-snort-alerts-page1.png`](../screenshots/phase-3/34-Wazuh-snort-alerts-page1.png) | Snort alerts in Wazuh: 26 hits, correct fields, rule 20151 |
| [`35-Wazuh-snort-alerts-page2.png`](../screenshots/phase-3/35-Wazuh-snort-alerts-page2.png) | Second page of the same alerts |
