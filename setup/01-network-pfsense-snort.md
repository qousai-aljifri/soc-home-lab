# Phase 1: Network, pfSense and Snort

**Date:** 2026-11-15 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: setup/01-network-pfsense-snort.md · Next: [Phase 2](02-active-directory-and-logging.md)

## Goal
Build an isolated three-segment network in VMware Workstation, put a pfSense firewall (FW01) between the attacker and the corporate LAN, and run Snort in IDS mode so that every packet from the attacker is inspected before it reaches a target.

**Exit criterion:** an nmap scan from KALI against a LAN target raises Snort alerts.

## 1. Network design

| Network | VMware | Type | Subnet | Hosts |
|---|---|---|---|---|
| WAN | VMnet8 | NAT | 192.168.40.0/24 (VMware DHCP) | FW01 `em0` |
| LAN (corporate) | VMnet2 | Host-only, DHCP off, host adapter `10.10.10.2` (no gateway) | 10.10.10.0/24 | FW01 `em1`, DC01, WS01, WS02, SIEM01 |
| ATTACKER | VMnet3 | Custom, DHCP off, **no host adapter** | 10.10.99.0/24 | FW01 `em2`, KALI |

Design decisions:
- **The attacker has its own segment.** If KALI shared the LAN, its traffic would go host-to-host and never pass through pfSense, so Snort would not see it. On a separate segment, every packet from KALI must cross FW01.
- **DHCP is off on every internal network.** Every host has a static IP, so each IP in the logs maps to exactly one known machine during an investigation.
- **The host adapter on VMnet2 is `10.10.10.2`, not `.1`.** VMware gives the host `.1` by default, but `10.10.10.1` is reserved for the pfSense gateway. The host adapter has no default gateway, so Windows never tries to route the laptop's own internet traffic through the lab.
- **VMnet3 has no host adapter**, so the attacker network is isolated from the physical laptop. (VMware labels a host-only network without a host adapter and without DHCP as "Custom". This is expected.)

## 2. pfSense (FW01)

| Setting | Value |
|---|---|
| Version | pfSense CE 2.9.0, installed with the Netgate Installer (online install, option **Install CE**) |
| File system | UFS (ZFS reserves RAM for its cache, and VMware snapshots already cover rollback) |
| Interfaces | `em0` = WAN (DHCP), `em1` = LAN `10.10.10.1/24`, `em2` = ATTACKER `10.10.99.1/24` (same order as the VMware adapters; confirmed by the sequential MAC addresses) |
| RAM | 2 GB (raised from 1 GB before installing Snort) |
| WAN | **Block RFC1918** and **Block bogon networks** disabled, because the WAN itself sits on a private address behind VMware NAT |
| DNS / time | Upstream DNS 1.1.1.1 and 8.8.8.8; time zone Asia/Riyadh |
| Offloading | LRO and TSO disabled (System > Advanced > Networking), recommended for IDS inspection |
| Alias | `LAB_LAN` = 10.10.10.0/24 |

The web interface uses a self-signed certificate, so the browser shows a "Not private" warning. This is acceptable inside a closed lab.

### Firewall rules
pfSense evaluates rules top-down and applies the first match. A new interface has no rules, so all traffic from it is blocked (implicit deny) until a rule allows it.

| Interface | Order | Action | Source | Destination | Log | Why |
|---|---|---|---|---|---|---|
| ATTACKER | 1 | Block | ATTACKER subnets | This Firewall, TCP 443 | Yes | Keep the attacker away from the firewall's management interface |
| ATTACKER | 2 | Pass | ATTACKER subnets | any | Yes | Let attack traffic reach the LAN so the scenarios can run, with a network-level record of every connection |
| LAN | default | Pass | LAN | any | No | Normal outbound traffic (allowed LAN traffic is not logged, to keep log volume down) |

**Finding:** the rule protected port 443, but nmap still found the web interface on port 80. In a real network, both 80 and 443 should be blocked from any segment that does not need firewall management.

## 3. Snort (IDS mode)

| Setting | Value | Why |
|---|---|---|
| Package | Snort (pfSense package manager) | |
| Mode | IDS: alert only, **Block Offenders disabled** | Blocking would cut KALI off and break the attack scenarios |
| Search method | AC-BNFA | Lowest memory use |
| Rule sets | Snort GPLv2 Community + ET Open (no registration needed), updated daily at 03:00 | |
| ET categories | scan, exploit, attack_response, malware, shellcode, netbios, dos, policy | Covers the planned scenarios without loading tens of thousands of rules ("Select All" costs RAM and creates noise) |
| HOME_NET | Pass List `HOME_LAN` = `LAB_LAN` (10.10.10.0/24) only | See note below |
| Portscan preprocessor | Enabled, sensitivity medium | Detects scanning behavior, not just packet signatures |
| Logging | **Send Alerts to System Log** enabled | This is how alerts reach Wazuh in Phase 3 |
| Interfaces | ATTACKER (`em2`) in this phase; LAN (`em1`) added in Phase 3 | ATTACKER sees all attacker traffic first; LAN adds visibility of outbound traffic such as C2 |

**HOME_NET matters.** Most rules are written as `$EXTERNAL_NET -> $HOME_NET`. By default pfSense counts every directly connected network as HOME, including the attacker segment, so scan rules would never fire against traffic from KALI. Restricting HOME_NET to the corporate LAN makes KALI external.

**Signatures vs. preprocessor.** Signature rules match a specific packet shape. The portscan preprocessor watches behavior (one source touching many ports in a short time) and catches scans regardless of the tool.

## 4. Attacker (KALI)

- Moved to VMnet3 (ATTACKER). VMware adapter set to **Connected** and **Connect at power on**.
- Static IP `10.10.99.10/24`, gateway and DNS `10.10.99.1`, IPv6 disabled. The `nmcli con mod` command must be entered on one line; verified with:

```
nmcli -g ipv4.method,ipv4.addresses,ipv6.method con show
```

- Time zone set to Asia/Riyadh (`sudo timedatectl set-timezone Asia/Riyadh`), so attacker timestamps line up with every other host in the timeline.

## 5. Validation

From KALI against the firewall (10.10.10.1), with `nmap -sS -p-` and `nmap -A`:

| Result | Detail |
|---|---|
| Ports | 53 open (Unbound), 80 open (nginx), 443 filtered by the block rule |
| Reconnaissance value | `-A` identified the services and versions, guessed FreeBSD, and leaked the host and domain name `FW01.soclab.local` through the HTTP redirect |
| Snort | 29 alerts on the ATTACKER interface |

Key alerts:

| SID | Message |
|---|---|
| `1:2018489` | ET SCAN NMAP OS Detection Probe |
| `1:2010936` | ET SCAN Suspicious inbound to Oracle SQL port 1521 |
| `1:2010935` | ET SCAN Suspicious inbound to MSSQL port 1433 |
| `119:31` | (http_inspect) UNKNOWN METHOD (nmap NSE scripts against HTTP) |

MITRE ATT&CK: T1046 Network Service Discovery.

## 6. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| `vm_fault: pager read error` after installation | The ISO was disconnected before the installer's reboot, while the installer was still running from it | VM > Power > Reset; the installation on disk was intact. Reboot first, then disconnect the ISO |
| FW01 had 256 MB of RAM | The value chosen in the wizard was not applied | Always review the VM's Devices list before the first boot |
| KALI: "IP configuration could not be reserved" | The `nmcli` command was split across two lines, so the connection stayed on DHCP (and there is no DHCP), and IPv6 was waiting for autoconfiguration | Run the command on one line with `ipv6.method disabled` |
| KALI: "Destination Host Unreachable" to pfSense | The VM's network adapter was not connected | Enable Connected / Connect at power on and select VMnet3. A "host unreachable" from your own host means ARP failed: a Layer 2 problem, not a firewall rule |
| KALI clock on EST | Default time zone | `timedatectl set-timezone Asia/Riyadh` |

## 7. Screenshots

| Screenshot | What it shows |
|---|---|
| [`01-KALI-vm-network-vmnet3.png`](../screenshots/phase-1/01-KALI-vm-network-vmnet3.png) | KALI VM attached to the isolated ATTACKER network (VMnet3) |
| [`02-FW01-snort-alerts-nmap-scan.png`](../screenshots/phase-1/02-FW01-snort-alerts-nmap-scan.png) | Snort alerts on FW01 raised by the nmap scan from KALI |
