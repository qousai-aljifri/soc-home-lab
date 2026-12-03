# pfSense and Snort settings

pfSense `config.xml` is not published (it contains password hashes). Settings are documented in [Phase 1](../../setup/01-network-pfsense-snort.md) and [Phase 3](../../setup/03-sysmon-and-wazuh.md#5-pfsense--snort--wazuh-syslog).

| Setting | Value |
|---|---|
| Mode | IDS (alert only, Block Offenders off) on ATTACKER (`em2`) and LAN (`em1`) |
| Rules | Snort GPLv2 Community + ET Open (scan, exploit, attack_response, malware, shellcode, netbios, dos, policy) |
| HOME_NET | Pass List `HOME_LAN` = 10.10.10.0/24 |
| Preprocessor | Portscan, sensitivity medium |
| Output | System log → remote syslog `10.10.10.50:514/UDP`, RFC 5424, source address LAN |
