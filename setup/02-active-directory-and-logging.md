# Phase 2: Active Directory and Windows Logging

**Date:** 2026-11-15 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: setup/02-active-directory-and-logging.md · Previous: [Phase 1](01-network-pfsense-snort.md) · Next: [Phase 3](03-sysmon-and-wazuh.md)

## Goal
Build the domain `soclab.local` from scratch (one domain controller and two Windows 11 workstations), create realistic accounts including a Kerberoastable service account, and deploy a GPO that turns on the audit and PowerShell logging needed for detection in later phases.

## 1. Hosts

| Host | OS | IP | Hardware | Notes |
|---|---|---|---|---|
| DC01 | Windows Server 2022 Standard Evaluation (Desktop Experience, 180 days) | 10.10.10.10 | 2 vCPU, 2 GB, 60 GB, UEFI | AD DS + DNS |
| WS01 | Windows 11 Enterprise LTSC 2024 Evaluation (90 days) | 10.10.10.21 | 2 vCPU, 3 GB (later 2 GB), 64 GB, UEFI + Secure Boot, vTPM 2.0 | Primary victim (employee `ahmed`) |
| WS02 | Windows 11 Enterprise LTSC 2024 Evaluation | 10.10.10.22 | 2 vCPU, 3 GB, 64 GB, vTPM 2.0 | Lateral-movement target |

All three use gateway `10.10.10.1` (pfSense) and DNS `10.10.10.10` (DC01). Time zone: Arab Standard Time (UTC+3).

Notes:
- LTSC was chosen because it is lighter than standard Windows 11 (no Store or bundled apps). The Windows 10 LTSC evaluation page now redirects to Windows 11.
- Windows 11 requires TPM 2.0. VMware provides a virtual TPM by encrypting only the files needed to support it. The TPM must not be removed after installation, and the encryption password must be kept, or the VM will not open.
- Windows 11 needs 4 GB of RAM during installation; it can be lowered afterwards.
- In the New VM Wizard, choose **I will install the operating system later** to avoid VMware Easy Install.

## 2. Domain controller

1. Rename the server to DC01 **before** promotion (renaming a DC afterwards is complicated), set the static IP and time zone.
2. Install the role and promote the server to the first DC of a new forest:

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName soclab.local -DomainNetbiosName SOCLAB -InstallDns
```

`Install-WindowsFeature` only installs the binaries; `Install-ADDSForest` makes the server a domain controller and creates DNS. The DSRM password must meet complexity rules.

3. Add a DNS forwarder to pfSense (10.10.10.1) so DC01 can resolve external names for the domain.
4. Verify with `Get-ADDomain`, `Get-ADDomainController`, and DNS resolution of `soclab.local` and an external name.

## 3. Organizational units and accounts

```
OU=SOCLAB
├── Employees
├── Admins
├── ServiceAccounts
├── Workstations
└── Groups
```

| Account | OU | Role in the lab |
|---|---|---|
| `ahmed` | Employees | Employee who signs in to WS01 |
| `sara` | Employees | Employee who signs in to WS02 |
| `khalid` | Admins | Domain Admin |
| `svc_sql` | ServiceAccounts | Service account with SPN `MSSQLSvc/DC01.soclab.local:1433`, deliberately weak password, PasswordNeverExpires — the Kerberoasting target |
| `ws01admin` / `ws02admin` | Local | Local break-glass administrators (sign in as `.\ws01admin`) |

Passwords are not stored in this repository.

**Why `svc_sql` matters:** any domain user can request a Kerberos service ticket for an account that has an SPN. The ticket is encrypted with the account's password hash and can be cracked offline. This is Kerberoasting, and it is why service accounts need very long passwords.

## 4. Workstations

Each workstation is renamed, joined, and placed in the right OU with one command:

```powershell
Add-Computer -DomainName soclab.local -NewName WS01 -OUPath "OU=Workstations,OU=SOCLAB,DC=soclab,DC=local" -Credential SOCLAB\Administrator -Restart
```

Before joining, the clock must be within **5 minutes** of the DC, or Kerberos refuses the join. After joining, the workstations sync time from the DC automatically.

After the join, Windows treats every logon name as a domain account; local accounts need the `.\` prefix.

## 5. Logging GPO: SOC-Audit-Logging

Linked to `OU=Workstations` **and** `OU=Domain Controllers` (Kerberos events such as 4768 and 4769 are logged on the DC, not the workstation). The GPO was created before WS02 joined, so WS02 received it automatically.

### Registry-based settings

| Setting | Effect |
|---|---|
| `ProcessCreationIncludeCmdLine_Enabled = 1` | Event 4688 records the full command line (without it you only see the process name) |
| `EnableScriptBlockLogging = 1` | Event 4104 records the content of executed PowerShell scripts, even obfuscated ones |
| `EnableModuleLogging = 1`, ModuleNames `*` | Event 4103 (PowerShell pipeline execution) |
| `SCENoApplyLegacyAuditPolicy = 1` | Advanced Audit Policy overrides legacy audit settings |
| Security log maximum size = 512 MB | Older events are not overwritten before investigation |

### Advanced Audit Policy

| Subcategory | Setting | Key events |
|---|---|---|
| Credential Validation | Success, Failure | 4776 |
| Kerberos Authentication Service | Success, Failure | 4768 |
| Kerberos Service Ticket Operations | Success, Failure | 4769 (Kerberoasting) |
| User Account Management | Success, Failure | 4720, 4722 |
| Security Group Management | Success, Failure | 4728, 4732 |
| Process Creation | Success | 4688 |
| Directory Service Access | Success, Failure | 4662 |
| Directory Service Changes | Success | 5136 |
| Logon | Success, Failure | 4624, 4625 |
| Logoff | Success | 4634 |
| Account Lockout | Success, Failure | 4625 (lockout) |
| Special Logon | Success | 4672 |
| File Share | Success, Failure | 5140 (lateral movement) |
| Other Object Access Events | Success, Failure | 4698 (scheduled tasks, persistence) |
| Audit Policy Change | Success, Failure | 4719 |
| Security System Extension | Success, Failure | 4697 |
| Security State Change | Success | 4608 |

### Verification

```powershell
gpupdate /force
gpresult /r /scope computer
auditpol /get /subcategory:"Process Creation"
```

- `gpresult` on WS01 and WS02 shows `SOC-Audit-Logging` applied; `auditpol` on DC01 shows the expected settings.
- Event 4688 on WS01 shows the full command line (`cmd.exe /c "whoami /groups"`).
- Event 4104 on WS01 shows the script text.
- A service-ticket request for `svc_sql` from WS01 produced Event 4769 on DC01 with encryption type **0x17 (RC4)** — the signature used later to detect Kerberoasting.

## 6. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| DC01 could not ping 10.10.10.1 | FW01 was powered off | Always start FW01 first: it is the gateway for every network |
| DC01 clock about 11 hours off | Guest time not synchronized | Enabled VMware Tools time sync and set the time zone |
| `Install-ADDSForest` failed the prerequisite check | DSRM password was 4 characters | Strong password (8+ characters with upper, lower, digit, symbol) |
| Typos such as `Install-ADDSDomainForeest`, `AD-Domain-Service` | Manual typing | Copy-paste or Tab completion |
| vTPM not added to WS01 automatically | | Added manually (Settings > Add > Trusted Platform Module); if greyed out, encrypt the VM first (Options > Access Control) |
| WS01/WS02 clock wrong after restart | Wrong time zone, not a wrong clock | `Set-TimeZone`, then `Set-Date` before joining |
| Logon as `ws02admin` failed after the join | Windows looked for `SOCLAB\ws02admin` | Use `.\ws02admin` |
| `Get-ADComputer` not recognized on WS02 | AD cmdlets are only installed on DC01 (`-IncludeManagementTools`) | Run AD cmdlets on DC01 |
| "Windows License is expired" on WS01 | Evaluation not activated | `slmgr /dlv` to check, `slmgr /ato` to activate |
| "Other Object Access Events" set to Success only | | Edited the GPO in `gpmc.msc` to Success and Failure |

## 7. Screenshots

### Domain controller (DC01)

| Screenshot | What it shows |
|---|---|
| [`01-DC01-install-edition-desktop-experience.png`](../screenshots/phase-2/01-DC01-install-edition-desktop-experience.png) | Installing Windows Server 2022 Standard Evaluation (Desktop Experience) |
| [`02-DC01-server-manager-first-login.png`](../screenshots/phase-2/02-DC01-server-manager-first-login.png) | First login: Server Manager dashboard |
| [`03-DC01-ping-pfsense-gateway.png`](../screenshots/phase-2/03-DC01-ping-pfsense-gateway.png) | DC01 (10.10.10.10) reaching the pfSense gateway |
| [`04-DC01-hostname-timezone.png`](../screenshots/phase-2/04-DC01-hostname-timezone.png) | Hostname DC01 and time zone UTC+3, so all logs share one timeline |
| [`05-DC01-adds-role-installed.png`](../screenshots/phase-2/05-DC01-adds-role-installed.png) | AD DS role installed with management tools |
| [`06-DC01-promote-forest-soclab-local.png`](../screenshots/phase-2/06-DC01-promote-forest-soclab-local.png) | Promotion to the first DC of the new forest `soclab.local`, with DNS |
| [`07-DC01-domain-verified.png`](../screenshots/phase-2/07-DC01-domain-verified.png) | `Get-ADDomain`, `Get-ADDomainController` and DNS resolution of `soclab.local` |
| [`08-DC01-dns-forwarder.png`](../screenshots/phase-2/08-DC01-dns-forwarder.png) | DNS forwarder pointing to pfSense |
| [`09-DC01-dns-internet-resolution-ping.png`](../screenshots/phase-2/09-DC01-dns-internet-resolution-ping.png) | External resolution and internet reachability through pfSense |
| [`10-DC01-OUs-created.png`](../screenshots/phase-2/10-DC01-OUs-created.png) | OUs under `OU=SOCLAB` |
| [`11-DC01-users-and-svc-sql-spn.png`](../screenshots/phase-2/11-DC01-users-and-svc-sql-spn.png) | Lab accounts and the `svc_sql` SPN for the Kerberoasting scenario |

### Workstation WS01

| Screenshot | What it shows |
|---|---|
| [`12-WS01-vm-settings-tpm.png`](../screenshots/phase-2/12-WS01-vm-settings-tpm.png) | WS01 VM: 2 vCPU, 64 GB, VMnet2, virtual TPM 2.0 |
| [`13-WS01-first-desktop.png`](../screenshots/phase-2/13-WS01-first-desktop.png) | Windows 11 Enterprise LTSC installed |
| [`14-WS01-static-ip-dns-test.png`](../screenshots/phase-2/14-WS01-static-ip-dns-test.png) | Static IP 10.10.10.21 with DC01 as DNS |
| [`15-DC01-WS01-joined-workstations-ou.png`](../screenshots/phase-2/15-DC01-WS01-joined-workstations-ou.png) | WS01 joined and placed in `OU=Workstations` |

### Logging GPO

| Screenshot | What it shows |
|---|---|
| [`16-DC01-gpo-links-verified.png`](../screenshots/phase-2/16-DC01-gpo-links-verified.png) | `SOC-Audit-Logging` linked to the Workstations and Domain Controllers OUs |
| [`17-DC01-gpo-linked-gpmc.png`](../screenshots/phase-2/17-DC01-gpo-linked-gpmc.png) | Group Policy Management view of the links |
| [`18-GPO-audit-account-logon-kerberos.png`](../screenshots/phase-2/18-GPO-audit-account-logon-kerberos.png) | Credential Validation and Kerberos auditing (Success and Failure) |
| [`19-GPO-audit-process-creation.png`](../screenshots/phase-2/19-GPO-audit-process-creation.png) | Process Creation auditing (4688) |
| [`20-GPO-audit-file-share.png`](../screenshots/phase-2/20-GPO-audit-file-share.png) | File Share auditing (5140) for lateral-movement visibility |
| [`21-GPO-audit-other-object-access.png`](../screenshots/phase-2/21-GPO-audit-other-object-access.png) | Other Object Access Events (4698) for persistence visibility |
| [`22-DC01-gpupdate-auditpol.png`](../screenshots/phase-2/22-DC01-gpupdate-auditpol.png) | Policy applied on DC01 and confirmed with `auditpol` |
| [`23-WS01-gpresult-soc-audit-logging.png`](../screenshots/phase-2/23-WS01-gpresult-soc-audit-logging.png) | `gpresult` on WS01 shows the GPO applied |
| [`24-WS01-auditpol.png`](../screenshots/phase-2/24-WS01-auditpol.png) | Effective audit settings on WS01 |

### Verifying the logs

| Screenshot | What it shows |
|---|---|
| [`25-WS01-event-4688-cmdline.png`](../screenshots/phase-2/25-WS01-event-4688-cmdline.png) | Event 4688 with the full command line |
| [`26-WS01-event-4104-scriptblock.png`](../screenshots/phase-2/26-WS01-event-4104-scriptblock.png) | Script Block Logging (4104) capturing script content |
| [`27-WS01-klist-svc-sql-rc4-ticket.png`](../screenshots/phase-2/27-WS01-klist-svc-sql-rc4-ticket.png) | Service ticket for `svc_sql` using RC4-HMAC |
| [`28-DC01-event-4769-svc-sql-rc4.png`](../screenshots/phase-2/28-DC01-event-4769-svc-sql-rc4.png) | Event 4769 on DC01 with encryption type 0x17 (RC4) |

### Workstation WS02

| Screenshot | What it shows |
|---|---|
| [`29-WS02-vm-settings-tpm.png`](../screenshots/phase-2/29-WS02-vm-settings-tpm.png) | WS02 VM with virtual TPM on VMnet2 |
| [`30-WS02-timezone-time-fix.png`](../screenshots/phase-2/30-WS02-timezone-time-fix.png) | Time zone and clock corrected before the join (5-minute Kerberos limit) |
| [`31-WS02-static-ip-dns-test.png`](../screenshots/phase-2/31-WS02-static-ip-dns-test.png) | Static IP 10.10.10.22, DC01 reachable |
| [`32-WS02-domain-login-sara.png`](../screenshots/phase-2/32-WS02-domain-login-sara.png) | Signing in to WS02 as `SOCLAB\sara` |
| [`33-WS02-gpresult-soc-audit-logging.png`](../screenshots/phase-2/33-WS02-gpresult-soc-audit-logging.png) | WS02 received the GPO automatically on joining |
| [`34-DC01-workstations-ou-ws01-ws02.png`](../screenshots/phase-2/34-DC01-workstations-ou-ws01-ws02.png) | Both workstations in `OU=Workstations` |
