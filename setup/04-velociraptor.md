# Phase 4: Velociraptor (DFIR)

**Date:** 2026-11-16 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: setup/04-velociraptor.md · Previous: [Phase 3](03-sysmon-and-wazuh.md) · Next: [Scenarios](../scenarios/)

## Goal
Add a DFIR / live-response capability next to the SIEM: a Velociraptor server on SIEM01 and a client on WS01, then take a pre-attack baseline of scheduled tasks to compare against during the persistence scenario.

**Wazuh vs. Velociraptor:** Wazuh collects logs continuously and raises alerts (detection: "something happened"). Velociraptor asks an endpoint a question at investigation time — what is running now, give me this artifact or file — and returns the answer remotely (investigation: "show me exactly what").

## 1. Server on SIEM01

| Item | Value |
|---|---|
| Version | Velociraptor 0.77.3, `linux-amd64` build |
| Service | systemd `velociraptor_server`, running as a dedicated `velociraptor` user (least privilege) |
| Binary | `/usr/local/bin/velociraptor` |
| Config | `/etc/velociraptor/server.config.yaml` (permissions `600`) |
| Datastore | `/opt/velociraptor` (logs in `/opt/velociraptor/logs`) |
| Frontend (clients) | `https://10.10.10.50:8000` |
| GUI | `https://10.10.10.50:8889` |
| Internal only | API `127.0.0.1:8001`, monitoring `127.0.0.1:8003` |
| Memory | About 80 MB |

### Installation steps
1. Find the latest release URL with the GitHub API instead of typing it:

```bash
curl -s https://api.github.com/repos/Velocidex/velociraptor/releases/latest | grep -o 'https://[^"]*linux[^"]*'
```

In 0.77.3 the release assets are `.gz`-compressed, so a narrower filter (`linux-amd64"`) found nothing. Look at the output before downloading. Builds: `linux-amd64` for Ubuntu 22.04+, `musl` for older systems, `sumo` with extra libraries, `arm64` for ARM.

2. Download, decompress, and make it executable (`chmod +x`): downloaded files have no execute bit.
3. Generate the configuration interactively: `velociraptor config generate -i`.
   - It creates a **private, self-signed CA** and embeds it in the configuration. Clients trust only a server whose certificate comes from this CA, so nobody can impersonate the server.
   - Public name `10.10.10.50` (no DNS), DNS type None, websocket No (experimental).
   - Newer versions write only `server.config.yaml`. It contains the CA **private key**, which is why it is never committed to this repository (see `.gitignore`).
4. The GUI binds to `127.0.0.1:8889` by default (secure by default). It was changed to `0.0.0.0` on that single line so the laptop can open it, while the API and monitoring ports stay on localhost. In a real deployment, restrict the GUI with `GUI.allowed_cidr` to the management network.
5. Build and install a Debian package that creates the systemd service:

```bash
velociraptor --config server.config.yaml debian server --binary velociraptor-v0.77.3-linux-amd64
sudo dpkg -i velociraptor_server_*.deb
```

6. Verify with `ss -tlnp` (listening ports and owning process) and `systemctl status velociraptor_server`.

Velociraptor logs are in **UTC** (`Z`). The lab runs on UTC+3, so timestamps must be converted when building a timeline. Most DFIR tools log in UTC so events from different time zones sort correctly.

## 2. Client on WS01

- The stock MSI is "empty". The server artifact **`Server.Utils.CreateMSI`** embeds the client configuration (server address and CA certificate) and produces a ready MSI from the GUI. (In newer versions the wizard no longer writes `client.config.yaml`, so this replaces `config repack`.)
- Edge / SmartScreen may warn because the repacked MSI has no reputation. In a company it would be trusted centrally or deployed by GPO / SCCM.
- Install with the **full path** (a relative path silently failed under `/qn`):

```powershell
$msi = (Get-ChildItem *.msi | Select-Object -First 1).FullName
msiexec /i $msi /qn
Test-Path "C:\Program Files\Velociraptor"
Test-NetConnection 10.10.10.50 -Port 8000
```

- `/qn` is silent: if it fails, it says nothing. For diagnosis, add `/l*v C:\velo-install.log` (`return value 3` marks the failing step).
- Windows service name: `Velociraptor`. On first contact the server runs `Generic.Client.Info` (interrogation). Each client has a **Client ID** (`C.` prefix) stored in a writeback file, so it survives renames, IP changes and service restarts.

## 3. Artifacts and hunts

- Velociraptor ships with **422 artifacts**, written in VQL (a SQL-like query language). Client artifacts run on endpoints; server artifacts run on the server.
- **Collection** = one artifact on one client. **Hunt** = the same artifact on all clients, including clients that connect later.
- A hunt starts **Paused** as a safeguard. After all current clients finish it stays **Running** until it expires (one week), so late clients still receive it. Clients pick up hunts when they poll the server (the Foreman), not instantly — about 3 minutes here.

### Windows.System.Pslist
All processes with PID, PPID, command line, hashes (MD5, SHA1, SHA256) and Authenticode signature status. Triage tips:
- **PPID is one of the most important fields**: `powershell.exe` spawned by `winword.exe` usually means a malicious macro (T1566.001).
- Legitimate services (Velociraptor, Wazuh agent) have `services.exe` as parent. An unknown binary from `Temp` or `Public` with parent `services.exe` suggests a malicious service (e.g., PsExec, T1569.002, Event 7045).
- `smss.exe` should have PID 4 (System) as parent and run from `System32`; anything else suggests masquerading (T1036).
- Start an investigation with unsigned processes.

### Baseline: scheduled tasks
Hunt **`Baseline - Scheduled Tasks`** with `Windows.System.TaskScheduler` on WS01 before any attack: **227 tasks**, all legitimate. You cannot know what is abnormal until you know what is normal.

- The only task outside `\Microsoft\` was `\CreateExplorerShellUnelevatedTask` (`C:\Windows\explorer.exe /NOUACCHECK`), a legitimate Windows task created when an elevated program opens Explorer. Lesson: "outside `\Microsoft\`" is not enough on its own — check the command, path and principal. An attacker can also do the opposite and give a malicious task a Microsoft-like name (T1036.004).
- Suspicious task indicators: outside `\Microsoft\`, running from `AppData`, `Temp` or `Public`, or `powershell.exe` with `-enc` or `-w hidden`.
- Windows updates add and change tasks, so a baseline must be refreshed periodically. When a new task appears, first ask whether an update or install happened at the same time.
- This baseline approach was reused on WS02 in Scenario 5 (225 tasks before the attack) and surfaced the persistence task `\T1053_005_onlogon`.

## 4. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| Release filter found no Linux file | Assets became `.gz` in 0.77.3 | Broadened the filter and inspected all options |
| `client.config.yaml` not written by the wizard | Expected in newer versions | Built the MSI with `Server.Utils.CreateMSI` |
| `cd $env:USERPROFILE\Downloads` failed | The window was cmd, not PowerShell | Run `powershell` first (`%USERPROFILE%` is the cmd syntax) |
| Service not created after the first `msiexec` | Relative MSI path, and `/qn` hid the failure | Full path in `$msi`; confirm with `Test-Path` |
| Hunt notebook empty although "Completed" | The view had not refreshed; the Log showed `Sending response ... (227 rows)` | Open the collection's Results (source `/Analysis`) or recalculate. "Completed" does not mean "found nothing" — read the Log before concluding |
| Hunt showed "Total scheduled = 0" | The Overview page does not auto-refresh; the hunt had already finished before a service restart | Refresh the page before diagnosing |
| Hunt results for a single host not under Hunts | It was run as a collection, not a hunt | Look under the client's **Collected** tab |

## 5. Screenshots

Phase 4 screenshots are in [`screenshots/phase-4/`](../screenshots/phase-4/).
