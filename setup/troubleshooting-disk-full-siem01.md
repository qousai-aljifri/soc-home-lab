# Troubleshooting: Host Disk Filled by SIEM01 Snapshot Deltas

**Date:** 2026-11-16 (+03) · **Author:** Qousai Aljifri · **Lab:** SOC Home Lab (soclab.local)
> Repo path: setup/troubleshooting-disk-full-siem01.md · Occurred during: [Phase 4](04-velociraptor.md)

## Symptom
Free space on the host laptop dropped from **201 GB to 7 GB in two days**, and the laptop froze.

## Diagnosis (largest to smallest)

| Step | Check | Result |
|---|---|---|
| 1 | Shut down all VMs cleanly (Shut down, not Suspend) | A little space came back |
| 2 | WizTree on the host | `Documents\Virtual Machines` = 185 GB; SIEM01 alone = 109 GB, other VMs normal |
| 3 | SIEM01's files | Base disk 5.9 GB, `-000001.vmdk` 58.4 GB, `-000002.vmdk` 40.8 GB, `.vmem` 4 GB |
| 4 | Inside the VM: `df -h /` | Only 26 GB used. The ~100 GB was repeated write-and-delete, not real data |
| 5 | `sudo du -xh --max-depth=2 /var \| sort -h \| tail` | `/var/ossec/queue` = 14 GB → `/var/ossec/queue/vd` = 13 GB |
| 6 | Root cause | Wazuh **Vulnerability Detection** downloads, unpacks and updates its vulnerability database continuously |

**Why the host disk grew while the guest looked normal:** after a snapshot, a VM no longer writes to its base disk; every write goes to a delta file (`-000001.vmdk`). Deleting a file inside the guest does not shrink the delta. A service that writes and deletes 5 GB twenty times produces a ~100 GB delta while `df -h` inside the VM looks fine.

## Fix

1. Stop the manager: `sudo systemctl stop wazuh-manager`.
2. Disable the feature, editing only inside its block:

```bash
sudo sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' /var/ossec/etc/ossec.conf
```

3. Empty the queue but keep the directory and its permissions, then start the manager:

```bash
sudo find /var/ossec/queue/vd -mindepth 1 -delete
sudo systemctl start wazuh-manager
```

Disk use inside the VM dropped from 26 GB to 12 GB.

4. Free temporary space on the host first (an old VM and ISO files), because consolidating snapshots needs scratch space: 41 GB free.
5. Delete the snapshot with the smaller merge first (Snapshot Manager → consolidate): 75 GB free.
6. Delete the second snapshot: 82 GB free.
7. Verify all services after consolidation (three Wazuh services + `velociraptor_server` active).
8. Stop the services, shrink the disk, reboot:

```bash
sudo vmware-toolbox-cmd disk shrink /
```

Final free space on the host: **135 GB**.

## Lessons
- Snapshot deltas grow with every write, even when the guest deletes the data. Host-side file sizes and `df -h` inside the guest can disagree a lot.
- A snapshot taken while the VM is running also saves its RAM (`.vmem`, 4 GB for SIEM01). Take snapshots with the VM powered off.
- Deleting a snapshot does not delete current data: it removes the restore point and merges the delta. The merge needs free space, so start with the smaller merge.
- Never delete `.vmdk` files by hand. Delta files form a chain; removing one breaks the VM. Use Snapshot Manager only.
- A virtual disk does not shrink on its own after files are deleted. `disk shrink` zeroes free space so VMware can reclaim it, and it only works without snapshots. The guest disk is temporarily 100 % full during the shrink, so stop services first. (An SSH session that stalls at "Progress: 100" is expected; the VM pauses while shrinking.)
- `du -xh --max-depth=N <path> | sort -h | tail` is the fastest way to find what is filling a Linux disk, one level at a time.
- `sed -i '/start/,/end/ s|old|new|'` edits only between two markers, so it cannot change a same-named setting elsewhere in the file. Verify with `grep` afterwards (an earlier `nano` edit had been closed without saving).
- Vulnerability Detection is disk-heavy and unrelated to attack detection, so it stays disabled in this small lab.
- Method: go from large to small (disk → folder → VM → file → inside the OS → directory → service), and do not delete anything until the root cause is known, or the problem comes back.

## Prevention
- Check free space on the host before starting the lab each day; if it is below 30 GB, stop and find out why.
- Keep at most one snapshot per VM, taken while powered off, and delete the old one after taking the new one.
- Check the size of the VM folder regularly with WizTree.
