# Bazzite ClamAV EDR

Automated installer, uninstaller, and CLI management toolkit for **ClamAV Real-Time On-Access Prevention (`fanotify`)** with active quarantine response on **Bazzite OS** (Fedora Atomic / OSTree).

## Features

- **Kernel-Level Pre-Execution Blocking (`OnAccessPrevention yes`)**: Uses Linux `fanotify` to block malicious file reads/executions before they run.
- **Hardware-Adaptive Tuning**: Automatically detects CPU model, thread count, and total RAM to configure `MaxThreads`, `OnAccessMaxThreads`, `MaxConnectionQueueLength`, `OnAccessMaxFileSize`, and timeouts.
- **PUA Detection**: Enables `DetectPUA yes` while excluding `Packed` and `Win.Packer` to avoid false positives on legitimate games and utilities.
- **Active Quarantine Watcher (`clam-watcher`)**: Monitors `clamd@scan` and `clamav-clamonacc` logs, atomically moves detected threats to `$HOME/clamav_quarantine` (locked to `root:root` `0700`), compresses them into password-protected ZIPs (`infected`, `chmod 400`), and sends desktop notifications (`notify-send`).
- **7-Day Quarantine Retention (`clam-cleanup.timer`)**: Automatically deletes quarantined archives older than 7 days.
- **Bazzite-Friendly Exclusions**: Pre-configured exclusions for Steam, Flatpak, Podman/Distrobox containers, Wine/Bottles, Lutris, Waydroid, DuckStation, PCSX2, Chrome, Brave, Firefox, and `.AppImage` FUSE mounts.

## Installation

1. Clone this repository:
   ```bash
   git clone https://github.com/adjieputnug/bazzite_clamav_edr.git
   cd bazzite_clamav_edr
   ```
2. Run the installer with `sudo`:
   ```bash
   sudo ./clamav_bazzite_installer.sh
   ```
   > **Note (Immutable OS):** On the first run, if `clamav`, `clamd`, `clamav-update`, `zip`, or `unzip` are not yet layered, the script will install them via `rpm-ostree` and ask you to `systemctl reboot`. After rebooting, run `sudo ./clamav_bazzite_installer.sh` again to complete the configuration.

## CLI Commands

After installation, the following commands are available globally from your terminal:

| Command | Description |
| :--- | :--- |
| `clam-status` | Show the live status of all 5 ClamAV EDR services and timers |
| `clam-start` | Enable and start all ClamAV EDR services in safe dependency order |
| `clam-stop` | Stop and disable all ClamAV EDR services and timers |
| `clam-restore` | Interactively restore a quarantined file from `$HOME/clamav_quarantine` to `$HOME/clamav_restored` |

## Uninstallation

To completely remove ClamAV EDR (services, overrides, CLI commands, configs, virus databases, quarantine/restore folders, SELinux boolean, and `rpm-ostree` layered packages):

```bash
sudo ./clamav_bazzite_uninstaller.sh
```
Then reboot with `systemctl reboot` to finalize the `rpm-ostree` layer removal.

## Sources, Attribution & Licensing

This project's automation scripts are licensed under the **MIT License** (see [LICENSE](./LICENSE)).

The scripts configure and orchestrate the following upstream open-source projects via system packages (not bundled or redistributed in this repository):

| Upstream Project | Source / Documentation | License |
| :--- | :--- | :--- |
| **ClamAV** (Cisco Talos) | https://www.clamav.net/ \| https://github.com/Cisco-Talos/clamav \| https://docs.clamav.net/ | GPL-2.0 |
| **Bazzite OS** (Universal Blue) | https://bazzite.gg/ \| https://github.com/ublue-os/bazzite | Apache-2.0 |
| **rpm-ostree** (CoreOS / Fedora Atomic) | https://github.com/coreos/rpm-ostree | LGPL-2.0 / Apache-2.0 / MIT |
| **Info-ZIP** (`zip` & `unzip`) | https://infozip.sourceforge.net/ | Info-ZIP License |
| **libnotify** (`notify-send`) | https://gitlab.gnome.org/GNOME/libnotify | LGPL-2.1 |

> **Disclaimer:** This is an independent community automation project and is not officially affiliated with, endorsed by, or sponsored by Cisco/ClamAV or Universal Blue/Bazzite.
