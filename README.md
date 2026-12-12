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
