# Linux ClamAV EDR

Universal automated installer, uninstaller, CLI management toolkit, and **Desktop Control Center + System Tray UI** for **ClamAV Real-Time On-Access Prevention (`fanotify`)** with active quarantine response across major Linux distributions.

## Supported Linux Distributions

The installer automatically detects your distribution's package manager, ClamAV configuration paths, runtime sockets, and systemd unit names:

| Distribution Family | Package Manager | Config Path |
| :--- | :--- | :--- |
| **Fedora Atomic / OSTree** (Bazzite, Silverblue, Kinoite, Aurora, Bluefin) | `rpm-ostree` | `/etc/clamd.d/scan.conf` |
| **Fedora / RHEL / Rocky / AlmaLinux** | `dnf` | `/etc/clamd.d/scan.conf` |
| **Debian / Ubuntu / Linux Mint / Pop!_OS / Kali** | `apt-get` | `/etc/clamav/clamd.conf` |
| **Arch Linux / Manjaro / EndeavourOS / CachyOS** | `pacman` | `/etc/clamav/clamd.conf` |
| **openSUSE Tumbleweed / Leap** | `zypper` | `/etc/clamd.conf` or `/etc/clamd.d/scan.conf` |

## Features

- **Desktop Control Center & Dynamic System Tray (`clamav-edr-ui`)**:
  - Live vector shield tray icon (**Green** = Protected, **Amber** = Partial, **Red** = Unprotected) with quick tray actions (`Start`, `Stop`, `Update Signatures`, `Quick Scan...`).
  - **Dashboard**: Real-time 5-layer service status table and one-click controls via `pkexec`.
  - **Manual Scanner**: Scan any file or folder using `clamdscan --fdpass` (with `clamscan` fallback).
  - **Quarantine Manager**: Browse, restore to `$HOME/clamav_restored`, or permanently delete quarantined archives.
  - **Live Logs**: Filterable `journalctl` viewer with `Threats Only (FOUND)` toggle.
  - **Exclusions Manager**: Add or remove `OnAccessExcludePath` folders directly from the UI.
- **Kernel-Level Pre-Execution Blocking (`OnAccessPrevention yes`)**: Uses Linux `fanotify` to block malicious file reads/executions before they run.
- **Hardware-Adaptive Tuning**: Automatically detects CPU model, thread count, and total RAM to configure `MaxThreads`, `OnAccessMaxThreads`, `MaxConnectionQueueLength`, `OnAccessMaxFileSize`, and timeouts.
- **PUA Detection**: Enables `DetectPUA yes` while excluding `Packed` and `Win.Packer` to minimize false positives on legitimate games and packed utilities.
- **Active Quarantine Watcher (`clam-watcher`)**: Monitors `clamd` and `clamonacc` logs, atomically moves detected threats to `$HOME/clamav_quarantine` (locked to `root:root` `0700`), compresses them into password-protected ZIPs (`infected`, `chmod 400`), and sends desktop notifications (`notify-send`).
- **7-Day Quarantine Retention (`clam-cleanup.timer`)**: Automatically deletes quarantined archives older than 7 days.
- **Desktop-Friendly Exclusions**: Pre-configured exclusions for Steam, Flatpak, Podman/Distrobox containers, Wine/Bottles, Lutris, Waydroid, DuckStation, PCSX2, Chrome, Brave, Firefox, and `.AppImage` FUSE mounts.

## Installation

1. Clone this repository:
   ```bash
   git clone https://github.com/adjieputnug/linux_clamav_edr.git
   cd linux_clamav_edr
   ```
2. Run the universal installer with `sudo`:
   ```bash
   sudo ./clamav_linux_installer.sh
   ```
   > **Note (Immutable / OSTree Systems):** On the first run, if packages are not yet layered, the script installs them via `rpm-ostree` and prompts you to run `systemctl reboot`. After rebooting, run `sudo ./clamav_linux_installer.sh` again to complete the configuration.

## Desktop UI & CLI Commands

Launch **Linux ClamAV EDR** from your application menu, or run from terminal:

| Command | Description |
| :--- | :--- |
| `clamav-edr-ui` | Launch the Desktop Control Center & System Tray (`--tray` starts minimized in tray) |
| `clam-status` | Show the live status of all 5 ClamAV EDR services and timers |
| `clam-start` | Enable and start all ClamAV EDR services in safe dependency order |
| `clam-stop` | Stop and disable all ClamAV EDR services and timers |
| `clam-restore` | Interactively restore a quarantined file from `$HOME/clamav_quarantine` to `$HOME/clamav_restored` |

## Uninstallation

To completely remove Linux ClamAV EDR (services, overrides, UI, autostart entries, CLI commands, configs, virus databases, quarantine/restore folders, SELinux boolean if applicable, and ClamAV packages):

```bash
sudo ./clamav_linux_uninstaller.sh
```
On immutable (`rpm-ostree`) systems, reboot with `systemctl reboot` afterward to finalize layer removal.

## Sources, Attribution & Licensing

This project's scripts and UI code are licensed under the **MIT License** (see [LICENSE](./LICENSE)).

The project configures and orchestrates the following upstream open-source projects via system packages (not bundled or redistributed in this repository):

| Upstream Project | Source / Documentation | License |
| :--- | :--- | :--- |
| **ClamAV** (Cisco Talos) | https://www.clamav.net/ \| https://github.com/Cisco-Talos/clamav \| https://docs.clamav.net/ | GPL-2.0 |
| **Qt / PyQt5** (The Qt Company / Riverbank Computing) | https://www.qt.io/ \| https://riverbankcomputing.com/software/pyqt/ | GPL-3.0 |
| **rpm-ostree** (CoreOS / Fedora Atomic) | https://github.com/coreos/rpm-ostree | LGPL-2.0 / Apache-2.0 / MIT |
| **Info-ZIP** (`zip` & `unzip`) | https://infozip.sourceforge.net/ | Info-ZIP License |
| **libnotify** (`notify-send`) | https://gitlab.gnome.org/GNOME/libnotify | LGPL-2.1 |

> **Disclaimer:** This is an independent community automation project and is not officially affiliated with, endorsed by, or sponsored by Cisco/ClamAV, The Qt Company, Riverbank Computing, or any Linux distribution vendor.
