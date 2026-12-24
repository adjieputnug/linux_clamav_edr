# Linux ClamAV EDR Ultimate Edition

Universal automated installer, uninstaller, CLI security suite, and **Native Rust Desktop Control Center + Lightweight System Tray UI** combining **ClamAV Real-Time On-Access Prevention (`fanotify`)**, **DNS/Hosts Web Filter**, **nftables Apps Filter (+ OpenSnitch integration)**, and **Suricata Network IDS + Active IPS Auto-Ban** across major Linux distributions.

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

- **Native Rust Desktop Control Center & Lightweight System Tray (`clamav-edr-ui`)**:
  - Single native binary compiled in Rust (`eframe`/`egui` + pure-Rust `ksni` StatusNotifierItem + XDG Portal `rfd`) — zero Python/PyQt runtime overhead, ultra-low idle tray footprint, and native Wayland `app_id` + custom vector shield icon (`clamav-edr.svg`).
  - Live shield tray icon (**Green** = Protected, **Amber** = Partial, **Red** = Unprotected) with quick tray actions (`Open Control Center`, `Start Protection`, `Stop Protection`, `Update Signatures`).
  - **Dashboard**: Real-time service status table and one-click controls via `pkexec`.
  - **Manual Scanner**: Scan any file or folder using `clamdscan --fdpass` (with `clamscan` fallback).
  - **Quarantine Manager**: Browse, restore to `$HOME/clamav_restored`, or permanently delete quarantined archives.
  - **Live Logs**: Filterable `journalctl` viewer with `Threats Only (FOUND)` toggle.
  - **Exclusions Manager**: Add or remove `OnAccessExcludePath` folders directly from the UI.
  - **Web Filter Tab**: Toggle DNS/`/etc/hosts` sinkhole, pull latest URLhaus & Phishing Army feeds, and manage custom domain blacklists/whitelists.
  - **Apps Filter Tab**: Toggle `nftables` outbound filter, block/unblock IPs/CIDRs and TCP/UDP ports, launch isolated offline apps (`clamav-no-net` group), and control OpenSnitch.
  - **IDS / IPS Tab**: Setup/start/stop Suricata IDS + `clam-ips-watcher.service` auto-ban, update Emerging Threats Open rules, view `eve.json` alerts, and ban/unban IPv4 addresses in `nftables` (24h TTL).
- **Web Filter (`clam-webfilter`)**: Aggregates **abuse.ch URLhaus** and **Phishing Army** threat feeds into a managed `/etc/hosts` block (`0.0.0.0`) with custom blacklist/whitelist overrides and automatic DNS cache flushing (`resolvectl`/`systemd-resolve`/`nscd`).
- **Apps Filter (`clam-appfilter`)**: Manages `nftables` table `inet clamav_edr_appfilter` to block outbound IPv4/CIDR targets and TCP/UDP ports, provides per-app network isolation via the `clamav-no-net` group (`clam-appfilter run-offline <cmd>`), and integrates with OpenSnitch.
- **Network IDS & Active IPS (`clam-ids`)**: Installs and orchestrates **Suricata IDS** with **Emerging Threats Open** rules on your primary default-route interface, and runs `clam-ips-watcher.service` to monitor `/var/log/suricata/eve.json` and automatically ban external attacker IPs (severity `<= 2`) for 24 hours in `nftables` (`inet clamav_edr_ips banned_ips`).

### Why Native Rust Instead of Python/PyQt5?

| Metric / Aspect | Python + PyQt5 | Native Rust (`eframe` + `ksni` + `rfd`) |
| :--- | :--- | :--- |
| **Runtime Dependencies** | Python 3 + `PyQt5` / Qt5 C++ libraries (~100+ MB distro packages) | Zero interpreter/Qt runtime needed (single self-contained binary) |
| **Tray Daemon Footprint** | Spawns full Qt GUI event loop (~45–80 MB RSS idle) | `--tray` runs pure D-Bus `ksni` daemon with no OpenGL context (~5–12 MB RSS idle) |
| **Distribution Compatibility** | Varies across `rpm-ostree`, `dnf`, `apt`, `pacman`, `zypper` package names | Identical single compiled ELF binary across distros |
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
| `clam-status` | Show the live status of ClamAV EDR, Web Filter, Apps Filter, and Suricata IDS/IPS |
| `clam-start` | Enable and start all ClamAV EDR services in safe dependency order |
| `clam-stop` | Stop and disable all ClamAV EDR services and timers |
| `clam-restore` | Interactively restore a quarantined file from `$HOME/clamav_quarantine` to `$HOME/clamav_restored` |
| `clam-webfilter` | Manage URLhaus/Phishing Army `/etc/hosts` Web Filter (`status`, `enable`, `disable`, `update`, `block`, `unblock`, `allow`) |
| `clam-appfilter` | Manage `nftables` Apps Filter, offline isolation, & OpenSnitch (`status`, `enable`, `disable`, `block-ip`, `block-port`, `run-offline`) |
| `clam-ids` | Manage Suricata IDS & active IPS auto-ban (`status`, `setup`, `start`, `stop`, `update-rules`, `alerts`, `ban`, `unban`) |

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
| **egui / eframe** | https://github.com/emilk/egui | MIT / Apache-2.0 |
| **ksni** (StatusNotifierItem) | https://github.com/iovxw/ksni | MIT / Apache-2.0 |
| **rfd** (Rusty File Dialogs) | https://github.com/PolyMeilex/rfd | MIT |
| **rpm-ostree** (CoreOS / Fedora Atomic) | https://github.com/coreos/rpm-ostree | LGPL-2.0 / Apache-2.0 / MIT |
| **Info-ZIP** (`zip` & `unzip`) | https://infozip.sourceforge.net/ | Info-ZIP License |
| **libnotify** (`notify-send`) | https://gitlab.gnome.org/GNOME/libnotify | LGPL-2.1 |
| **abuse.ch URLhaus** | https://urlhaus.abuse.ch/ | CC0 1.0 Public Domain |
| **Phishing Army** | https://phishing.army/ | MPL-2.0 |
| **nftables** (Netfilter) | https://netfilter.org/projects/nftables/ | GPL-2.0 |
| **OpenSnitch** | https://github.com/evilsocket/opensnitch | GPL-3.0 |
| **Suricata** (OISF) | https://suricata.io/ \| https://github.com/OISF/suricata | GPL-2.0 |
| **Emerging Threats Open** | https://rules.emergingthreats.net/ | BSD |

> **Disclaimer:** This is an independent community automation project and is not officially affiliated with, endorsed by, or sponsored by Cisco/ClamAV, upstream Rust crate authors, or any Linux distribution vendor.
