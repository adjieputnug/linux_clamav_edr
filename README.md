# Linux ClamAV EDR

Universal automated installer, uninstaller, CLI security suite, and **Native Rust Desktop Control Center + Lightweight System Tray UI** combining **ClamAV Real-Time On-Access Prevention (`fanotify`)**, **Category-Based Web Filter**, **nftables Apps Filter (+ optional OpenSnitch integration)**, **Endpoint Firewall**, and **Suricata Network IDS + Hybrid TLS/JA3 Botnet Inspection + Active IPS Auto-Ban** across major Linux distributions.

## Screenshots

### Security Control Center & All-Layer Dashboard

![Linux ClamAV EDR Dashboard](./assets/screenshots/01-dashboard.png)

### Feature Tabs Showcase

| Manual Scanner | Scanner Exclusions |
| :---: | :---: |
| ![Manual Scanner](./assets/screenshots/02-manual-scanner.png) | ![Scanner Exclusions](./assets/screenshots/03-scanner-exclusions.png) |

| Web Filter (Category Feeds & Block Page) | Apps Filter (Isolation & Firewall) |
| :---: | :---: |
| ![Web Filter](./assets/screenshots/04-web-filter.png) | ![Apps Filter](./assets/screenshots/05-apps-filter.png) |

| Endpoint Firewall (`nftables`) | Network IDS / Active IPS (Suricata + WARP) |
| :---: | :---: |
| ![Endpoint Firewall](./assets/screenshots/06-firewall.png) | ![Network IDS / Active IPS](./assets/screenshots/07-ids-ips.png) |

| Quarantine Manager | Live Logs (`journalctl`) |
| :---: | :---: |
| ![Quarantine Manager](./assets/screenshots/08-quarantine.png) | ![Live Logs](./assets/screenshots/09-live-logs.png) |

| About & Upstream References |
| :---: |
| ![About & References](./assets/screenshots/10-about.png) |

### Dynamic Web Filter Block Pages (`127.0.0.2:80` & `443`)

When a blocked HTTP or HTTPS domain is accessed, `clam-blockpage.service` (backed by the local Sinkhole-CA) serves an instant `403 Forbidden` page dynamically identifying the blocked URL, security category, threat feed reference, and whitelist command:

| Cryptomining (`NoCoin`) | Malware & Phishing (`Malware-Filter / Phishing Army`) | Ads & Trackers (`StevenBlack`) |
| :---: | :---: | :---: |
| ![Cryptomining Block Page](./assets/screenshots/11-blockpage-cryptomining.png) | ![Malware & Phishing Block Page](./assets/screenshots/12-blockpage-malware.png) | ![Ads & Trackers Block Page](./assets/screenshots/13-blockpage-ads.png) |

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
  - **Web Filter Tab**: Toggle DNS/`/etc/hosts` sinkhole, configure category feeds (`Malware & Phishing`, `Botnet C2`, `Cryptomining`, `Ads & Trackers`, `Adult & Gambling`), enable/disable daily Threat Intel auto-update (`clam-intel-update.timer`), and manage custom domain blacklists/whitelists.
  - **Apps Filter Tab**: Toggle `nftables` outbound filter, block/unblock IPs/CIDRs and TCP/UDP ports, launch isolated offline apps (`clamav-no-net` group), and control optional OpenSnitch.
  - **Firewall Tab (`clam-firewall`)**: Endpoint Firewall (`inet clamav_edr_firewall`) with quick toggles for **Block ICMP Ping**, **Block Inbound SSH (22)**, **Default-Deny Unsolicited Inbound**, **Anti-Port-Scan** (Null/Xmas/SYN-FIN/SYN-RST), and custom inbound/outbound TCP/UDP port & IPv4/CIDR blocking.
  - **IDS / IPS Tab**: Setup/start/stop Suricata IDS + `clam-ips-watcher.service` auto-ban, update Emerging Threats Open + **abuse.ch SSLBL / JA3** + **Feodo Tracker C2** + **Spamhaus DROP** feeds, view last signature update timestamp, toggle daily auto-update, inspect `eve.json` alerts, control Cloudflare WARP (`warp-cli` + `CloudflareWARP` interface auto-detection), and ban/unban IPv4 addresses in `nftables` (24h TTL).
  - **About Tab**: Displays application version, author, MIT license, GitHub repository URL, and upstream project references/licenses.
- **Web Filter, HTTPS Sinkhole-CA Block Page & Daily Auto-Update (`clam-webfilter`)**: Organizes **Curben Malware-Filter (URLhaus & Phishing mirrors)**, **Phishing Army**, **Firebog RPiList Malware**, **NoCoin**, and **StevenBlack Hosts** into toggleable security categories redirected to `127.0.0.2` in `/etc/hosts`, with custom blacklist/whitelist overrides, DNS cache flushing, daily timer updates (`clam-intel-update.timer`), a dedicated **Linux ClamAV EDR Sinkhole CA** automatically trusted by the OS and browsers (Chrome, Brave, Chromium, Edge, Firefox/Flatpak via `update-ca-trust`/`certutil`/enterprise policy), and a lightweight Rust HTTP/HTTPS block page server (`clamav-edr-ui --blockpage` via `clam-blockpage.service` on `127.0.0.2:80` & `127.0.0.2:443`) displaying HTTP 403 block details *(only traffic already redirected to `127.0.0.2` touches the Sinkhole-CA; normal HTTPS traffic is never intercepted)*.
- **Apps Filter (`clam-appfilter`)**: Manages `nftables` table `inet clamav_edr_appfilter` to block outbound IPv4/CIDR targets and TCP/UDP ports, provides per-app network isolation via the `clamav-no-net` group (`clam-appfilter run-offline <cmd>`), and integrates with OpenSnitch.
- **Endpoint Firewall (`clam-firewall`)**: Hardens host ingress/egress via `nftables` (`inet clamav_edr_firewall`, running cleanly alongside `firewalld`/`ufw`) with persistent systemd boot unit (`clam-firewall.service`).
- **Network IDS, Hybrid TLS/JA3 Botnet Inspection & Active IPS (`clam-ids`)**: Zero-breakage TLS/SSL botnet detection inspecting TLS SNI, X.509 certificates, and **JA3** fingerprints via **Suricata** + **abuse.ch SSLBL** rules alongside **Emerging Threats Open**, automatically prefers `CloudflareWARP` interface when WARP is connected, enforces **Feodo Tracker C2** & **Spamhaus DROP** blocklists in kernel `nftables` (`inet clamav_edr_ips c2_blocklist`), and bans external severity `<= 2` attackers for 24 hours (`banned_ips`).

### Why Native Rust Instead of Python/PyQt5?

| Metric / Aspect | Python + PyQt5 | Native Rust (`eframe` + `ksni` + `rfd`) |
| :--- | :--- | :--- |
| **Runtime Dependencies** | Python 3 + `PyQt5` / Qt5 C++ libraries (~100+ MB distro packages) | Zero interpreter/Qt runtime needed (single self-contained binary) |
| **Tray Daemon Footprint** | Spawns full Qt GUI event loop (~45–80 MB RSS idle) | `--tray` runs pure D-Bus `ksni` daemon with no OpenGL context (~5–12 MB RSS idle) |
| **Distribution Compatibility** | Varies across `rpm-ostree`, `dnf`, `apt`, `pacman`, `zypper` package names | Identical single compiled ELF binary across distros |
- **Automatic Cloudflare WARP Setup**: The installer configures the official Cloudflare WARP repository and installs `cloudflare-warp` (`rpm-ostree`, `dnf`, `apt`, `zypper`) alongside ClamAV so WARP tunnel awareness and IDS/IPS integration work out of the box.
- **Unified One-Click Start/Stop (`clam-start` / `clam-stop`)**: Start Protection and Stop Protection toggle ClamAV On-Access EDR, Web Filter, Apps Filter, Endpoint Firewall, and IDS/IPS together in one click or single command.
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
| `clam-start` | Enable and start all ClamAV EDR, Web Filter, Apps Filter, Firewall, & IDS/IPS layers |
| `clam-stop` | Stop and disable all ClamAV EDR, Web Filter, Apps Filter, Firewall, & IDS/IPS layers |
| `clam-restore` | Interactively restore a quarantined file from `$HOME/clamav_quarantine` to `$HOME/clamav_restored` |
| `clam-webfilter` | Manage Web Filter, Sinkhole-CA trust store, & timer (`status`, `enable`, `disable`, `update`, `setup-ca`, `remove-ca`, `set-category`, `enable-autoupdate`) |
| `clam-appfilter` | Manage `nftables` Apps Filter, offline isolation, & OpenSnitch (`status`, `enable`, `disable`, `block-ip`, `block-port`, `run-offline`) |
| `clam-firewall` | Manage Endpoint Firewall (`status`, `enable`, `disable`, `toggle`, `block-port`, `block-ip`) |
| `clam-ids` | Manage Suricata IDS, SSLBL/JA3, C2 blocklists, daily auto-update, WARP, & IPS auto-ban (`status`, `setup`, `start`, `stop`, `update-intel`, `enable-autoupdate`, `alerts`, `ban`, `unban`) |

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
| **rustls** | https://github.com/rustls/rustls | Apache-2.0 / ISC / MIT |
| **rcgen** | https://github.com/rustls/rcgen | MIT / Apache-2.0 |
| **rpm-ostree** (CoreOS / Fedora Atomic) | https://github.com/coreos/rpm-ostree | LGPL-2.0 / Apache-2.0 / MIT |
| **Info-ZIP** (`zip` & `unzip`) | https://infozip.sourceforge.net/ | Info-ZIP License |
| **libnotify** (`notify-send`) | https://gitlab.gnome.org/GNOME/libnotify | LGPL-2.1 |
| **abuse.ch Feodo Tracker / SSLBL** | https://abuse.ch/ | CC0 1.0 Public Domain |
| **Malware-Filter (URLhaus & Phishing mirrors)** | https://gitlab.com/malware-filter/urlhaus-filter | MIT |
| **Phishing Army** | https://phishing.army/ | MPL-2.0 |
| **Spamhaus DROP** | https://www.spamhaus.org/blocklists/do-not-route-or-peer/ | Public / Free Threat Feed |
| **Firebog / RPiList Malware** | https://v.firebog.net/ | Community Open Feed |
| **NoCoin (`adblock-nocoin-list`)** | https://github.com/hoshsadiq/adblock-nocoin-list | MIT |
| **StevenBlack Unified Hosts** | https://github.com/StevenBlack/hosts | MIT |
| **nftables** (Netfilter) | https://netfilter.org/projects/nftables/ | GPL-2.0 |
| **OpenSnitch** | https://github.com/evilsocket/opensnitch | GPL-3.0 |
| **Suricata** (OISF) | https://suricata.io/ \| https://github.com/OISF/suricata | GPL-2.0 |
| **Emerging Threats Open** | https://rules.emergingthreats.net/ | BSD |
| **Cloudflare WARP CLI** (Optional integration) | https://developers.cloudflare.com/warp-client/ | Proprietary (External Client) |

> **Disclaimer:** This is an independent community automation project and is not officially affiliated with, endorsed by, or sponsored by Cisco/ClamAV, upstream Rust crate authors, or any Linux distribution vendor.
