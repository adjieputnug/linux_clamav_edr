#!/bin/bash
# ==============================================================================
# Linux ClamAV EDR - Universal Automated Uninstaller
# Repository : https://github.com/adjieputnug/linux_clamav_edr
# License    : MIT License (see LICENSE)
# Upstream   : ClamAV (https://www.clamav.net/, GPL-2.0) | egui/eframe, ksni, rfd (MIT / Apache-2.0)
# ==============================================================================

if [ "$EUID" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

GREEN='\033[1;32m'
RED='\033[1;31m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
NC='\033[0m'

if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    REAL_USER="$SUDO_USER"
elif [ -n "${PKEXEC_UID:-}" ] && [ "$PKEXEC_UID" -ne 0 ] 2>/dev/null; then
    REAL_USER=$(id -un "$PKEXEC_UID" 2>/dev/null)
else
    REAL_USER=$(who am i 2>/dev/null | awk '{print $1}')
    if [ -z "$REAL_USER" ] || [ "$REAL_USER" == "root" ]; then
        REAL_USER=$(id -un 1000 2>/dev/null)
    fi
fi

if [ -z "$REAL_USER" ] || [ "$REAL_USER" == "root" ]; then
    echo -e "${RED}❌ Gagal mendeteksi user asli. Jalankan script ini dari sesi user biasa menggunakan 'sudo'.${NC}"
    exit 1
fi

RAW_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
USER_HOME=$(realpath "$RAW_HOME")

echo "=========================================================="
echo "  Linux ClamAV EDR - Universal Uninstaller                "
echo "  Target User     : $REAL_USER"
echo "  Home Directory  : $USER_HOME"
echo "=========================================================="
echo -e "${YELLOW}⚠️  PERINGATAN: Proses ini akan menghapus secara permanen:${NC}"
echo "   1. Seluruh service & timer ClamAV EDR (clamd, clamonacc, freshclam, watcher, cleanup)"
echo "   2. Seluruh command CLI (clam-start, clam-stop, clam-status, clam-restore)"
echo "   3. Aplikasi Desktop UI, Tray Autostart, & menu launcher (clamav-edr-ui)"
echo "   4. Konfigurasi, backup, dan database signature (/etc/clamd.d, /etc/clamav, /var/lib/clamav)"
echo "   5. Folder karantina ($USER_HOME/clamav_quarantine) & folder restore ($USER_HOME/clamav_restored)"
echo "   6. Paket ClamAV yang terpasang pada sistem"
echo "----------------------------------------------------------"

read -r -p "Apakah Anda yakin ingin melanjutkan uninstall sampai bersih? [y/N]: " CONFIRM
if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
    echo "Uninstall dibatalkan."
    exit 0
fi

echo ""
# [TAHAP 1] Hentikan & Nonaktifkan Seluruh Layanan, UI, dan Timer
echo "[1/7] Menghentikan dan menonaktifkan seluruh service, UI tray, & timer..."
SERVICES=(
    "clam-blockpage.service"
    "clam-intel-update.timer"
    "clam-intel-update.service"
    "clam-firewall.service"
    "clam-ips-watcher.service"
    "suricata.service"
    "suricata-ids.service"
    "clam-watcher.service"
    "clamav-clamonacc.service"
    "clamonacc.service"
    "clamd@scan.service"
    "clamav-daemon.service"
    "clamd.service"
    "clamav-freshclam.service"
    "freshclam.service"
    "clamav-freshclam-once.timer"
    "clamav-freshclam-once.service"
    "clam-cleanup.timer"
    "clam-cleanup.service"
)

for svc in "${SERVICES[@]}"; do
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
done

pkill -9 -f "clamav-edr-ui" 2>/dev/null || true
pkill -9 -f "/usr/local/bin/clam-watcher.sh" 2>/dev/null || true
pkill -9 -f "/usr/local/bin/clam-ips-watcher.sh" 2>/dev/null || true
pkill -9 -x "clamonacc" 2>/dev/null || true
pkill -9 -x "clamd" 2>/dev/null || true
pkill -9 -x "freshclam" 2>/dev/null || true

# [TAHAP 2] Hapus Unit Systemd Custom, Rules nftables, & Drop-in Override
echo "[2/7] Menghapus unit systemd custom, sandbox override, Web Filter hosts, & nftables..."
if command -v clam-webfilter >/dev/null 2>&1; then
    clam-webfilter disable 2>/dev/null || true
    clam-webfilter remove-ca 2>/dev/null || true
fi
if [ -f /etc/hosts ] && grep -qF "# >>> CLAMAV-EDR-WEBFILTER BEGIN >>>" /etc/hosts; then
    awk '
        $0 == "# >>> CLAMAV-EDR-WEBFILTER BEGIN >>>" { skip=1; next }
        $0 == "# <<< CLAMAV-EDR-WEBFILTER END <<<" { skip=0; next }
        !skip { print }
    ' /etc/hosts > /etc/hosts.clamtmp && cat /etc/hosts.clamtmp > /etc/hosts && rm -f /etc/hosts.clamtmp
fi
if command -v nft >/dev/null 2>&1; then
    nft delete table inet clamav_edr_firewall 2>/dev/null || true
    nft delete table inet clamav_edr_appfilter 2>/dev/null || true
    nft delete table inet clamav_edr_ips 2>/dev/null || true
fi
rm -f /etc/systemd/system/clam-blockpage.service
rm -f /etc/systemd/system/clam-intel-update.timer
rm -f /etc/systemd/system/clam-intel-update.service
rm -f /etc/systemd/system/clam-firewall.service
rm -f /etc/systemd/system/clam-ips-watcher.service
rm -f /etc/systemd/system/clam-watcher.service
rm -f /etc/systemd/system/clam-cleanup.service
rm -f /etc/systemd/system/clam-cleanup.timer
rm -f /etc/systemd/system/clamav-clamonacc.service
rm -rf /etc/systemd/system/clamd@scan.service.d
rm -rf /etc/systemd/system/clamav-daemon.service.d
rm -rf /etc/systemd/system/clamd.service.d
rm -rf /etc/systemd/system/clamav-clamonacc.service.d
rm -rf /etc/systemd/system/clamonacc.service.d
rm -f /etc/systemd/system/multi-user.target.wants/clam*
rm -f /etc/systemd/system/timers.target.wants/clam*

systemctl daemon-reload
systemctl reset-failed 2>/dev/null || true

# [TAHAP 3] Hapus Script, Command CLI, UI, & Shortcut Desktop
echo "[3/7] Menghapus script internal, command CLI, UI, dan autostart..."
rm -f /usr/local/bin/clam-watcher.sh /usr/local/bin/clam-watcher.sh.bak*
rm -f /usr/local/bin/clam-ips-watcher.sh /usr/local/bin/clam-ips-watcher.sh.bak*
rm -f /usr/local/bin/clam-cleanup.sh /usr/local/bin/clam-cleanup.sh.bak*
rm -f /usr/local/bin/clam-quarantine.sh /usr/local/bin/clam-quarantine.sh.bak*
rm -f /usr/local/bin/clam-start
rm -f /usr/local/bin/clam-stop
rm -f /usr/local/bin/clam-status
rm -f /usr/local/bin/clam-restore
rm -f /usr/local/bin/clam-webfilter
rm -f /usr/local/bin/clam-appfilter
rm -f /usr/local/bin/clam-firewall
rm -f /usr/local/bin/clam-ids
rm -f /usr/local/bin/clamav-edr-ui

rm -f "$USER_HOME/.local/bin/clam-start"
rm -f "$USER_HOME/.local/bin/clam-stop"
rm -f "$USER_HOME/.local/bin/clam-status"
rm -f "$USER_HOME/.local/bin/clam-restore"
rm -f "$USER_HOME/.local/bin/clam-webfilter"
rm -f "$USER_HOME/.local/bin/clam-appfilter"
rm -f "$USER_HOME/.local/bin/clam-firewall"
rm -f "$USER_HOME/.local/bin/clam-ids"
rm -f "$USER_HOME/.local/bin/clamav-edr-ui"

rm -f /usr/share/applications/clamav-edr.desktop
rm -f /usr/share/icons/hicolor/scalable/apps/clamav-edr.svg
rm -f "$USER_HOME/.local/share/applications/clamav-edr.desktop"
rm -f "$USER_HOME/.local/share/icons/hicolor/scalable/apps/clamav-edr.svg"
rm -f "$USER_HOME/.config/autostart/clamav-edr-tray.desktop"
update-desktop-database /usr/share/applications 2>/dev/null || true
gtk-update-icon-cache -f -t /usr/share/icons/hicolor 2>/dev/null || true

# [TAHAP 4] Hapus Konfigurasi, Environment, Database Signature, Socket, & Log
echo "[4/7] Menghapus file konfigurasi, database virus, dan socket runtime..."
rm -f /etc/clamav-edr.env
rm -rf /etc/clamav-edr /var/lib/clamav-edr
rm -rf /etc/clamd.d /etc/clamav
rm -f /etc/clamd.conf /etc/clamd.conf.bak*
rm -f /etc/freshclam.conf /etc/freshclam.conf.bak* /etc/freshclam.conf.rpmsave
rm -rf /var/lib/clamav
rm -rf /run/clamd.scan /run/clamav
rm -rf /var/log/clamav

# [TAHAP 5] Hapus Folder Karantina dan Folder Restore di Home User
echo "[5/7] Menghapus folder karantina dan folder restore di $USER_HOME..."
rm -rf "$USER_HOME/clamav_quarantine"
rm -rf "$USER_HOME/clamav_restored"

# [TAHAP 6] Kembalikan Kebijakan SELinux ke Default (jika SELinux aktif)
echo "[6/7] Mengembalikan aturan SELinux boolean (jika tersedia)..."
if command -v setsebool &> /dev/null && command -v selinuxenabled &> /dev/null && selinuxenabled; then
    setsebool -P antivirus_can_scan_system 0 2>/dev/null || true
fi

# [TAHAP 7] Hapus Paket ClamAV sesuai Package Manager Distro
echo "[7/7] Menghapus paket ClamAV dari sistem..."
if command -v rpm-ostree &> /dev/null && [ -d /ostree ]; then
    rpm-ostree uninstall --idempotent --allow-inactive clamav clamd clamav-update || true
    REBOOT_NOTE=true
elif command -v dnf &> /dev/null; then
    dnf remove -y clamav clamd clamav-update || true
elif command -v apt-get &> /dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get purge -y clamav clamav-daemon clamav-freshclam || true
    apt-get autoremove -y || true
elif command -v pacman &> /dev/null; then
    pacman -Rns --noconfirm clamav || true
elif command -v zypper &> /dev/null; then
    zypper --non-interactive remove clamav || true
fi

echo "=========================================================="
echo -e "${GREEN}✅ UNINSTALL LINUX CLAMAV EDR SELESAI SAMPAI BERSIH!${NC}"
echo "Seluruh service, script, UI, command CLI, konfigurasi, database,"
echo "dan folder karantina/restore telah dihapus dari sistem."
if [ "${REBOOT_NOTE:-false}" = true ]; then
    echo ""
    echo -e "${YELLOW}⚠️  CATATAN (OS Immutable / OSTree):${NC}"
    echo "Jalankan perintah berikut untuk menyelesaikan penghapusan layer paket:"
    echo -e "  ${CYAN}systemctl reboot${NC}"
fi
echo "=========================================================="
