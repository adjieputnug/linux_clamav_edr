#!/bin/bash
# ==============================================================================
# Bazzite ClamAV EDR - Automated Uninstaller
# Repository : https://github.com/adjieputnug/bazzite_clamav_edr
# License    : MIT License (see LICENSE)
# Upstream   : ClamAV (https://www.clamav.net/, GPL-2.0) | Bazzite (https://bazzite.gg/, Apache-2.0)
# ==============================================================================

# Otomatis meminta elevasi sudo jika dijalankan sebagai user biasa
if [ "$EUID" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

GREEN='\033[1;32m'
RED='\033[1;31m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
NC='\033[0m'

# Deteksi user asli (mendukung sudo, pkexec, atau fallback ke UID 1000)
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
echo "  ClamAV + EDR Active Response Uninstaller for Bazzite OS "
echo "  Target User     : $REAL_USER                            "
echo "  Home Directory  : $USER_HOME                            "
echo "=========================================================="
echo -e "${YELLOW}⚠️  PERINGATAN: Proses ini akan menghapus secara permanen:${NC}"
echo "   1. Seluruh service & timer ClamAV EDR (clamd, clamonacc, freshclam, watcher, cleanup)"
echo "   2. Seluruh command CLI (clam-start, clam-stop, clam-status, clam-restore)"
echo "   3. Konfigurasi, backup, dan database signature (/etc/clamd.d, /var/lib/clamav)"
echo "   4. Folder karantina ($USER_HOME/clamav_quarantine) & folder restore ($USER_HOME/clamav_restored)"
echo "   5. Paket layered ClamAV pada rpm-ostree (clamav, clamd, clamav-update)"
echo "----------------------------------------------------------"

read -r -p "Apakah Anda yakin ingin melanjutkan uninstall sampai bersih? [y/N]: " CONFIRM
if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
    echo "Uninstall dibatalkan."
    exit 0
fi

echo ""
# [TAHAP 1] Hentikan & Nonaktifkan Seluruh Layanan dan Timer
echo "[1/7] Menghentikan dan menonaktifkan seluruh service & timer ClamAV..."
SERVICES=(
    "clam-watcher.service"
    "clamav-clamonacc.service"
    "clamonacc.service"
    "clamd@scan.service"
    "clamav-freshclam.service"
    "clamav-freshclam-once.timer"
    "clamav-freshclam-once.service"
    "clam-cleanup.timer"
    "clam-cleanup.service"
)

for svc in "${SERVICES[@]}"; do
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
done

# Pastikan tidak ada proses clamonacc / clamd / freshclam / clam-watcher yang masih tertinggal
pkill -9 -f "/usr/local/bin/clam-watcher.sh" 2>/dev/null || true
pkill -9 -x "clamonacc" 2>/dev/null || true
pkill -9 -x "clamd" 2>/dev/null || true
pkill -9 -x "freshclam" 2>/dev/null || true

# [TAHAP 2] Hapus Unit Systemd Custom & Drop-in Override
echo "[2/7] Menghapus unit systemd custom dan sandbox override..."
rm -f /etc/systemd/system/clam-watcher.service
rm -f /etc/systemd/system/clam-cleanup.service
rm -f /etc/systemd/system/clam-cleanup.timer
rm -rf /etc/systemd/system/clamd@scan.service.d
rm -rf /etc/systemd/system/clamav-clamonacc.service.d
rm -f /etc/systemd/system/multi-user.target.wants/clam*
rm -f /etc/systemd/system/timers.target.wants/clam*

systemctl daemon-reload
systemctl reset-failed 2>/dev/null || true

# [TAHAP 3] Hapus Script Watcher, Cleanup, dan Command CLI Singkat
echo "[3/7] Menghapus script internal dan command CLI (clam-start, clam-stop, clam-status, clam-restore)..."
rm -f /usr/local/bin/clam-watcher.sh /usr/local/bin/clam-watcher.sh.bak*
rm -f /usr/local/bin/clam-cleanup.sh /usr/local/bin/clam-cleanup.sh.bak*
rm -f /usr/local/bin/clam-quarantine.sh /usr/local/bin/clam-quarantine.sh.bak*
rm -f /usr/local/bin/clam-start
rm -f /usr/local/bin/clam-stop
rm -f /usr/local/bin/clam-status
rm -f /usr/local/bin/clam-restore

rm -f "$USER_HOME/.local/bin/clam-start"
rm -f "$USER_HOME/.local/bin/clam-stop"
rm -f "$USER_HOME/.local/bin/clam-status"
rm -f "$USER_HOME/.local/bin/clam-restore"

# [TAHAP 4] Hapus Konfigurasi, Database Signature, Socket, & Log
echo "[4/7] Menghapus file konfigurasi, database virus, dan socket runtime..."
rm -rf /etc/clamd.d
rm -f /etc/freshclam.conf /etc/freshclam.conf.bak* /etc/freshclam.conf.rpmsave
rm -rf /var/lib/clamav
rm -rf /run/clamd.scan
rm -rf /var/log/clamav

# [TAHAP 5] Hapus Folder Karantina dan Folder Restore di Home User
echo "[5/7] Menghapus folder karantina dan folder restore di $USER_HOME..."
rm -rf "$USER_HOME/clamav_quarantine"
rm -rf "$USER_HOME/clamav_restored"

# [TAHAP 6] Kembalikan Kebijakan SELinux ke Default
echo "[6/7] Mengembalikan aturan SELinux boolean (antivirus_can_scan_system -> off)..."
setsebool -P antivirus_can_scan_system 0 2>/dev/null || true

# [TAHAP 7] Hapus Paket Layered ClamAV dari rpm-ostree
echo "[7/7] Menghapus paket ClamAV dari layer rpm-ostree..."
if command -v rpm-ostree &> /dev/null; then
    rpm-ostree uninstall --idempotent --allow-inactive clamav clamd clamav-update || true
fi

echo "=========================================================="
echo -e "${GREEN}✅ UNINSTALL CLAMAV EDR SELESAI SAMPAI BERSIH!${NC}"
echo "Seluruh service, script, command CLI, konfigurasi, database,"
echo "dan folder karantina/restore telah dihapus dari sistem."
echo ""
echo -e "${YELLOW}⚠️  CATATAN PENTING (Bazzite / OS Immutable):${NC}"
echo "Jalankan perintah berikut untuk menyelesaikan penghapusan"
echo "layer paket rpm-ostree pada deployment boot berikutnya:"
echo -e "  ${CYAN}systemctl reboot${NC}"
echo "=========================================================="
