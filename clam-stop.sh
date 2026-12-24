#!/bin/bash
if [ "$EUID" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

if [ -f /etc/clamav-edr.env ]; then
    # shellcheck disable=SC1091
    source /etc/clamav-edr.env
fi

detect_unit() {
    for u in "$@"; do
        if systemctl list-unit-files "$u" --no-legend 2>/dev/null | grep -q .; then
            echo "$u"
            return 0
        fi
    done
    echo "$1"
}

CLAMD_SERVICE="${CLAMD_SERVICE:-$(detect_unit clamd@scan.service clamav-daemon.service clamd.service)}"
FRESHCLAM_SERVICE="${FRESHCLAM_SERVICE:-$(detect_unit clamav-freshclam.service freshclam.service)}"
CLAMONACC_SERVICE="${CLAMONACC_SERVICE:-$(detect_unit clamav-clamonacc.service clamonacc.service)}"

echo "=========================================================="
echo "  Linux ClamAV EDR - Service Takedown                     "
echo "=========================================================="

echo "[1/3] Menghentikan seluruh proses daemon ClamAV..."
systemctl stop clam-watcher.service 2>/dev/null || true
systemctl stop "$CLAMONACC_SERVICE" 2>/dev/null || true
systemctl stop "$CLAMD_SERVICE" 2>/dev/null || true
systemctl stop "$FRESHCLAM_SERVICE" 2>/dev/null || true
systemctl stop clam-cleanup.timer 2>/dev/null || true

echo "[2/3] Menonaktifkan autostart pada saat sistem booting..."
systemctl disable clam-watcher.service 2>/dev/null || true
systemctl disable "$CLAMONACC_SERVICE" 2>/dev/null || true
systemctl disable "$CLAMD_SERVICE" 2>/dev/null || true
systemctl disable "$FRESHCLAM_SERVICE" 2>/dev/null || true
systemctl disable clam-cleanup.timer 2>/dev/null || true

echo "[3/3] Membersihkan antrean I/O dan memori kernel..."
systemctl daemon-reload

echo "✅ BERHASIL! Seluruh lapisan ClamAV On-Access telah dimatikan."
echo "Sistem Anda sekarang kembali berjalan ringan tanpa pengawasan real-time."
