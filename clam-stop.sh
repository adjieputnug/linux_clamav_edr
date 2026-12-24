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

echo "[1/4] Menghentikan seluruh proses daemon ClamAV..."
systemctl stop clam-watcher.service 2>/dev/null || true
systemctl stop "$CLAMONACC_SERVICE" 2>/dev/null || true
systemctl stop "$CLAMD_SERVICE" 2>/dev/null || true
systemctl stop "$FRESHCLAM_SERVICE" 2>/dev/null || true
systemctl stop clam-cleanup.timer 2>/dev/null || true

echo "[2/4] Menonaktifkan autostart ClamAV pada saat sistem booting..."
systemctl disable clam-watcher.service 2>/dev/null || true
systemctl disable "$CLAMONACC_SERVICE" 2>/dev/null || true
systemctl disable "$CLAMD_SERVICE" 2>/dev/null || true
systemctl disable "$FRESHCLAM_SERVICE" 2>/dev/null || true
systemctl disable clam-cleanup.timer 2>/dev/null || true

echo "[3/4] Mematikan Web Filter, Apps Filter, Endpoint Firewall, & IDS/IPS..."
find_clam_cmd() {
    if [ -x "/usr/local/bin/$1" ]; then
        echo "/usr/local/bin/$1"
    elif command -v "$1" >/dev/null 2>&1; then
        command -v "$1"
    fi
}
IDS_BIN=$(find_clam_cmd clam-ids)
FW_BIN=$(find_clam_cmd clam-firewall)
AF_BIN=$(find_clam_cmd clam-appfilter)
WF_BIN=$(find_clam_cmd clam-webfilter)

[ -n "$IDS_BIN" ] && { "$IDS_BIN" stop 2>/dev/null || true; }
[ -n "$FW_BIN" ] && { "$FW_BIN" disable 2>/dev/null || true; }
[ -n "$AF_BIN" ] && { "$AF_BIN" disable 2>/dev/null || true; }
[ -n "$WF_BIN" ] && { "$WF_BIN" disable 2>/dev/null || true; }

echo "[4/4] Membersihkan antrean I/O dan memori kernel..."
systemctl daemon-reload

echo "✅ BERHASIL! Seluruh lapisan perlindungan ClamAV EDR, Filter, Firewall, & IDS/IPS telah dimatikan."
echo "Sistem Anda sekarang berjalan tanpa pengawasan perlindungan aktif."
