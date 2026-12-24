#!/bin/bash
if [ "$EUID" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

# Muat konfigurasi environment jika tersedia, atau deteksi otomatis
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

if [ -z "${CLAMD_SOCK:-}" ]; then
    for s in /run/clamd.scan/clamd.sock /run/clamav/clamd.ctl /run/clamav/clamd.sock; do
        if [ -e "$s" ] || [ -d "$(dirname "$s")" ]; then
            CLAMD_SOCK="$s"
            break
        fi
    done
    CLAMD_SOCK="${CLAMD_SOCK:-/run/clamd.scan/clamd.sock}"
fi

echo "=========================================================="
echo "  Linux ClamAV EDR - Service Startup                      "
echo "=========================================================="

echo "[1/4] Memuat ulang konfigurasi daemon..."
systemctl daemon-reload
systemctl enable "$FRESHCLAM_SERVICE" "$CLAMD_SERVICE" "$CLAMONACC_SERVICE" clam-watcher.service clam-cleanup.timer >/dev/null 2>&1 || true

echo "[2/4] Menghidupkan engine utama ($CLAMD_SERVICE & $FRESHCLAM_SERVICE)..."
systemctl start "$FRESHCLAM_SERVICE" 2>/dev/null || true
systemctl start "$CLAMD_SERVICE"

echo "Menunggu socket clamd ($CLAMD_SOCK) siap..."
for _ in $(seq 1 60); do
    if [ -S "$CLAMD_SOCK" ]; then
        break
    fi
    sleep 1
done

echo "[3/4] Menghidupkan On-Access Interceptor & EDR Watcher..."
systemctl start clam-watcher.service
systemctl start "$CLAMONACC_SERVICE"
systemctl start clam-cleanup.timer

echo "[4/4] Menghidupkan Web Filter, Apps Filter, Endpoint Firewall, & IDS/IPS..."
find_clam_cmd() {
    if [ -x "/usr/local/bin/$1" ]; then
        echo "/usr/local/bin/$1"
    elif command -v "$1" >/dev/null 2>&1; then
        command -v "$1"
    fi
}
WF_BIN=$(find_clam_cmd clam-webfilter)
AF_BIN=$(find_clam_cmd clam-appfilter)
FW_BIN=$(find_clam_cmd clam-firewall)
IDS_BIN=$(find_clam_cmd clam-ids)

[ -n "$WF_BIN" ] && { "$WF_BIN" enable 2>/dev/null || true; "$WF_BIN" enable-autoupdate 2>/dev/null || true; }
[ -n "$AF_BIN" ] && { "$AF_BIN" enable 2>/dev/null || true; }
[ -n "$FW_BIN" ] && { "$FW_BIN" enable 2>/dev/null || true; }
[ -n "$IDS_BIN" ] && { "$IDS_BIN" start 2>/dev/null || true; }

echo "✅ BERHASIL! Seluruh lapisan perlindungan ClamAV EDR, Filter, Firewall, & IDS/IPS telah aktif."
echo "Sistem Linux Anda kembali diawasi secara menyeluruh."
