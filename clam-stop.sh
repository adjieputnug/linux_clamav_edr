#!/bin/bash
if [ "$EUID" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

echo "=========================================================="
echo "  ClamAV EDR - Service Takedown                           "
echo "=========================================================="

echo "[1/3] Menghentikan seluruh proses daemon ClamAV..."
systemctl stop clam-watcher.service 2>/dev/null || true
systemctl stop clamav-clamonacc.service 2>/dev/null || true
systemctl stop clamd@scan.service 2>/dev/null || true
systemctl stop clamav-freshclam.service 2>/dev/null || true
systemctl stop clam-cleanup.timer 2>/dev/null || true

echo "[2/3] Menonaktifkan autostart pada saat sistem booting..."
systemctl disable clam-watcher.service 2>/dev/null || true
systemctl disable clamav-clamonacc.service 2>/dev/null || true
systemctl disable clamd@scan.service 2>/dev/null || true
systemctl disable clamav-freshclam.service 2>/dev/null || true
systemctl disable clam-cleanup.timer 2>/dev/null || true

echo "[3/3] Membersihkan antrean I/O dan memori kernel..."
systemctl daemon-reload

echo "✅ BERHASIL! Seluruh lapisan ClamAV On-Access telah dimatikan."
echo "Sistem Anda sekarang kembali berjalan ringan tanpa pengawasan real-time."
