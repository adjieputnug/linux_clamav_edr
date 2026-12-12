#!/bin/bash
if [ "$EUID" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

echo "=========================================================="
echo "  ClamAV EDR - Service Startup                            "
echo "=========================================================="

echo "[1/3] Memuat ulang konfigurasi daemon..."
systemctl daemon-reload
systemctl enable clamav-freshclam.service clamd@scan.service clamav-clamonacc.service clam-watcher.service clam-cleanup.timer >/dev/null 2>&1 || true

echo "[2/3] Menghidupkan engine utama (clamd & freshclam)..."
systemctl start clamav-freshclam.service
systemctl start clamd@scan.service

echo "Menunggu socket clamd (/run/clamd.scan/clamd.sock) siap..."
for i in $(seq 1 60); do
    if [ -S /run/clamd.scan/clamd.sock ]; then
        break
    fi
    sleep 1
done

echo "[3/3] Menghidupkan On-Access Interceptor & EDR Watcher..."
systemctl start clam-watcher.service
systemctl start clamav-clamonacc.service
systemctl start clam-cleanup.timer

echo "✅ BERHASIL! Seluruh lapisan perlindungan ClamAV On-Access telah aktif."
echo "Sistem OS Bazzite Anda kembali diawasi secara real-time."
