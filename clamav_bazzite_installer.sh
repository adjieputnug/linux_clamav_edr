#!/bin/bash
# ==============================================================================
# Bazzite ClamAV EDR - Automated Installer
# Repository : https://github.com/adjieputnug/bazzite_clamav_edr
# License    : MIT License (see LICENSE)
# Upstream   : ClamAV (https://www.clamav.net/, GPL-2.0) | Bazzite (https://bazzite.gg/, Apache-2.0)
# ==============================================================================

# Pastikan script dijalankan sebagai root (sudo atau pkexec)
if [ "$EUID" -ne 0 ]; then
  echo "❌ Harap jalankan script ini menggunakan: sudo ./clamav_bazzite_installer.sh"
  exit 1
fi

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
    echo "❌ Gagal mendeteksi user asli. Pastikan Anda menjalankan script ini dari sesi user biasa menggunakan 'sudo' atau 'pkexec'."
    exit 1
fi

# Ambil direktori home kanonis (/var/home/<user>) agar cocok dengan clamonacc DDD
RAW_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
USER_HOME=$(realpath "$RAW_HOME")

# Deteksi otomatis spesifikasi hardware mesin (CPU, Thread, RAM)
CPU_MODEL=$(lscpu 2>/dev/null | awk -F: '/Model name/ {gsub(/^[ \t]+/, "", $2); print $2; exit}')
if [ -z "$CPU_MODEL" ]; then
    CPU_MODEL=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2 | sed 's/^[ \t]*//')
fi
CPU_MODEL=${CPU_MODEL:-"Generic x86_64 Processor"}

CPU_THREADS=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 4)
TOTAL_RAM_MB=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 8192)

# Hitung alokasi MaxThreads clamd berdasarkan jumlah thread CPU & kapasitas RAM
CLAMD_MAX_THREADS=$CPU_THREADS
if [ "$CLAMD_MAX_THREADS" -lt 4 ]; then
    CLAMD_MAX_THREADS=4
elif [ "$CLAMD_MAX_THREADS" -gt 32 ]; then
    CLAMD_MAX_THREADS=32
fi

if [ "$TOTAL_RAM_MB" -lt 4096 ] && [ "$CLAMD_MAX_THREADS" -gt 4 ]; then
    CLAMD_MAX_THREADS=4
elif [ "$TOTAL_RAM_MB" -lt 8192 ] && [ "$CLAMD_MAX_THREADS" -gt 8 ]; then
    CLAMD_MAX_THREADS=8
fi

# OnAccessMaxThreads selalu 50% dari MaxThreads clamd agar clamonacc tidak membuat clamd deadlock
ONACCESS_MAX_THREADS=$(( CLAMD_MAX_THREADS / 2 ))
if [ "$ONACCESS_MAX_THREADS" -lt 2 ]; then
    ONACCESS_MAX_THREADS=2
fi

# Sesuaikan MaxConnectionQueueLength, OnAccessMaxFileSize, dan Timeout dengan kelas spesifikasi mesin
if [ "$CLAMD_MAX_THREADS" -ge 16 ]; then
    MAX_CONN_QUEUE=200
elif [ "$CLAMD_MAX_THREADS" -ge 8 ]; then
    MAX_CONN_QUEUE=150
else
    MAX_CONN_QUEUE=100
fi

if [ "$TOTAL_RAM_MB" -ge 6144 ]; then
    ONACCESS_MAX_FILESIZE="25M"
else
    ONACCESS_MAX_FILESIZE="15M"
fi

if [ "$CPU_THREADS" -le 4 ]; then
    ONACCESS_CURL_TIMEOUT=20000
    CLAMD_READ_TIMEOUT=240
else
    ONACCESS_CURL_TIMEOUT=15000
    CLAMD_READ_TIMEOUT=180
fi

echo "=========================================================="
echo "  ClamAV + EDR Active Response Installer for Bazzite OS   "
echo "  Target User     : $REAL_USER"
echo "  Home Directory  : $USER_HOME"
echo "  Detected CPU    : $CPU_MODEL ($CPU_THREADS Threads)"
echo "  Detected RAM    : ${TOTAL_RAM_MB} MB"
echo "  Tuning Profile  : clamd=${CLAMD_MAX_THREADS}T | clamonacc=${ONACCESS_MAX_THREADS}T | MaxFile=${ONACCESS_MAX_FILESIZE}"
echo "=========================================================="

# [TAHAP 1] Cek dan Instalasi Paket (OS Immutable)
if ! command -v clamd &> /dev/null || ! command -v clamonacc &> /dev/null || ! command -v zip &> /dev/null || ! command -v unzip &> /dev/null; then
    echo "[1/9] Kebutuhan paket belum lengkap. Memulai injeksi paket rpm-ostree..."
    rpm-ostree install clamav clamd clamav-update zip unzip

    echo "=========================================================="
    echo "⚠️  TAHAP 1 SELESAI: SISTEM MEMBUTUHKAN REBOOT ⚠️"
    echo "Paket telah ditanamkan ke OS. Silakan ketik perintah:"
    echo "systemctl reboot"
    echo "Setelah menyala kembali, jalankan ulang script ini."
    echo "=========================================================="
    exit 0
fi

echo "[1/9] Paket ClamAV, Zip, dan Unzip terdeteksi. Melanjutkan konfigurasi..."

# [TAHAP 2] Update Database & Auto-Update Signature Config
echo "[2/9] Mengonfigurasi Freshclam (Auto-Update) dan SELinux..."
setsebool -P antivirus_can_scan_system 1
sed -i 's/^Example/#Example/g' /etc/freshclam.conf
sed -i 's/^#Checks 24/Checks 24/g' /etc/freshclam.conf
freshclam || true

# [TAHAP 3] Konfigurasi Engine Pemindai (scan.conf)
echo "[3/9] Merakit aturan On-Access Interceptor & PUA Tuning (scan.conf)..."
if [ -f /etc/clamd.d/scan.conf ]; then
    cp -a /etc/clamd.d/scan.conf "/etc/clamd.d/scan.conf.bak.$(date +%Y%m%d_%H%M%S)"
fi

cat << EOF > /etc/clamd.d/scan.conf
# ==============================================================================
# ClamAV Daemon & On-Access Configuration (Optimized for Bazzite 45)
# ==============================================================================
LogSyslog yes
LocalSocket /run/clamd.scan/clamd.sock

# --- Performance & Threading (Auto-Detected: $CPU_MODEL | ${CPU_THREADS} Threads | ${TOTAL_RAM_MB} MB RAM) ---
MaxThreads $CLAMD_MAX_THREADS
MaxConnectionQueueLength $MAX_CONN_QUEUE
ReadTimeout $CLAMD_READ_TIMEOUT
CommandReadTimeout 30
SendBufTimeout 500

# --- Heuristics & Potentially Unwanted Applications (PUA) ---
HeuristicAlerts yes
AlertEncrypted no
DetectPUA yes
ExcludePUA Packed
ExcludePUA Win.Packer

# --- Daemon-Level Regex Exclusions (clamd) ---
ExcludePath ^$USER_HOME/clamav_quarantine(/|$)
ExcludePath ^$USER_HOME/clamav_restored(/|$)
ExcludePath ^$USER_HOME/Games(/|$)
ExcludePath ^$USER_HOME/\.(cache|steam|wine)(/|$)
ExcludePath ^$USER_HOME/\.config/(PCSX2|google-chrome)(/|$)
ExcludePath ^$USER_HOME/\.local/share/(containers|Steam|flatpak|waydroid|baloo|klipper|Trash|duckstation|lutris)(/|$)
ExcludePath ^$USER_HOME/\.local/state(/|$)
ExcludePath ^$USER_HOME/\.var/app/[^/]+/cache(/|$)
ExcludePath ^$USER_HOME/\.var/app/(org\.duckstation\.DuckStation|com\.heroicgameslauncher\.hgl|com\.valvesoftware\.Steam|com\.google\.Chrome|com\.brave\.Browser|org\.mozilla\.firefox)(/|$)
ExcludePath /Service Worker/(CacheStorage|ScriptCache)/
ExcludePath /Cache/Cache_Data/
ExcludePath \.[aA]pp[iI]mage$

# --- On-Access Real-Time Scanner (clamonacc) ---
OnAccessIncludePath $USER_HOME

# Kernel-level fanotify blocking before execution/read (capped at <=25M for zero app lag)
OnAccessPrevention yes
OnAccessDenyOnError no
OnAccessExtraScanning yes
OnAccessMaxFileSize $ONACCESS_MAX_FILESIZE
OnAccessMaxThreads $ONACCESS_MAX_THREADS
OnAccessCurlTimeout $ONACCESS_CURL_TIMEOUT
OnAccessRetryAttempts 2

# Exclude root & scanner users so clamd and clam-watcher can quarantine without deadlock
OnAccessExcludeRootUID yes
OnAccessExcludeUname clamscan
OnAccessExcludeUname root

# --- On-Access Directory Exclusions (NO trailing slashes - required by clamonacc DDD) ---
OnAccessExcludePath $USER_HOME/clamav_quarantine
OnAccessExcludePath $USER_HOME/clamav_restored
OnAccessExcludePath $USER_HOME/Games
OnAccessExcludePath $USER_HOME/.cache
OnAccessExcludePath $USER_HOME/.steam
OnAccessExcludePath $USER_HOME/.wine
OnAccessExcludePath $USER_HOME/.config/PCSX2
OnAccessExcludePath $USER_HOME/.config/google-chrome
OnAccessExcludePath $USER_HOME/.local/share/Steam
OnAccessExcludePath $USER_HOME/.local/share/duckstation
OnAccessExcludePath $USER_HOME/.local/share/lutris
OnAccessExcludePath $USER_HOME/.local/share/containers
OnAccessExcludePath $USER_HOME/.local/share/flatpak
OnAccessExcludePath $USER_HOME/.local/share/waydroid
OnAccessExcludePath $USER_HOME/.local/share/baloo
OnAccessExcludePath $USER_HOME/.local/share/klipper
OnAccessExcludePath $USER_HOME/.local/share/Trash
OnAccessExcludePath $USER_HOME/.local/state
OnAccessExcludePath $USER_HOME/.var/app/org.duckstation.DuckStation
OnAccessExcludePath $USER_HOME/.var/app/com.valvesoftware.Steam
OnAccessExcludePath $USER_HOME/.var/app/com.heroicgameslauncher.hgl
OnAccessExcludePath $USER_HOME/.var/app/com.usebottles.bottles/data/bottles/bottles
OnAccessExcludePath $USER_HOME/.var/app/com.google.Chrome
OnAccessExcludePath $USER_HOME/.var/app/com.brave.Browser
OnAccessExcludePath $USER_HOME/.var/app/org.mozilla.firefox
EOF
chmod 644 /etc/clamd.d/scan.conf

# [TAHAP 4] Systemd Sandbox Override
echo "[4/9] Mendobrak Systemd Sandboxing..."
mkdir -p /etc/systemd/system/clamd@scan.service.d
cat << 'EOF' > /etc/systemd/system/clamd@scan.service.d/override.conf
[Service]
User=
User=root
Group=
Group=root
ProtectHome=no
ProtectSystem=no
NoNewPrivileges=no
RestrictSUIDSGID=no
EOF

# [TAHAP 5] Injeksi Script Active Response (Watcher)
echo "[5/9] Membangun EDR Watcher Script dengan Atomik Staging & ZIP Enkripsi..."
if [ -f /usr/local/bin/clam-watcher.sh ]; then
    cp -a /usr/local/bin/clam-watcher.sh "/usr/local/bin/clam-watcher.sh.bak.$(date +%Y%m%d_%H%M%S)"
fi

cat << EOF > /usr/local/bin/clam-watcher.sh
#!/bin/bash

# User target yang dikonfigurasi oleh installer (fallback UID 1000 jika kosong)
REAL_USER="${REAL_USER}"
EOF

cat << 'EOF' >> /usr/local/bin/clam-watcher.sh
if [ -z "$REAL_USER" ]; then
    REAL_USER=$(id -un 1000)
fi
USER_HOME=$(realpath "$(getent passwd "$REAL_USER" | cut -d: -f6)")

QUARANTINE_DIR="$USER_HOME/clamav_quarantine"

# Kunci folder karantina khusus untuk akses root
mkdir -p "$QUARANTINE_DIR"
chown root:root "$QUARANTINE_DIR"
chmod 700 "$QUARANTINE_DIR"

journalctl -u clamd@scan -u clamav-clamonacc -f -n 0 | grep --line-buffered "FOUND" | while read -r line; do
    # Regex penangkap path dan nama virus dari log clamd maupun clamonacc
    TARGET_FILE=$(echo "$line" | sed -n 's/.*\(clamd\|clamonacc\)\(\[[0-9]*\]\)\?: \(.*\): [^:]* FOUND.*/\3/p')
    VIRUS_NAME=$(echo "$line" | sed -n 's/.*\(clamd\|clamonacc\)\(\[[0-9]*\]\)\?: .*: \(.*\) FOUND.*/\3/p')

    # Abaikan jika path kosong, descriptor fd[], atau sudah berada di folder karantina
    if [ -z "$TARGET_FILE" ] || [[ "$TARGET_FILE" == fd\[* ]] || [[ "$TARGET_FILE" == "$QUARANTINE_DIR"* ]]; then
        continue
    fi

    # Proteksi symlink: jangan ikuti symlink sebagai root, hapus symlink berbahaya langsung
    if [ -L "$TARGET_FILE" ]; then
        rm -f -- "$TARGET_FILE"
        continue
    fi

    if [ -f "$TARGET_FILE" ]; then
        FILENAME=$(basename "$TARGET_FILE")
        TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
        QUARANTINED_NAME="${FILENAME}_${TIMESTAMP}"
        STAGE_FILE="$QUARANTINE_DIR/${QUARANTINED_NAME}"

        # Pindahkan secara atomik terlebih dahulu untuk mencegah race condition / duplikasi notifikasi
        if mv -n -- "$TARGET_FILE" "$STAGE_FILE" 2>/dev/null; then
            # Kompres file dengan password 'infected', lalu hapus file staging (-m)
            zip -q -P infected -j -m "$QUARANTINE_DIR/${QUARANTINED_NAME}.zip" "$STAGE_FILE"

            # Amankan file ZIP agar hanya bisa diakses dan dihapus oleh root
            chown root:root "$QUARANTINE_DIR/${QUARANTINED_NAME}.zip"
            chmod 400 "$QUARANTINE_DIR/${QUARANTINED_NAME}.zip"

            USER_ID=$(id -u "$REAL_USER")
            sudo -u "$REAL_USER" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$USER_ID/bus" \
                notify-send -u critical -a "ClamAV Anti-Malware" -i security-high \
                "⚠️ Threat Blocked & Quarantined!" \
                "Malware [$VIRUS_NAME] blocked at [$TARGET_FILE]. Secured in [$QUARANTINE_DIR/${QUARANTINED_NAME}.zip] (password: infected)."
        fi
    fi
done
EOF
chmod 755 /usr/local/bin/clam-watcher.sh

# [TAHAP 6] Registrasi Watcher Service
echo "[6/9] Mendaftarkan Watcher sebagai System Daemon..."
cat << 'EOF' > /etc/systemd/system/clam-watcher.service
[Unit]
Description=ClamAV Active Response Quarantine Watcher
After=clamd@scan.service

[Service]
ExecStart=/usr/local/bin/clam-watcher.sh
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF

# [TAHAP 7] Kebijakan Retensi Data (7 Hari Karantina) & Direktori Restore
echo "[7/9] Mengonfigurasi Data Retention (7 Hari) dan Folder Restore..."
mkdir -p "$USER_HOME/clamav_quarantine"
chown root:root "$USER_HOME/clamav_quarantine"
chmod 700 "$USER_HOME/clamav_quarantine"

mkdir -p "$USER_HOME/clamav_restored"
chown "$REAL_USER:$REAL_USER" "$USER_HOME/clamav_restored"
chmod 755 "$USER_HOME/clamav_restored"

cat << EOF > /usr/local/bin/clam-cleanup.sh
#!/bin/bash
QUARANTINE_DIR="$USER_HOME/clamav_quarantine"

# Cari file di dalam folder karantina yang berumur lebih dari 7 hari dan langsung hapus
find "\$QUARANTINE_DIR" -type f -mtime +7 -delete 2>/dev/null || true
EOF
chmod 755 /usr/local/bin/clam-cleanup.sh

cat << 'EOF' > /etc/systemd/system/clam-cleanup.service
[Unit]
Description=ClamAV Quarantine 7-Day Retention Cleanup

[Service]
Type=oneshot
ExecStart=/usr/local/bin/clam-cleanup.sh
EOF

cat << 'EOF' > /etc/systemd/system/clam-cleanup.timer
[Unit]
Description=Daily Timer for ClamAV Quarantine Cleanup

[Timer]
# Jalankan setiap hari di jam 00:00
OnCalendar=daily
# Jika laptop mati saat jadwal tiba, jalankan segera setelah laptop menyala
Persistent=true

[Install]
WantedBy=timers.target
EOF

# [TAHAP 8] Instalasi Command CLI Singkat (clam-start, clam-stop, clam-status, clam-restore)
echo "[8/9] Memasang command singkat terminal (clam-start, clam-stop, clam-status, clam-restore)..."
cat << 'EOF' > /usr/local/bin/clam-start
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
EOF
chmod 755 /usr/local/bin/clam-start

cat << 'EOF' > /usr/local/bin/clam-stop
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
EOF
chmod 755 /usr/local/bin/clam-stop

cat << 'EOF' > /usr/local/bin/clam-status
#!/bin/bash
GREEN='\033[1;32m'
RED='\033[1;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "=========================================================="
echo "  ClamAV EDR - Service Status Monitor                     "
echo "=========================================================="

check_service() {
    local service=$1
    local description=$2
    local status
    status=$(systemctl is-active "$service" 2>/dev/null)

    if [ "$status" == "active" ]; then
        printf "✅ %-30s : ${GREEN}ACTIVE (Running)${NC}\n" "$description"
    elif [ "$status" == "failed" ]; then
        printf "❌ %-30s : ${RED}FAILED (Error)${NC}\n" "$description"
    else
        printf "⏸️ %-30s : ${YELLOW}INACTIVE (Stopped)${NC}\n" "$description"
    fi
}

echo "Memeriksa lapisan perlindungan..."
echo "----------------------------------------------------------"
check_service "clamav-freshclam.service" "Signature Updater (Freshclam)"
check_service "clamd@scan.service" "Main Scanner Engine (clamd)"
check_service "clamav-clamonacc.service" "On-Access Interceptor"
check_service "clam-watcher.service" "EDR Active Response Watcher"
check_service "clam-cleanup.timer" "7-Day Quarantine Retention"
echo "----------------------------------------------------------"
echo "Command tersedia: clam-status | clam-start | clam-stop | clam-restore"
echo "=========================================================="
EOF
chmod 755 /usr/local/bin/clam-status

cat << 'EOF' > /usr/local/bin/clam-restore
#!/bin/bash
if [ "$EUID" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

GREEN='\033[1;32m'
RED='\033[1;31m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
NC='\033[0m'

# Deteksi user asli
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

RAW_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
USER_HOME=$(realpath "$RAW_HOME")
QUARANTINE_DIR="$USER_HOME/clamav_quarantine"
RESTORE_DIR="$USER_HOME/clamav_restored"

echo "=========================================================="
echo "  ClamAV EDR - Quarantine File Restore                    "
echo "=========================================================="

if [ ! -d "$QUARANTINE_DIR" ]; then
    echo -e "${YELLOW}📂 Folder karantina ($QUARANTINE_DIR) belum ada.${NC}"
    exit 0
fi

mapfile -t FILES < <(find "$QUARANTINE_DIR" -maxdepth 1 -type f ! -name ".*" | sort)

if [ "${#FILES[@]}" -eq 0 ]; then
    echo -e "${GREEN}📂 Folder karantina kosong. Tidak ada file untuk di-restore.${NC}"
    echo "=========================================================="
    exit 0
fi

echo "Daftar file di dalam karantina ($QUARANTINE_DIR):"
echo "----------------------------------------------------------"
for i in "${!FILES[@]}"; do
     idx=$((i + 1))
     fpath="${FILES[$i]}"
     fname=$(basename "$fpath")
     fsize=$(du -h "$fpath" 2>/dev/null | awk '{print $1}')
     printf "  ${CYAN}[%d]${NC} %s ${YELLOW}(%s)${NC}\n" "$idx" "$fname" "$fsize"
done
echo "----------------------------------------------------------"
printf "  ${RED}[0]${NC} Batal / Keluar\n"
echo "=========================================================="

while true; do
    read -r -p "Pilih nomor file yang ingin di-restore [0-${#FILES[@]}]: " CHOICE
    if [[ "$CHOICE" =~ ^[0-9]+$ ]] && [ "$CHOICE" -ge 0 ] && [ "$CHOICE" -le "${#FILES[@]}" ]; then
        break
    fi
    echo -e "${RED}❌ Pilihan tidak valid. Masukkan angka antara 0 hingga ${#FILES[@]}.${NC}"
done

if [ "$CHOICE" -eq 0 ]; then
    echo "Proses restore dibatalkan."
    exit 0
fi

SELECTED_FILE="${FILES[$((CHOICE - 1))]}"
SELECTED_NAME=$(basename "$SELECTED_FILE")

# Pastikan direktori clamav_restored tersedia dan dimiliki oleh user
mkdir -p "$RESTORE_DIR"
chown "$REAL_USER:$REAL_USER" "$RESTORE_DIR"
chmod 755 "$RESTORE_DIR"

TMP_DIR=$(mktemp -d "$RESTORE_DIR/.restore_tmp_XXXXXX")

if [[ "$SELECTED_NAME" == *.zip ]]; then
    if ! unzip -q -o -P infected "$SELECTED_FILE" -d "$TMP_DIR"; then
        rm -rf "$TMP_DIR"
        echo -e "${RED}❌ Gagal mengekstrak file ZIP karantina: $SELECTED_NAME${NC}"
        exit 1
    fi
else
    cp -a -- "$SELECTED_FILE" "$TMP_DIR/"
fi

RESTORED_PATHS=()
while IFS= read -r -d '' extracted_file; do
    raw_base=$(basename "$extracted_file")
    # Hilangkan suffix timestamp _YYYYMMDD_HHMMSS jika ada
    clean_base=$(echo "$raw_base" | sed -E 's/_[0-9]{8}_[0-9]{6}$//')
    if [ -z "$clean_base" ]; then
        clean_base="$raw_base"
    fi

    dest_path="$RESTORE_DIR/$clean_base"
    if [ -e "$dest_path" ]; then
        dest_path="${RESTORE_DIR}/${clean_base}_restored_$(date +%Y%m%d_%H%M%S)"
    fi

    mv -f -- "$extracted_file" "$dest_path"
    chown "$REAL_USER:$REAL_USER" "$dest_path"
    chmod u+rw "$dest_path"
    RESTORED_PATHS+=("$dest_path")
done < <(find "$TMP_DIR" -maxdepth 1 -type f -print0)

rm -rf "$TMP_DIR"
rm -f -- "$SELECTED_FILE"

echo "----------------------------------------------------------"
for rpath in "${RESTORED_PATHS[@]}"; do
    echo -e "✅ File berhasil di-restore ke: ${GREEN}$rpath${NC}"
done
echo -e "${YELLOW}⚠️  Catatan: Folder $RESTORE_DIR dikecualikan dari scan real-time.${NC}"
echo -e "${YELLOW}   Jika file dipindahkan ke folder lain, ClamAV akan memindainya kembali.${NC}"
echo "=========================================================="
EOF
chmod 755 /usr/local/bin/clam-restore

# [TAHAP 9] Eksekusi & Orkestrasi Akhir
echo "[9/9] Memuat ulang dan menghidupkan seluruh lapis pertahanan secara berurutan..."
systemctl daemon-reload
systemctl enable clamav-freshclam.service clamd@scan.service clamav-clamonacc.service clam-watcher.service clam-cleanup.timer

systemctl stop clamav-clamonacc.service clam-watcher.service 2>/dev/null || true
systemctl enable --now clamav-freshclam.service
systemctl restart clamd@scan.service

echo "Menunggu socket clamd (/run/clamd.scan/clamd.sock) siap..."
for i in $(seq 1 60); do
    if [ -S /run/clamd.scan/clamd.sock ]; then
        break
    fi
    sleep 1
done

if [ ! -S /run/clamd.scan/clamd.sock ]; then
    echo "❌ Timeout menunggu socket clamd. Periksa: journalctl -u clamd@scan"
    exit 1
fi

systemctl start clam-watcher.service
systemctl start clamav-clamonacc.service
systemctl start clam-cleanup.timer

echo "=========================================================="
echo "✅ INSTALASI & KONFIGURASI EDR SELESAI TOTAL!             "
echo "Host OS Bazzite Anda kini diawasi secara real-time.       "
echo "Status Layanan:                                           "
systemctl is-active clamav-freshclam.service clamd@scan.service clamav-clamonacc.service clam-watcher.service clam-cleanup.timer
echo "Command tersedia: clam-status | clam-start | clam-stop | clam-restore"
echo "Folder Karantina terkunci: $USER_HOME/clamav_quarantine   "
echo "Folder Restore           : $USER_HOME/clamav_restored     "
echo "Password file ZIP Karantina: infected                     "
echo "=========================================================="
