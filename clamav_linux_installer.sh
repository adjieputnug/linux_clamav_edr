#!/bin/bash
# ==============================================================================
# Linux ClamAV EDR - Universal Automated Installer
# Repository : https://github.com/adjieputnug/linux_clamav_edr
# License    : MIT License (see LICENSE)
# Upstream   : ClamAV (https://www.clamav.net/, GPL-2.0) | egui/eframe, ksni, rfd (MIT / Apache-2.0)
# ==============================================================================

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Pastikan script dijalankan sebagai root (sudo atau pkexec)
if [ "$EUID" -ne 0 ]; then
    echo "❌ Harap jalankan script ini menggunakan: sudo ./clamav_linux_installer.sh"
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

RAW_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
USER_HOME=$(realpath "$RAW_HOME")

# Deteksi Distro & Package Manager
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
fi
DISTRO_NAME="${PRETTY_NAME:-Linux}"

if command -v rpm-ostree &> /dev/null && [ -d /ostree ]; then
    PKG_MGR="rpm-ostree"
elif command -v dnf &> /dev/null; then
    PKG_MGR="dnf"
elif command -v apt-get &> /dev/null; then
    PKG_MGR="apt"
elif command -v pacman &> /dev/null; then
    PKG_MGR="pacman"
elif command -v zypper &> /dev/null; then
    PKG_MGR="zypper"
else
    echo "❌ Package manager tidak didukung (mendukung: rpm-ostree, dnf, apt-get, pacman, zypper)."
    exit 1
fi

# Deteksi otomatis spesifikasi hardware mesin (CPU, Thread, RAM)
CPU_MODEL=$(lscpu 2>/dev/null | awk -F: '/Model name/ {gsub(/^[ \t]+/, "", $2); print $2; exit}')
if [ -z "$CPU_MODEL" ]; then
    CPU_MODEL=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2 | sed 's/^[ \t]*//')
fi
CPU_MODEL=${CPU_MODEL:-"Generic Processor"}

CPU_THREADS=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 4)
TOTAL_RAM_MB=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 8192)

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

ONACCESS_MAX_THREADS=$(( CLAMD_MAX_THREADS / 2 ))
if [ "$ONACCESS_MAX_THREADS" -lt 2 ]; then
    ONACCESS_MAX_THREADS=2
fi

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
echo "  Linux ClamAV EDR - Universal Automated Installer        "
echo "  Distro / OS     : $DISTRO_NAME ($PKG_MGR)"
echo "  Target User     : $REAL_USER"
echo "  Home Directory  : $USER_HOME"
echo "  Detected CPU    : $CPU_MODEL ($CPU_THREADS Threads)"
echo "  Detected RAM    : ${TOTAL_RAM_MB} MB"
echo "  Tuning Profile  : clamd=${CLAMD_MAX_THREADS}T | clamonacc=${ONACCESS_MAX_THREADS}T | MaxFile=${ONACCESS_MAX_FILESIZE}"
echo "=========================================================="

# [TAHAP 1] Cek dan Instalasi Paket (ClamAV, Utilities, NSS/CA Tools, & Cloudflare WARP)
echo "[1/9] Memeriksa kebutuhan paket sistem (termasuk Cloudflare WARP & CA tools)..."
NEED_INSTALL=false
for bin in clamd clamonacc freshclam zip unzip openssl certutil warp-cli; do
    if ! command -v "$bin" &> /dev/null; then
        NEED_INSTALL=true
        break
    fi
done

setup_cloudflare_warp_repo() {
    case "$PKG_MGR" in
        rpm-ostree|dnf)
            if [ ! -f /etc/yum.repos.d/cloudflare-warp.repo ] && command -v curl &> /dev/null; then
                echo "Menambahkan repositori resmi Cloudflare WARP ($PKG_MGR)..."
                if ! curl -fsSL https://pkg.cloudflareclient.com/cloudflare-warp-ascii.repo -o /etc/yum.repos.d/cloudflare-warp.repo 2>/dev/null; then
                    cat << 'WARPREPO' > /etc/yum.repos.d/cloudflare-warp.repo
[cloudflare-warp]
name=cloudflare-warp
baseurl=https://pkg.cloudflareclient.com/rpm/43
enabled=1
gpgcheck=1
gpgkey=https://pkg.cloudflareclient.com/pubkey.gpg
WARPREPO
                fi
            fi
            ;;
        apt)
            if [ ! -f /etc/apt/sources.list.d/cloudflare-client.list ]; then
                echo "Menambahkan repositori resmi Cloudflare WARP (APT)..."
                apt-get update
                DEBIAN_FRONTEND=noninteractive apt-get install -y curl gnupg lsb-release ca-certificates
                curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | gpg --yes --dearmor --output /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg
                local codename
                codename="$(lsb_release -cs 2>/dev/null || . /etc/os-release && echo "${VERSION_CODENAME:-bookworm}")"
                echo "deb [signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ $codename main" > /etc/apt/sources.list.d/cloudflare-client.list
            fi
            ;;
        zypper)
            if command -v zypper &> /dev/null && ! zypper repos 2>/dev/null | grep -q "cloudflare-warp"; then
                echo "Menambahkan repositori resmi Cloudflare WARP (Zypper)..."
                rpm --import https://pkg.cloudflareclient.com/pubkey.gpg 2>/dev/null || true
                zypper --non-interactive addrepo -g -f https://pkg.cloudflareclient.com/rpm/43 cloudflare-warp 2>/dev/null || true
            fi
            ;;
    esac
}

if [ "$NEED_INSTALL" = true ]; then
    setup_cloudflare_warp_repo
    echo "Memasang paket ClamAV, Zip/Unzip, Notifikasi, & Cloudflare WARP via $PKG_MGR..."
    case "$PKG_MGR" in
        rpm-ostree)
            rpm-ostree install --idempotent clamav clamd clamav-update zip unzip libnotify openssl nss-tools cloudflare-warp || \
                rpm-ostree install --idempotent clamav clamd clamav-update zip unzip libnotify openssl nss-tools
            echo "=========================================================="
            echo "⚠️  TAHAP 1 SELESAI (OS IMMUTABLE): REBOOT DIPERLUKAN ⚠️"
            echo "Paket telah ditanamkan ke layer rpm-ostree. Jalankan:"
            echo "  systemctl reboot"
            echo "Setelah menyala kembali, jalankan ulang script ini."
            echo "=========================================================="
            exit 0
            ;;
        dnf)
            dnf install -y clamav clamd clamav-update zip unzip libnotify openssl nss-tools cloudflare-warp || \
                dnf install -y clamav clamd clamav-update zip unzip libnotify openssl nss-tools
            ;;
        apt)
            apt-get update
            DEBIAN_FRONTEND=noninteractive apt-get install -y clamav clamav-daemon clamav-freshclam zip unzip libnotify-bin openssl libnss3-tools cloudflare-warp || \
                DEBIAN_FRONTEND=noninteractive apt-get install -y clamav clamav-daemon clamav-freshclam zip unzip libnotify-bin openssl libnss3-tools
            ;;
        pacman)
            pacman -Sy --noconfirm --needed clamav zip unzip libnotify openssl nss
            if ! command -v warp-cli &> /dev/null; then
                echo "ℹ️  Arch Linux: Cloudflare WARP tersedia di AUR (cloudflare-warp-bin), pasang opsional via yay/paru."
            fi
            ;;
        zypper)
            zypper --non-interactive install clamav zip unzip libnotify-tools openssl mozilla-nss-tools
            zypper --non-interactive install cloudflare-warp 2>/dev/null || true
            ;;
    esac
fi

# Resolve path binary, konfigurasi, socket, dan unit systemd sesuai distro
CLAMD_BIN=$(command -v clamd || echo "/usr/sbin/clamd")
CLAMONACC_BIN=$(command -v clamonacc || echo "/usr/sbin/clamonacc")

detect_unit() {
    for u in "$@"; do
        if systemctl list-unit-files "$u" --no-legend 2>/dev/null | grep -q .; then
            echo "$u"
            return 0
        fi
    done
    echo "$1"
}

case "$PKG_MGR" in
    rpm-ostree|dnf)
        CLAMD_CONF="/etc/clamd.d/scan.conf"
        FRESHCLAM_CONF="/etc/freshclam.conf"
        CLAMD_SOCK="/run/clamd.scan/clamd.sock"
        CLAMD_SERVICE=$(detect_unit clamd@scan.service clamd.service)
        FRESHCLAM_SERVICE=$(detect_unit clamav-freshclam.service freshclam.service)
        ;;
    apt)
        CLAMD_CONF="/etc/clamav/clamd.conf"
        FRESHCLAM_CONF="/etc/clamav/freshclam.conf"
        CLAMD_SOCK="/run/clamav/clamd.ctl"
        CLAMD_SERVICE=$(detect_unit clamav-daemon.service clamd@scan.service)
        FRESHCLAM_SERVICE=$(detect_unit clamav-freshclam.service freshclam.service)
        ;;
    pacman)
        CLAMD_CONF="/etc/clamav/clamd.conf"
        FRESHCLAM_CONF="/etc/clamav/freshclam.conf"
        CLAMD_SOCK="/run/clamav/clamd.ctl"
        CLAMD_SERVICE=$(detect_unit clamav-daemon.service clamd.service)
        FRESHCLAM_SERVICE=$(detect_unit clamav-freshclam.service freshclam.service)
        ;;
    zypper)
        if [ -d /etc/clamd.d ]; then
            CLAMD_CONF="/etc/clamd.d/scan.conf"
        else
            CLAMD_CONF="/etc/clamd.conf"
        fi
        FRESHCLAM_CONF="/etc/freshclam.conf"
        CLAMD_SOCK="/run/clamav/clamd.sock"
        CLAMD_SERVICE=$(detect_unit clamd.service clamd@scan.service clamav-daemon.service)
        FRESHCLAM_SERVICE=$(detect_unit freshclam.service clamav-freshclam.service)
        ;;
esac

CLAMONACC_SERVICE=$(detect_unit clamav-clamonacc.service clamonacc.service)
mkdir -p "$(dirname "$CLAMD_CONF")" "$(dirname "$CLAMD_SOCK")"

# Simpan metadata environment untuk dipakai CLI & UI
cat << EOF > /etc/clamav-edr.env
CLAMD_CONF="$CLAMD_CONF"
FRESHCLAM_CONF="$FRESHCLAM_CONF"
CLAMD_SOCK="$CLAMD_SOCK"
CLAMD_SERVICE="$CLAMD_SERVICE"
FRESHCLAM_SERVICE="$FRESHCLAM_SERVICE"
CLAMONACC_SERVICE="$CLAMONACC_SERVICE"
WATCHER_SERVICE="clam-watcher.service"
CLEANUP_TIMER="clam-cleanup.timer"
REAL_USER="$REAL_USER"
USER_HOME="$USER_HOME"
EOF
chmod 644 /etc/clamav-edr.env

# [TAHAP 2] Update Database & SELinux / AppArmor Handling
echo "[2/9] Mengonfigurasi Freshclam (Auto-Update) dan LSM (SELinux jika ada)..."
if command -v setsebool &> /dev/null && command -v selinuxenabled &> /dev/null && selinuxenabled; then
    setsebool -P antivirus_can_scan_system 1 || true
fi

if [ -f "$FRESHCLAM_CONF" ]; then
    sed -i 's/^Example/#Example/g' "$FRESHCLAM_CONF"
    sed -i 's/^#Checks 24/Checks 24/g' "$FRESHCLAM_CONF"
fi
systemctl stop "$FRESHCLAM_SERVICE" 2>/dev/null || true
freshclam || true

# [TAHAP 3] Konfigurasi Engine Pemindai
echo "[3/9] Merakit aturan On-Access Interceptor & PUA Tuning ($CLAMD_CONF)..."
if [ -f "$CLAMD_CONF" ]; then
    cp -a "$CLAMD_CONF" "${CLAMD_CONF}.bak.$(date +%Y%m%d_%H%M%S)"
fi

cat << EOF > "$CLAMD_CONF"
# ==============================================================================
# Linux ClamAV EDR - Daemon & On-Access Configuration
# ==============================================================================
LogSyslog yes
LocalSocket $CLAMD_SOCK
FixStaleSocket yes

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
OnAccessExcludeUname clamav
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
chmod 644 "$CLAMD_CONF"

# [TAHAP 4] Systemd Sandbox Override & Unit clamonacc
echo "[4/9] Mengonfigurasi Systemd Service & Override ($CLAMD_SERVICE)..."
mkdir -p "/etc/systemd/system/${CLAMD_SERVICE}.d"
cat << EOF > "/etc/systemd/system/${CLAMD_SERVICE}.d/override.conf"
[Service]
User=
User=root
Group=
Group=root
RuntimeDirectory=$(basename "$(dirname "$CLAMD_SOCK")")
RuntimeDirectoryMode=0755
ProtectHome=no
ProtectSystem=no
NoNewPrivileges=no
RestrictSUIDSGID=no
EOF

# Pastikan unit systemd untuk clamonacc tersedia di semua distro
if ! systemctl list-unit-files "$CLAMONACC_SERVICE" --no-legend 2>/dev/null | grep -q .; then
    cat << EOF > "/etc/systemd/system/$CLAMONACC_SERVICE"
[Unit]
Description=ClamAV On-Access Scanner
After=$CLAMD_SERVICE network.target
Requires=$CLAMD_SERVICE

[Service]
Type=simple
User=root
ExecStart=$CLAMONACC_BIN -F --config-file=$CLAMD_CONF
ExecStop=/bin/kill -SIGKILL \$MAINPID
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
else
    mkdir -p "/etc/systemd/system/${CLAMONACC_SERVICE}.d"
    cat << EOF > "/etc/systemd/system/${CLAMONACC_SERVICE}.d/override.conf"
[Service]
ExecStart=
ExecStart=$CLAMONACC_BIN -F --config-file=$CLAMD_CONF
EOF
fi

# [TAHAP 5] Injeksi Script Active Response (Watcher)
echo "[5/9] Membangun EDR Watcher Script dengan Atomik Staging & ZIP Enkripsi..."
if [ -f /usr/local/bin/clam-watcher.sh ]; then
    cp -a /usr/local/bin/clam-watcher.sh "/usr/local/bin/clam-watcher.sh.bak.$(date +%Y%m%d_%H%M%S)"
fi

cat << EOF > /usr/local/bin/clam-watcher.sh
#!/bin/bash

REAL_USER="${REAL_USER}"
CLAMD_SERVICE="${CLAMD_SERVICE}"
CLAMONACC_SERVICE="${CLAMONACC_SERVICE}"
EOF

cat << 'EOF' >> /usr/local/bin/clam-watcher.sh
if [ -f /etc/clamav-edr.env ]; then
    # shellcheck disable=SC1091
    source /etc/clamav-edr.env
fi

if [ -z "$REAL_USER" ]; then
    REAL_USER=$(id -un 1000)
fi
USER_HOME=$(realpath "$(getent passwd "$REAL_USER" | cut -d: -f6)")
QUARANTINE_DIR="$USER_HOME/clamav_quarantine"

mkdir -p "$QUARANTINE_DIR"
chown root:root "$QUARANTINE_DIR"
chmod 700 "$QUARANTINE_DIR"

journalctl -u "$CLAMD_SERVICE" -u "$CLAMONACC_SERVICE" -f -n 0 | grep --line-buffered "FOUND" | while read -r line; do
    TARGET_FILE=$(echo "$line" | sed -n 's/.*\(clamd\|clamonacc\)\(\[[0-9]*\]\)\?: \(.*\): [^:]* FOUND.*/\3/p')
    VIRUS_NAME=$(echo "$line" | sed -n 's/.*\(clamd\|clamonacc\)\(\[[0-9]*\]\)\?: .*: \(.*\) FOUND.*/\3/p')

    if [ -z "$TARGET_FILE" ] || [[ "$TARGET_FILE" == fd\[* ]] || [[ "$TARGET_FILE" == "$QUARANTINE_DIR"* ]]; then
        continue
    fi

    if [ -L "$TARGET_FILE" ]; then
        rm -f -- "$TARGET_FILE"
        continue
    fi

    if [ -f "$TARGET_FILE" ]; then
        FILENAME=$(basename "$TARGET_FILE")
        TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
        QUARANTINED_NAME="${FILENAME}_${TIMESTAMP}"
        STAGE_FILE="$QUARANTINE_DIR/${QUARANTINED_NAME}"

        if mv -n -- "$TARGET_FILE" "$STAGE_FILE" 2>/dev/null; then
            zip -q -P infected -j -m "$QUARANTINE_DIR/${QUARANTINED_NAME}.zip" "$STAGE_FILE"
            chown root:root "$QUARANTINE_DIR/${QUARANTINED_NAME}.zip"
            chmod 400 "$QUARANTINE_DIR/${QUARANTINED_NAME}.zip"

            if command -v notify-send &> /dev/null; then
                USER_ID=$(id -u "$REAL_USER")
                if [ -S "/run/user/$USER_ID/bus" ]; then
                    sudo -u "$REAL_USER" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$USER_ID/bus" \
                        notify-send -u critical -a "ClamAV Anti-Malware" -i security-high \
                        "⚠️ Threat Blocked & Quarantined!" \
                        "Malware [$VIRUS_NAME] blocked at [$TARGET_FILE]. Secured in [$QUARANTINE_DIR/${QUARANTINED_NAME}.zip] (password: infected)." || true
                fi
            fi
        fi
    fi
done
EOF
chmod 755 /usr/local/bin/clam-watcher.sh

# [TAHAP 6] Registrasi Watcher Service
echo "[6/9] Mendaftarkan Watcher sebagai System Daemon..."
cat << EOF > /etc/systemd/system/clam-watcher.service
[Unit]
Description=ClamAV Active Response Quarantine Watcher
After=$CLAMD_SERVICE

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
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF

# [TAHAP 8] Instalasi Command CLI, Modul Filter/Firewall/IDS, & Native Rust Desktop UI
echo "[8/9] Memasang command CLI (clam-start, clam-stop, clam-status, clam-restore, clam-webfilter, clam-appfilter, clam-firewall, clam-ids) & Rust Desktop UI..."

install -m 755 "$SCRIPT_DIR/clam-start.sh" /usr/local/bin/clam-start
install -m 755 "$SCRIPT_DIR/clam-stop.sh" /usr/local/bin/clam-stop
install -m 755 "$SCRIPT_DIR/clam-status.sh" /usr/local/bin/clam-status
install -m 755 "$SCRIPT_DIR/clam-restore.sh" /usr/local/bin/clam-restore
install -m 755 "$SCRIPT_DIR/clam-webfilter.sh" /usr/local/bin/clam-webfilter
install -m 755 "$SCRIPT_DIR/clam-appfilter.sh" /usr/local/bin/clam-appfilter
install -m 755 "$SCRIPT_DIR/clam-firewall.sh" /usr/local/bin/clam-firewall
install -m 755 "$SCRIPT_DIR/clam-ids.sh" /usr/local/bin/clam-ids

UI_INSTALLED=false
if [ -x "$SCRIPT_DIR/ui/target/release/clamav-edr-ui" ]; then
    install -m 755 "$SCRIPT_DIR/ui/target/release/clamav-edr-ui" /usr/local/bin/clamav-edr-ui
    UI_INSTALLED=true
elif [ -f "$SCRIPT_DIR/ui/Cargo.toml" ] && command -v cargo &> /dev/null; then
    echo "Membangun binary native Rust UI (clamav-edr-ui)..."
    (cd "$SCRIPT_DIR/ui" && cargo build --release) && \
        install -m 755 "$SCRIPT_DIR/ui/target/release/clamav-edr-ui" /usr/local/bin/clamav-edr-ui && \
        UI_INSTALLED=true
elif [ "$(uname -m)" = "x86_64" ] && command -v curl &> /dev/null; then
    echo "Mengunduh pre-built Rust UI binary (x86_64) dari GitHub Release..."
    if curl -fsSL "https://github.com/adjieputnug/linux_clamav_edr/releases/latest/download/clamav-edr-ui-linux-x86_64" -o /tmp/clamav-edr-ui.dl; then
        install -m 755 /tmp/clamav-edr-ui.dl /usr/local/bin/clamav-edr-ui
        rm -f /tmp/clamav-edr-ui.dl
        UI_INSTALLED=true
    fi
fi

if [ "$UI_INSTALLED" = true ]; then
    if [ -f "$SCRIPT_DIR/assets/clamav-edr.svg" ]; then
        install -Dm 644 "$SCRIPT_DIR/assets/clamav-edr.svg" /usr/share/icons/hicolor/scalable/apps/clamav-edr.svg
        gtk-update-icon-cache -f -t /usr/share/icons/hicolor 2>/dev/null || true
    fi

    mkdir -p /usr/share/applications
    cat << 'EOF' > /usr/share/applications/clamav-edr.desktop
[Desktop Entry]
Type=Application
Name=Linux ClamAV EDR
Comment=Real-Time ClamAV On-Access Prevention & Quarantine Control Center
Exec=/usr/local/bin/clamav-edr-ui
Icon=clamav-edr
StartupWMClass=clamav-edr
Terminal=false
Categories=System;Security;Utility;
Keywords=antivirus;clamav;edr;security;malware;
EOF
    chmod 644 /usr/share/applications/clamav-edr.desktop

    mkdir -p "$USER_HOME/.config/autostart"
    cat << 'EOF' > "$USER_HOME/.config/autostart/clamav-edr-tray.desktop"
[Desktop Entry]
Type=Application
Name=Linux ClamAV EDR Tray
Comment=Start Linux ClamAV EDR in the system tray
Exec=/usr/local/bin/clamav-edr-ui --tray
Icon=clamav-edr
StartupWMClass=clamav-edr
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
    chown -R "$REAL_USER:$REAL_USER" "$USER_HOME/.config/autostart"
    chmod 644 "$USER_HOME/.config/autostart/clamav-edr-tray.desktop"

    update-desktop-database /usr/share/applications 2>/dev/null || true
else
    echo "⚠️  Binary clamav-edr-ui belum tersedia; melewati instalasi Desktop UI."
fi

# [TAHAP 9] Eksekusi & Orkestrasi Akhir
echo "[9/9] Memuat ulang dan menghidupkan seluruh lapis pertahanan secara berurutan..."
systemctl daemon-reload
systemctl enable "$FRESHCLAM_SERVICE" "$CLAMD_SERVICE" "$CLAMONACC_SERVICE" clam-watcher.service clam-cleanup.timer

systemctl stop "$CLAMONACC_SERVICE" clam-watcher.service 2>/dev/null || true
systemctl enable --now "$FRESHCLAM_SERVICE" 2>/dev/null || true
systemctl restart "$CLAMD_SERVICE"

echo "Menunggu socket clamd ($CLAMD_SOCK) siap..."
for _ in $(seq 1 60); do
    if [ -S "$CLAMD_SOCK" ]; then
        break
    fi
    sleep 1
done

if [ ! -S "$CLAMD_SOCK" ]; then
    echo "❌ Timeout menunggu socket clamd ($CLAMD_SOCK). Periksa: journalctl -u $CLAMD_SERVICE"
    exit 1
fi

systemctl start clam-watcher.service
systemctl start "$CLAMONACC_SERVICE"
systemctl start clam-cleanup.timer
systemctl enable --now warp-svc.service 2>/dev/null || true
echo "Memasang Sinkhole-CA ke trust store sistem & seluruh browser..."
/usr/local/bin/clam-webfilter setup-ca || true

echo "=========================================================="
echo "✅ INSTALASI & KONFIGURASI CLAMAV EDR SELESAI TOTAL!      "
echo "Distro  : $DISTRO_NAME"
echo "Status  :"
systemctl is-active "$FRESHCLAM_SERVICE" "$CLAMD_SERVICE" "$CLAMONACC_SERVICE" clam-watcher.service clam-cleanup.timer
echo "CLI     : clam-status | clam-start | clam-stop | clam-restore"
echo "Filter  : clam-webfilter | clam-appfilter | clam-firewall | clam-ids"
echo "GUI/Tray: clamav-edr-ui (atau menu aplikasi 'Linux ClamAV EDR')"
echo "Karantina: $USER_HOME/clamav_quarantine (ZIP pass: infected)"
echo "Restore  : $USER_HOME/clamav_restored"
echo "=========================================================="
