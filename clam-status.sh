#!/bin/bash
GREEN='\033[1;32m'
RED='\033[1;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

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
echo "  Linux ClamAV EDR - Service Status Monitor               "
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
check_service "$FRESHCLAM_SERVICE" "Signature Updater (Freshclam)"
check_service "$CLAMD_SERVICE" "Main Scanner Engine (clamd)"
check_service "$CLAMONACC_SERVICE" "On-Access Interceptor"
check_service "clam-watcher.service" "EDR Active Response Watcher"
check_service "clam-cleanup.timer" "7-Day Quarantine Retention"
echo "----------------------------------------------------------"
echo "Command: clam-status | clam-start | clam-stop | clam-restore | clamav-edr-ui"
echo "=========================================================="
