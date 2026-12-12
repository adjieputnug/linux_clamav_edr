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
