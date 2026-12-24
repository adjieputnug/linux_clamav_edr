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
check_service "clam-ips-watcher.service" "Active IPS Auto-Ban Watcher"
check_service "suricata.service" "Suricata Network IDS Engine"
check_service "clam-firewall.service" "CIS Endpoint Firewall"
check_service "clam-intel-update.timer" "Daily Threat Intel Auto-Update"
echo "----------------------------------------------------------"
if command -v clam-webfilter >/dev/null 2>&1; then
    wf_state=$(clam-webfilter status 2>/dev/null | sed -n 's/^STATE=//p')
    echo "Web Filter (/etc/hosts)       : ${wf_state:-UNKNOWN}"
fi
if command -v clam-appfilter >/dev/null 2>&1; then
    af_state=$(clam-appfilter status 2>/dev/null | sed -n 's/^APPFILTER_STATE=//p')
    echo "Apps Filter (nftables)        : ${af_state:-UNKNOWN}"
fi
if command -v clam-firewall >/dev/null 2>&1; then
    fw_state=$(clam-firewall status 2>/dev/null | sed -n 's/^FIREWALL_STATE=//p')
    echo "Endpoint Firewall (CIS)       : ${fw_state:-UNKNOWN}"
fi
if command -v clam-ids >/dev/null 2>&1; then
    ids_out=$(clam-ids status 2>/dev/null || true)
    c2_cnt=$(echo "$ids_out" | sed -n 's/^C2_IP_COUNT=//p')
    warp_st=$(echo "$ids_out" | sed -n 's/^WARP_STATUS=//p')
    echo "C2/DROP Blocklist & WARP      : ${c2_cnt:-0} IPs | WARP: ${warp_st:-unknown}"
fi
echo "----------------------------------------------------------"
echo "Command: clam-status | clam-start | clam-stop | clam-restore"
echo "Filter  : clam-webfilter | clam-appfilter | clam-firewall | clam-ids | clamav-edr-ui"
echo "=========================================================="
