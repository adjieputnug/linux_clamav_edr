#!/usr/bin/env bash
# ==============================================================================
# clam-ids — Suricata Network IDS + Active nftables IPS Auto-Ban Controller
# Threat rules: Suricata + Emerging Threats Open (BSD)
# ==============================================================================
set -euo pipefail

CONF_DIR="/etc/clamav-edr"
IPS_NFT="$CONF_DIR/ips.nft"
IPS_WATCHER="/usr/local/bin/clam-ips-watcher.sh"
IPS_SERVICE="/etc/systemd/system/clam-ips-watcher.service"
EVE_LOG="/var/log/suricata/eve.json"
SURICATA_IFACE_ENV="$CONF_DIR/suricata-iface.env"
NFT_TABLE="clamav_edr_ips"
NFT_SET="banned_ips"

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        echo "Error: root privileges required. Run with sudo or pkexec." >&2
        exit 1
    fi
}

detect_primary_iface() {
    local iface=""
    if [[ -f "$SURICATA_IFACE_ENV" ]]; then
        iface="$(sed -n 's/^SURICATA_IFACE=//p' "$SURICATA_IFACE_ENV" | tr -d '"' | head -n1 || true)"
    fi
    if [[ -z "$iface" ]] && command -v ip >/dev/null 2>&1; then
        iface="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
    fi
    if [[ -z "$iface" ]]; then
        iface="eth0"
    fi
    printf '%s\n' "$iface"
}

validate_ipv4() {
    local ip="${1:-}"
    if [[ ! "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        echo "Error: invalid IPv4 address '$ip'" >&2
        exit 1
    fi
    printf '%s\n' "$ip"
}

suricata_unit_name() {
    if systemctl list-unit-files suricata.service >/dev/null 2>&1; then
        echo "suricata.service"
    elif systemctl list-unit-files suricata-ids.service >/dev/null 2>&1; then
        echo "suricata-ids.service"
    else
        echo "suricata.service"
    fi
}

install_ips_watcher_files() {
    mkdir -p "$CONF_DIR"
    cat > "$IPS_WATCHER" <<'EOF'
#!/usr/bin/env bash
# Auto-ban external IPs with Suricata alert severity <= 2 into nftables (24h timeout)
set -u

EVE_LOG="/var/log/suricata/eve.json"
NFT_TABLE="clamav_edr_ips"
NFT_SET="banned_ips"

ensure_ips_table() {
    nft list table inet "$NFT_TABLE" >/dev/null 2>&1 && return 0
    nft -f - <<NFT
table inet $NFT_TABLE {
    set $NFT_SET {
        type ipv4_addr
        flags timeout
        timeout 24h
    }
    chain input_ips {
        type filter hook input priority -10; policy accept;
        ip saddr @$NFT_SET counter drop comment "clam-ids auto-ban"
    }
    chain output_ips {
        type filter hook output priority -10; policy accept;
        ip daddr @$NFT_SET counter drop comment "clam-ids auto-ban"
    }
}
NFT
}

is_private_or_loopback() {
    local ip="$1"
    [[ "$ip" =~ ^(127\.|10\.|192\.168\.|169\.254\.|0\.|22[4-9]\.|2[3-5][0-9]\.) ]] && return 0
    if [[ "$ip" =~ ^172\.([0-9]+)\. ]]; then
        local second="${BASH_REMATCH[1]}"
        if (( second >= 16 && second <= 31 )); then
            return 0
        fi
    fi
    return 1
}

ensure_ips_table

while [[ ! -f "$EVE_LOG" ]]; do
    sleep 3
done

tail -Fn0 "$EVE_LOG" | while IFS= read -r line; do
    [[ "$line" == *'"event_type":"alert"'* ]] || continue
    sev="$(printf '%s\n' "$line" | sed -n 's/.*"severity":[[:space:]]*\([0-9]\+\).*/\1/p' | head -n1)"
    [[ -n "$sev" ]] && (( sev <= 2 )) || continue

    src_ip="$(printf '%s\n' "$line" | sed -n 's/.*"src_ip":"\([0-9.]\+\)".*/\1/p' | head -n1)"
    dest_ip="$(printf '%s\n' "$line" | sed -n 's/.*"dest_ip":"\([0-9.]\+\)".*/\1/p' | head -n1)"

    for candidate in "$src_ip" "$dest_ip"; do
        [[ -n "$candidate" ]] || continue
        if ! is_private_or_loopback "$candidate"; then
            ensure_ips_table
            nft add element inet "$NFT_TABLE" "$NFT_SET" "{ $candidate timeout 24h }" 2>/dev/null || true
            logger -t clam-ips-watcher "Auto-banned external IP $candidate (Suricata severity=$sev)"
        fi
    done
done
EOF
    chmod 755 "$IPS_WATCHER"

    cat > "$IPS_SERVICE" <<EOF
[Unit]
Description=ClamAV EDR Active IPS Watcher (Suricata -> nftables)
After=network-online.target suricata.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=$IPS_WATCHER
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

    cat > "$IPS_NFT" <<EOF
table inet $NFT_TABLE {
    set $NFT_SET {
        type ipv4_addr
        flags timeout
        timeout 24h
    }
    chain input_ips {
        type filter hook input priority -10; policy accept;
        ip saddr @$NFT_SET counter drop comment "clam-ids auto-ban"
    }
    chain output_ips {
        type filter hook output priority -10; policy accept;
        ip daddr @$NFT_SET counter drop comment "clam-ids auto-ban"
    }
}
EOF
}

ensure_nft_table_loaded() {
    command -v nft >/dev/null 2>&1 || return 0
    if ! nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
        install_ips_watcher_files
        nft -f "$IPS_NFT"
    fi
}

cmd_setup() {
    require_root
    local iface
    iface="$(detect_primary_iface)"
    mkdir -p "$CONF_DIR"
    echo "SURICATA_IFACE=$iface" > "$SURICATA_IFACE_ENV"

    if ! command -v suricata >/dev/null 2>&1; then
        echo "Installing Suricata..."
        if command -v rpm-ostree >/dev/null 2>&1; then
            echo "Detected rpm-ostree; installing suricata (may require reboot if first layered package, or --apply-live)..."
            rpm-ostree install --idempotent --apply-live suricata || rpm-ostree install --idempotent suricata
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y suricata
        elif command -v apt-get >/dev/null 2>&1; then
            apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y suricata
        elif command -v pacman >/dev/null 2>&1; then
            pacman -Sy --noconfirm suricata
        elif command -v zypper >/dev/null 2>&1; then
            zypper --non-interactive install suricata
        else
            echo "Error: unsupported package manager. Install suricata manually." >&2
            exit 1
        fi
    else
        echo "Suricata is already installed."
    fi

    # Configure Suricata interface in /etc/sysconfig/suricata or /etc/default/suricata if present
    if [[ -f /etc/sysconfig/suricata ]]; then
        sed -i "s/^OPTIONS=.*/OPTIONS=\"-i $iface --user suricata \"/" /etc/sysconfig/suricata || true
    elif [[ -f /etc/default/suricata ]]; then
        sed -i "s/^IFACE=.*/IFACE=$iface/" /etc/default/suricata || true
    fi

    if command -v suricata-update >/dev/null 2>&1; then
        echo "Updating Suricata ET Open ruleset..."
        suricata-update || echo "Warning: suricata-update returned non-zero." >&2
    fi

    install_ips_watcher_files
    systemctl daemon-reload
    echo "Suricata + IPS Watcher setup complete on interface '$iface'."
}

cmd_start() {
    require_root
    ensure_nft_table_loaded
    local unit
    unit="$(suricata_unit_name)"
    systemctl enable --now "$unit" || true
    systemctl enable --now clam-ips-watcher.service || true
    echo "Started $unit and clam-ips-watcher.service."
}

cmd_stop() {
    require_root
    local unit
    unit="$(suricata_unit_name)"
    systemctl stop clam-ips-watcher.service 2>/dev/null || true
    systemctl stop "$unit" 2>/dev/null || true
    echo "Stopped $unit and clam-ips-watcher.service."
}

cmd_update_rules() {
    require_root
    if command -v suricata-update >/dev/null 2>&1; then
        suricata-update
        local unit
        unit="$(suricata_unit_name)"
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            systemctl reload-or-restart "$unit" || true
        fi
    else
        echo "Error: suricata-update not found. Install Suricata first." >&2
        exit 1
    fi
}

cmd_ban() {
    require_root
    local ip
    ip="$(validate_ipv4 "${1:-}")"
    ensure_nft_table_loaded
    nft add element inet "$NFT_TABLE" "$NFT_SET" "{ $ip timeout 24h }"
    echo "Manually banned IP $ip for 24h."
}

cmd_unban() {
    require_root
    local ip
    ip="$(validate_ipv4 "${1:-}")"
    if command -v nft >/dev/null 2>&1 && nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
        nft delete element inet "$NFT_TABLE" "$NFT_SET" "{ $ip }" 2>/dev/null || true
    fi
    echo "Unbanned IP $ip."
}

list_banned_ips() {
    if ! command -v nft >/dev/null 2>&1 || ! nft list set inet "$NFT_TABLE" "$NFT_SET" >/dev/null 2>&1; then
        echo "none"
        return
    fi
    local ips
    ips="$(nft list set inet "$NFT_TABLE" "$NFT_SET" 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort -u | paste -sd, - || true)"
    if [[ -n "$ips" ]]; then
        printf '%s\n' "$ips"
    else
        echo "none"
    fi
}

cmd_status() {
    local suri_installed="not-installed" suri_state="inactive" ips_state="inactive" iface
    iface="$(detect_primary_iface)"
    if command -v suricata >/dev/null 2>&1; then
        suri_installed="installed"
    fi
    local unit
    unit="$(suricata_unit_name)"
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
        suri_state="active"
    fi
    if systemctl is-active --quiet clam-ips-watcher.service 2>/dev/null; then
        ips_state="active"
    fi

    echo "SURICATA_INSTALLED=$suri_installed"
    echo "SURICATA_STATE=$suri_state"
    echo "IPS_WATCHER_STATE=$ips_state"
    echo "PRIMARY_IFACE=$iface"
    echo "BANNED_IPS=$(list_banned_ips)"
}

cmd_alerts() {
    local limit="${1:-50}"
    if [[ ! -f "$EVE_LOG" ]]; then
        echo "No Suricata eve.json log found at $EVE_LOG."
        return 0
    fi
    grep '"event_type":"alert"' "$EVE_LOG" 2>/dev/null | tail -n "$limit" | while IFS= read -r line; do
        local ts src dest sig sev
        ts="$(printf '%s\n' "$line" | sed -n 's/.*"timestamp":"\([^"]*\)".*/\1/p')"
        src="$(printf '%s\n' "$line" | sed -n 's/.*"src_ip":"\([^"]*\)".*/\1/p')"
        dest="$(printf '%s\n' "$line" | sed -n 's/.*"dest_ip":"\([^"]*\)".*/\1/p')"
        sig="$(printf '%s\n' "$line" | sed -n 's/.*"signature":"\([^"]*\)".*/\1/p')"
        sev="$(printf '%s\n' "$line" | sed -n 's/.*"severity":\([0-9]*\).*/\1/p')"
        printf '[%s] [Sev %s] %s -> %s | %s\n' "${ts:-?}" "${sev:-?}" "${src:-?}" "${dest:-?}" "${sig:-Alert}"
    done
}

usage() {
    cat <<EOF
Usage: clam-ids <command> [args]

Commands:
  status            Show Suricata IDS & IPS Watcher status and banned IPs
  alerts [N]        Show last N alerts from $EVE_LOG (default 50)
  setup             Install Suricata, configure primary interface, install IPS watcher
  start             Start Suricata IDS & clam-ips-watcher.service
  stop              Stop Suricata IDS & clam-ips-watcher.service
  update-rules      Run suricata-update and reload Suricata
  ban <ipv4>        Ban IPv4 for 24h in nftables '$NFT_SET'
  unban <ipv4>      Remove IPv4 from nftables '$NFT_SET'
EOF
}

main() {
    local subcmd="${1:-status}"
    shift || true
    case "$subcmd" in
        status) cmd_status ;;
        alerts) cmd_alerts "${1:-50}" ;;
        setup) cmd_setup ;;
        start) cmd_start ;;
        stop) cmd_stop ;;
        update-rules) cmd_update_rules ;;
        ban) cmd_ban "${1:-}" ;;
        unban) cmd_unban "${1:-}" ;;
        -h|--help|help) usage ;;
        *) echo "Unknown command: $subcmd" >&2; usage >&2; exit 1 ;;
    esac
}

main "$@"
