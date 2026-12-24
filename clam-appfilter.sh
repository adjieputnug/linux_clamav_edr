#!/usr/bin/env bash
# ==============================================================================
# clam-appfilter — Per-App Offline Isolation, IP & Port Firewall via nftables (+ OpenSnitch)
# Part of Linux ClamAV EDR
# ==============================================================================
set -euo pipefail

CONF_DIR="/etc/clamav-edr"
RULES_NFT="$CONF_DIR/appfilter.nft"
BLOCKED_IPS_FILE="$CONF_DIR/appfilter-ips.txt"
BLOCKED_TCP_FILE="$CONF_DIR/appfilter-tcp-ports.txt"
BLOCKED_UDP_FILE="$CONF_DIR/appfilter-udp-ports.txt"
OFFLINE_GROUP="clamav-no-net"
NFT_TABLE="clamav_edr_appfilter"

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        echo "Error: root privileges required. Run with sudo or pkexec." >&2
        exit 1
    fi
}

require_nft() {
    if ! command -v nft >/dev/null 2>&1; then
        echo "Error: 'nft' (nftables) command not found. Please install nftables." >&2
        exit 1
    fi
}

ensure_dirs_and_group() {
    mkdir -p "$CONF_DIR"
    touch "$BLOCKED_IPS_FILE" "$BLOCKED_TCP_FILE" "$BLOCKED_UDP_FILE"
    if ! getent group "$OFFLINE_GROUP" >/dev/null 2>&1; then
        groupadd --system "$OFFLINE_GROUP" 2>/dev/null || groupadd "$OFFLINE_GROUP"
    fi
}

validate_ip_cidr() {
    local target="${1:-}"
    if [[ ! "$target" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$ ]]; then
        echo "Error: invalid IPv4/CIDR '$target'" >&2
        exit 1
    fi
    printf '%s\n' "$target"
}

validate_port() {
    local port="${1:-}"
    if [[ ! "$port" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
        echo "Error: invalid port '$port' (must be 1..65535)" >&2
        exit 1
    fi
    printf '%s\n' "$port"
}

rebuild_and_apply_nft() {
    require_nft
    ensure_dirs_and_group
    local gid
    gid="$(getent group "$OFFLINE_GROUP" | cut -d: -f3)"

    local ips tcp_ports udp_ports
    ips="$(grep -vE '^[[:space:]]*(#|$)' "$BLOCKED_IPS_FILE" 2>/dev/null | sort -u | paste -sd, - || true)"
    tcp_ports="$(grep -vE '^[[:space:]]*(#|$)' "$BLOCKED_TCP_FILE" 2>/dev/null | sort -nu | paste -sd, - || true)"
    udp_ports="$(grep -vE '^[[:space:]]*(#|$)' "$BLOCKED_UDP_FILE" 2>/dev/null | sort -nu | paste -sd, - || true)"

    cat > "$RULES_NFT" <<EOF
table inet $NFT_TABLE
delete table inet $NFT_TABLE
table inet $NFT_TABLE {
    chain output_filter {
        type filter hook output priority 0; policy accept;
        meta skgid $gid oifname != "lo" counter drop comment "clam-appfilter offline group"
EOF

    if [[ -n "$ips" ]]; then
        cat >> "$RULES_NFT" <<EOF
        ip daddr { $ips } counter drop comment "clam-appfilter blocked IPs"
EOF
    fi
    if [[ -n "$tcp_ports" ]]; then
        cat >> "$RULES_NFT" <<EOF
        tcp dport { $tcp_ports } counter drop comment "clam-appfilter blocked TCP ports"
EOF
    fi
    if [[ -n "$udp_ports" ]]; then
        cat >> "$RULES_NFT" <<EOF
        udp dport { $udp_ports } counter drop comment "clam-appfilter blocked UDP ports"
EOF
    fi

    cat >> "$RULES_NFT" <<EOF
    }
}
EOF

    nft -f "$RULES_NFT"
    mkdir -p /var/lib/clamav-edr
    touch /var/lib/clamav-edr/appfilter.enabled
    chmod 644 /var/lib/clamav-edr/appfilter.enabled
    echo "Applied nftables table 'inet $NFT_TABLE' (offline group=$OFFLINE_GROUP gid=$gid)."
}

is_enabled() {
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        command -v nft >/dev/null 2>&1 && nft list table inet "$NFT_TABLE" >/dev/null 2>&1
    else
        [[ -f /var/lib/clamav-edr/appfilter.enabled ]]
    fi
}

join_file_csv() {
    local f="$1"
    if [[ -f "$f" ]]; then
        local out
        out="$(grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | paste -sd, - || true)"
        if [[ -n "$out" ]]; then
            printf '%s\n' "$out"
            return
        fi
    fi
    printf 'none\n'
}

opensnitch_status() {
    if ! command -v opensnitchd >/dev/null 2>&1 && ! systemctl list-unit-files opensnitchd.service >/dev/null 2>&1; then
        echo "not-installed"
    elif systemctl is-active --quiet opensnitchd.service 2>/dev/null || systemctl is-active --quiet opensnitch.service 2>/dev/null; then
        echo "active"
    else
        echo "inactive"
    fi
}

cmd_status() {
    local state="DISABLED"
    if is_enabled; then
        state="ENABLED"
    fi
    echo "APPFILTER_STATE=$state"
    echo "BLOCKED_IPS=$(join_file_csv "$BLOCKED_IPS_FILE")"
    echo "BLOCKED_TCP_PORTS=$(join_file_csv "$BLOCKED_TCP_FILE")"
    echo "BLOCKED_UDP_PORTS=$(join_file_csv "$BLOCKED_UDP_FILE")"
    echo "OPENSNITCH=$(opensnitch_status)"
}

cmd_run_offline() {
    if [[ $# -eq 0 ]]; then
        echo "Usage: clam-appfilter run-offline <command> [args...]" >&2
        exit 1
    fi
    if ! getent group "$OFFLINE_GROUP" >/dev/null 2>&1; then
        echo "Error: group '$OFFLINE_GROUP' does not exist yet. Run 'sudo clam-appfilter enable' first." >&2
        exit 1
    fi
    if ! is_enabled; then
        echo "Warning: clam-appfilter nftables table is currently DISABLED; enabling first is recommended." >&2
    fi
    exec sg "$OFFLINE_GROUP" -c "$(printf '%q ' "$@")"
}

usage() {
    cat <<EOF
Usage: clam-appfilter <command> [args]

Commands:
  status                    Show Apps Filter & OpenSnitch status
  enable                    Create/apply nftables table & '$OFFLINE_GROUP' group
  disable                   Delete nftables table 'inet $NFT_TABLE'
  block-ip <ip[/cidr]>      Block outbound IPv4/CIDR
  unblock-ip <ip[/cidr]>    Unblock outbound IPv4/CIDR
  block-port <tcp|udp> <p>  Block outbound TCP or UDP port
  unblock-port <tcp|udp> <p> Unblock outbound TCP or UDP port
  run-offline <cmd...>      Launch an application isolated with no non-loopback network
  opensnitch-start          Start OpenSnitch daemon (if installed)
  opensnitch-stop           Stop OpenSnitch daemon (if installed)
EOF
}

main() {
    local subcmd="${1:-status}"
    shift || true
    case "$subcmd" in
        status)
            cmd_status
            ;;
        enable)
            require_root
            rebuild_and_apply_nft
            ;;
        disable)
            require_root
            require_nft
            if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
                nft delete table inet "$NFT_TABLE"
            fi
            rm -f /var/lib/clamav-edr/appfilter.enabled
            echo "Apps Filter disabled."
            ;;
        block-ip)
            require_root
            ensure_dirs_and_group
            local ip
            ip="$(validate_ip_cidr "${1:-}")"
            if ! grep -qxF "$ip" "$BLOCKED_IPS_FILE" 2>/dev/null; then
                echo "$ip" >> "$BLOCKED_IPS_FILE"
            fi
            rebuild_and_apply_nft
            ;;
        unblock-ip)
            require_root
            ensure_dirs_and_group
            local ip
            ip="$(validate_ip_cidr "${1:-}")"
            grep -vxF "$ip" "$BLOCKED_IPS_FILE" > "${BLOCKED_IPS_FILE}.tmp" || true
            mv "${BLOCKED_IPS_FILE}.tmp" "$BLOCKED_IPS_FILE"
            if is_enabled; then
                rebuild_and_apply_nft
            fi
            echo "Unblocked IP: $ip"
            ;;
        block-port)
            require_root
            ensure_dirs_and_group
            local proto="${1,,}"
            local port
            port="$(validate_port "${2:-}")"
            local target_file
            case "$proto" in
                tcp) target_file="$BLOCKED_TCP_FILE" ;;
                udp) target_file="$BLOCKED_UDP_FILE" ;;
                *) echo "Error: protocol must be tcp or udp" >&2; exit 1 ;;
            esac
            if ! grep -qxF "$port" "$target_file" 2>/dev/null; then
                echo "$port" >> "$target_file"
            fi
            rebuild_and_apply_nft
            ;;
        unblock-port)
            require_root
            ensure_dirs_and_group
            local proto="${1,,}"
            local port
            port="$(validate_port "${2:-}")"
            local target_file
            case "$proto" in
                tcp) target_file="$BLOCKED_TCP_FILE" ;;
                udp) target_file="$BLOCKED_UDP_FILE" ;;
                *) echo "Error: protocol must be tcp or udp" >&2; exit 1 ;;
            esac
            grep -vxF "$port" "$target_file" > "${target_file}.tmp" || true
            mv "${target_file}.tmp" "$target_file"
            if is_enabled; then
                rebuild_and_apply_nft
            fi
            echo "Unblocked $proto port: $port"
            ;;
        run-offline)
            cmd_run_offline "$@"
            ;;
        opensnitch-start)
            require_root
            if systemctl list-unit-files opensnitchd.service >/dev/null 2>&1; then
                systemctl enable --now opensnitchd.service
            elif systemctl list-unit-files opensnitch.service >/dev/null 2>&1; then
                systemctl enable --now opensnitch.service
            else
                echo "Error: OpenSnitch service not installed on this system." >&2
                exit 1
            fi
            ;;
        opensnitch-stop)
            require_root
            systemctl stop opensnitchd.service 2>/dev/null || systemctl stop opensnitch.service 2>/dev/null || true
            echo "OpenSnitch daemon stopped."
            ;;
        -h|--help|help)
            usage
            ;;
        *)
            echo "Unknown command: $subcmd" >&2
            usage >&2
            exit 1
            ;;
    esac
}

main "$@"
