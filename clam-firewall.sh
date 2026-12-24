#!/usr/bin/env bash
# ==============================================================================
# clam-firewall — CIS-Aligned Endpoint Firewall via nftables
# Part of Linux ClamAV EDR
# ==============================================================================
set -euo pipefail

CONF_DIR="/etc/clamav-edr"
FW_CONF="$CONF_DIR/firewall.conf"
FW_NFT="$CONF_DIR/firewall.nft"
IN_TCP_FILE="$CONF_DIR/firewall-in-tcp.txt"
IN_UDP_FILE="$CONF_DIR/firewall-in-udp.txt"
OUT_TCP_FILE="$CONF_DIR/firewall-out-tcp.txt"
OUT_UDP_FILE="$CONF_DIR/firewall-out-udp.txt"
BLOCKED_IPS_FILE="$CONF_DIR/firewall-blocked-ips.txt"
FW_UNIT="clam-firewall.service"
FW_SERVICE="/etc/systemd/system/$FW_UNIT"
NFT_TABLE="clamav_edr_firewall"

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        echo "Error: root privileges required. Run with sudo or pkexec." >&2
        exit 1
    fi
}

require_nft() {
    if ! command -v nft >/dev/null 2>&1; then
        echo "Error: 'nft' (nftables) command not found." >&2
        exit 1
    fi
}

ensure_config() {
    mkdir -p "$CONF_DIR"
    touch "$IN_TCP_FILE" "$IN_UDP_FILE" "$OUT_TCP_FILE" "$OUT_UDP_FILE" "$BLOCKED_IPS_FILE"
    if [[ ! -f "$FW_CONF" ]]; then
        cat > "$FW_CONF" <<'EOF'
BLOCK_ICMP=1
BLOCK_SSH=1
DEFAULT_DENY_INBOUND=1
ANTI_PORTSCAN=1
EOF
        chmod 644 "$FW_CONF"
    fi
}

load_config() {
    BLOCK_ICMP=1
    BLOCK_SSH=1
    DEFAULT_DENY_INBOUND=1
    ANTI_PORTSCAN=1
    if [[ -f "$FW_CONF" ]]; then
        # shellcheck disable=SC1090
        source "$FW_CONF"
    fi
}

save_config() {
    mkdir -p "$CONF_DIR"
    cat > "$FW_CONF" <<EOF
BLOCK_ICMP=${BLOCK_ICMP:-1}
BLOCK_SSH=${BLOCK_SSH:-1}
DEFAULT_DENY_INBOUND=${DEFAULT_DENY_INBOUND:-1}
ANTI_PORTSCAN=${ANTI_PORTSCAN:-1}
EOF
    chmod 644 "$FW_CONF"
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

install_service_unit() {
    cat > "$FW_SERVICE" <<EOF
[Unit]
Description=ClamAV EDR CIS Endpoint Firewall (nftables)
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/env bash -c 'nft -f $FW_NFT'
ExecStop=/usr/bin/env bash -c 'nft delete table inet $NFT_TABLE 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$FW_UNIT" >/dev/null 2>&1 || true
}

rebuild_and_apply() {
    require_nft
    ensure_config
    load_config

    local in_tcp in_udp out_tcp out_udp ips
    in_tcp="$(grep -vE '^[[:space:]]*(#|$)' "$IN_TCP_FILE" 2>/dev/null | sort -nu | paste -sd, - || true)"
    in_udp="$(grep -vE '^[[:space:]]*(#|$)' "$IN_UDP_FILE" 2>/dev/null | sort -nu | paste -sd, - || true)"
    out_tcp="$(grep -vE '^[[:space:]]*(#|$)' "$OUT_TCP_FILE" 2>/dev/null | sort -nu | paste -sd, - || true)"
    out_udp="$(grep -vE '^[[:space:]]*(#|$)' "$OUT_UDP_FILE" 2>/dev/null | sort -nu | paste -sd, - || true)"
    ips="$(grep -vE '^[[:space:]]*(#|$)' "$BLOCKED_IPS_FILE" 2>/dev/null | sort -u | paste -sd, - || true)"

    cat > "$FW_NFT" <<EOF
table inet $NFT_TABLE
delete table inet $NFT_TABLE
table inet $NFT_TABLE {
    chain input_fw {
        type filter hook input priority -5; policy accept;
        iifname "lo" accept comment "allow loopback"
EOF

    if [[ "${ANTI_PORTSCAN}" == "1" ]]; then
        cat >> "$FW_NFT" <<'EOF'
        tcp flags & (fin|syn|rst|ack) == 0 counter drop comment "anti-portscan null scan"
        tcp flags & (fin|psh|urg) == (fin|psh|urg) counter drop comment "anti-portscan xmas scan"
        tcp flags & (syn|fin) == (syn|fin) counter drop comment "anti-portscan syn-fin"
        tcp flags & (syn|rst) == (syn|rst) counter drop comment "anti-portscan syn-rst"
EOF
    fi

    cat >> "$FW_NFT" <<'EOF'
        ct state established,related accept comment "allow established/related"
EOF

    if [[ -n "$ips" ]]; then
        cat >> "$FW_NFT" <<EOF
        ip saddr { $ips } counter drop comment "custom blocked inbound IPs"
EOF
    fi

    if [[ "${BLOCK_ICMP}" == "1" ]]; then
        cat >> "$FW_NFT" <<'EOF'
        icmp type echo-request counter drop comment "CIS block incoming ICMP ping"
        icmpv6 type echo-request counter drop comment "CIS block incoming ICMPv6 ping"
EOF
    fi

    if [[ "${BLOCK_SSH}" == "1" ]]; then
        cat >> "$FW_NFT" <<'EOF'
        tcp dport 22 counter drop comment "CIS block incoming SSH"
EOF
    fi

    if [[ -n "$in_tcp" ]]; then
        cat >> "$FW_NFT" <<EOF
        tcp dport { $in_tcp } counter drop comment "custom blocked inbound TCP ports"
EOF
    fi

    if [[ -n "$in_udp" ]]; then
        cat >> "$FW_NFT" <<EOF
        udp dport { $in_udp } counter drop comment "custom blocked inbound UDP ports"
EOF
    fi

    if [[ "${DEFAULT_DENY_INBOUND}" == "1" ]]; then
        cat >> "$FW_NFT" <<'EOF'
        ct state invalid counter drop comment "drop invalid state"
        udp dport { 68, 546 } accept comment "allow DHCP client replies"
        icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment "allow IPv6 neighbor discovery"
        counter drop comment "CIS default-deny unsolicited inbound"
EOF
    fi

    cat >> "$FW_NFT" <<'EOF'
    }

    chain output_fw {
        type filter hook output priority -5; policy accept;
        oifname "lo" accept comment "allow loopback"
EOF

    if [[ -n "$ips" ]]; then
        cat >> "$FW_NFT" <<EOF
        ip daddr { $ips } counter drop comment "custom blocked outbound IPs"
EOF
    fi
    if [[ -n "$out_tcp" ]]; then
        cat >> "$FW_NFT" <<EOF
        tcp dport { $out_tcp } counter drop comment "custom blocked outbound TCP ports"
EOF
    fi
    if [[ -n "$out_udp" ]]; then
        cat >> "$FW_NFT" <<EOF
        udp dport { $out_udp } counter drop comment "custom blocked outbound UDP ports"
EOF
    fi

    cat >> "$FW_NFT" <<'EOF'
    }
}
EOF

    install_service_unit
    systemctl restart "$FW_UNIT"
    echo "Applied CIS Endpoint Firewall ('inet $NFT_TABLE')."
}

is_enabled() {
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        command -v nft >/dev/null 2>&1 && nft list table inet "$NFT_TABLE" >/dev/null 2>&1
    else
        systemctl is-active --quiet clam-firewall.service 2>/dev/null
    fi
}

bool_label() {
    if [[ "$1" == "1" ]]; then echo "on"; else echo "off"; fi
}

cmd_status() {
    load_config
    local state="DISABLED"
    if is_enabled; then
        state="ENABLED"
    fi
    echo "FIREWALL_STATE=$state"
    echo "BLOCK_ICMP=$(bool_label "$BLOCK_ICMP")"
    echo "BLOCK_SSH=$(bool_label "$BLOCK_SSH")"
    echo "DEFAULT_DENY_INBOUND=$(bool_label "$DEFAULT_DENY_INBOUND")"
    echo "ANTI_PORTSCAN=$(bool_label "$ANTI_PORTSCAN")"
    echo "IN_TCP_PORTS=$(join_file_csv "$IN_TCP_FILE")"
    echo "IN_UDP_PORTS=$(join_file_csv "$IN_UDP_FILE")"
    echo "OUT_TCP_PORTS=$(join_file_csv "$OUT_TCP_FILE")"
    echo "OUT_UDP_PORTS=$(join_file_csv "$OUT_UDP_FILE")"
    echo "BLOCKED_IPS=$(join_file_csv "$BLOCKED_IPS_FILE")"
}

usage() {
    cat <<EOF
Usage: clam-firewall <command> [args]

Commands:
  status                                  Show Endpoint Firewall state and rules
  enable                                  Enable Endpoint Firewall (CIS defaults + persistence)
  disable                                 Disable Endpoint Firewall & remove nftables table
  toggle <icmp|ssh|default-deny|anti-portscan> <on|off>
                                          Toggle CIS firewall policy rule
  block-port <in|out> <tcp|udp> <port>    Block inbound or outbound TCP/UDP port
  unblock-port <in|out> <tcp|udp> <port>  Unblock inbound or outbound TCP/UDP port
  block-ip <ipv4[/cidr]>                  Block inbound & outbound IPv4/CIDR
  unblock-ip <ipv4[/cidr]>                Unblock IPv4/CIDR
EOF
}

port_file_for() {
    local dir="${1,,}" proto="${2,,}"
    case "${dir}_${proto}" in
        in_tcp) echo "$IN_TCP_FILE" ;;
        in_udp) echo "$IN_UDP_FILE" ;;
        out_tcp) echo "$OUT_TCP_FILE" ;;
        out_udp) echo "$OUT_UDP_FILE" ;;
        *)
            echo "Error: direction must be in|out and protocol tcp|udp" >&2
            exit 1
            ;;
    esac
}

main() {
    local subcmd="${1:-status}"
    shift || true
    case "$subcmd" in
        status) cmd_status ;;
        enable)
            require_root
            rebuild_and_apply
            ;;
        disable)
            require_root
            require_nft
            systemctl stop clam-firewall.service >/dev/null 2>&1 || true
            systemctl disable clam-firewall.service >/dev/null 2>&1 || true
            if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
                nft delete table inet "$NFT_TABLE"
            fi
            echo "Endpoint Firewall disabled."
            ;;
        toggle)
            require_root
            ensure_config
            load_config
            local key="${1:-}" val="${2:-}" bit=""
            case "$val" in
                on|1|true|yes) bit="1" ;;
                off|0|false|no) bit="0" ;;
                *) echo "Error: value must be on or off" >&2; exit 1 ;;
            esac
            case "$key" in
                icmp) BLOCK_ICMP="$bit" ;;
                ssh) BLOCK_SSH="$bit" ;;
                default-deny) DEFAULT_DENY_INBOUND="$bit" ;;
                anti-portscan) ANTI_PORTSCAN="$bit" ;;
                *) echo "Error: unknown toggle '$key'" >&2; exit 1 ;;
            esac
            save_config
            if is_enabled; then
                rebuild_and_apply
            else
                echo "Updated $key=$val (enable firewall to apply)."
            fi
            ;;
        block-port)
            require_root
            ensure_config
            local dir="${1:-}" proto="${2:-}" port target_file
            port="$(validate_port "${3:-}")"
            target_file="$(port_file_for "$dir" "$proto")"
            if ! grep -qxF "$port" "$target_file" 2>/dev/null; then
                echo "$port" >> "$target_file"
            fi
            rebuild_and_apply
            ;;
        unblock-port)
            require_root
            ensure_config
            local dir="${1:-}" proto="${2:-}" port target_file
            port="$(validate_port "${3:-}")"
            target_file="$(port_file_for "$dir" "$proto")"
            grep -vxF "$port" "$target_file" > "${target_file}.tmp" || true
            mv "${target_file}.tmp" "$target_file"
            if is_enabled; then
                rebuild_and_apply
            fi
            echo "Unblocked $dir $proto port: $port"
            ;;
        block-ip)
            require_root
            ensure_config
            local ip
            ip="$(validate_ip_cidr "${1:-}")"
            if ! grep -qxF "$ip" "$BLOCKED_IPS_FILE" 2>/dev/null; then
                echo "$ip" >> "$BLOCKED_IPS_FILE"
            fi
            rebuild_and_apply
            ;;
        unblock-ip)
            require_root
            ensure_config
            local ip
            ip="$(validate_ip_cidr "${1:-}")"
            grep -vxF "$ip" "$BLOCKED_IPS_FILE" > "${BLOCKED_IPS_FILE}.tmp" || true
            mv "${BLOCKED_IPS_FILE}.tmp" "$BLOCKED_IPS_FILE"
            if is_enabled; then
                rebuild_and_apply
            fi
            echo "Unblocked IP: $ip"
            ;;
        -h|--help|help) usage ;;
        *) echo "Unknown command: $subcmd" >&2; usage >&2; exit 1 ;;
    esac
}

main "$@"
