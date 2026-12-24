#!/usr/bin/env bash
# ==============================================================================
# clam-ids — Suricata Network IDS, Hybrid TLS/JA3 Botnet Inspection, C2 Blocklist
#            & Active nftables IPS Auto-Ban Controller (+ Cloudflare WARP aware)
# Threat feeds: Emerging Threats Open (BSD), abuse.ch SSLBL & Feodo (CC0), Spamhaus DROP
# ==============================================================================
set -euo pipefail

CONF_DIR="/etc/clamav-edr"
DATA_DIR="/var/lib/clamav-edr"
RULES_DIR="$CONF_DIR/rules"
SSLBL_RULES="$RULES_DIR/sslblacklist.rules"
JA3_RULES="$RULES_DIR/ja3_fingerprints.rules"
C2_IPS_FILE="$DATA_DIR/c2-ips.txt"
META_FILE="$DATA_DIR/ids-intel.meta"
INTEL_SERVICE="/etc/systemd/system/clam-intel-update.service"
INTEL_TIMER="/etc/systemd/system/clam-intel-update.timer"
IPS_NFT="$CONF_DIR/ips.nft"
IPS_WATCHER="/usr/local/bin/clam-ips-watcher.sh"
IPS_SERVICE="/etc/systemd/system/clam-ips-watcher.service"
EVE_LOG="/var/log/suricata/eve.json"
SURICATA_IFACE_ENV="$CONF_DIR/suricata-iface.env"
NFT_TABLE="clamav_edr_ips"
NFT_SET="banned_ips"
C2_SET="c2_blocklist"

SSLBL_URL="https://sslbl.abuse.ch/blacklist/sslblacklist.rules"
JA3_URL="https://sslbl.abuse.ch/blacklist/ja3_fingerprints.rules"
FEODO_URL="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
SPAMHAUS_URL="https://www.spamhaus.org/drop/drop.txt"

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        echo "Error: root privileges required. Run with sudo or pkexec." >&2
        exit 1
    fi
}

warp_connection_state() {
    if ! command -v warp-cli >/dev/null 2>&1; then
        echo "not-installed"
        return
    fi
    local out
    out="$(warp-cli status 2>/dev/null || true)"
    if echo "$out" | grep -qi "Connected"; then
        echo "connected"
    else
        echo "disconnected"
    fi
}

detect_primary_iface() {
    local iface=""
    if ip link show CloudflareWARP >/dev/null 2>&1 && [[ "$(warp_connection_state)" == "connected" ]]; then
        iface="CloudflareWARP"
    elif [[ -f "$SURICATA_IFACE_ENV" ]]; then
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
    mkdir -p "$CONF_DIR" "$DATA_DIR" "$RULES_DIR"
    cat > "$IPS_WATCHER" <<'EOF'
#!/usr/bin/env bash
# Auto-ban external IPs with Suricata alert severity <= 2 into nftables (24h timeout)
set -u

EVE_LOG="/var/log/suricata/eve.json"
NFT_TABLE="clamav_edr_ips"
NFT_SET="banned_ips"
C2_SET="c2_blocklist"

ensure_ips_table() {
    nft list table inet "$NFT_TABLE" >/dev/null 2>&1 && return 0
    nft -f - <<NFT
table inet $NFT_TABLE {
    set $NFT_SET {
        type ipv4_addr
        flags timeout
        timeout 24h
    }
    set $C2_SET {
        type ipv4_addr
        flags interval
        auto-merge
    }
    chain input_ips {
        type filter hook input priority -10; policy accept;
        ip saddr @$NFT_SET counter drop comment "clam-ids auto-ban"
        ip saddr @$C2_SET counter drop comment "clam-ids C2/DROP blocklist"
    }
    chain output_ips {
        type filter hook output priority -10; policy accept;
        ip daddr @$NFT_SET counter drop comment "clam-ids auto-ban"
        ip daddr @$C2_SET counter drop comment "clam-ids C2/DROP outbound block"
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
Description=ClamAV EDR Active IPS Watcher & C2 Blocklist (Suricata -> nftables)
After=network-online.target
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
    set $C2_SET {
        type ipv4_addr
        flags interval
        auto-merge
    }
    chain input_ips {
        type filter hook input priority -10; policy accept;
        ip saddr @$NFT_SET counter drop comment "clam-ids auto-ban"
        ip saddr @$C2_SET counter drop comment "clam-ids C2/DROP blocklist"
    }
    chain output_ips {
        type filter hook output priority -10; policy accept;
        ip daddr @$NFT_SET counter drop comment "clam-ids auto-ban"
        ip daddr @$C2_SET counter drop comment "clam-ids C2/DROP outbound block"
    }
}
EOF
}

ensure_nft_table_loaded() {
    command -v nft >/dev/null 2>&1 || return 0
    if ! nft list table inet "$NFT_TABLE" >/dev/null 2>&1 || ! nft list set inet "$NFT_TABLE" "$C2_SET" >/dev/null 2>&1; then
        install_ips_watcher_files
        nft delete table inet "$NFT_TABLE" 2>/dev/null || true
        nft -f "$IPS_NFT"
    fi
}

apply_c2_ip_set() {
    command -v nft >/dev/null 2>&1 || return 0
    ensure_nft_table_loaded
    nft flush set inet "$NFT_TABLE" "$C2_SET" 2>/dev/null || true
    [[ -s "$C2_IPS_FILE" ]] || return 0

    local elems tmp_nft
    elems="$(paste -sd, "$C2_IPS_FILE")"
    tmp_nft="$(mktemp)"
    echo "add element inet $NFT_TABLE $C2_SET { $elems }" > "$tmp_nft"
    nft -f "$tmp_nft"
    rm -f "$tmp_nft"
}

sync_suricata_rules() {
    if command -v suricata-update >/dev/null 2>&1; then
        echo "Updating Suricata Emerging Threats Open ruleset..."
        suricata-update || echo "Warning: suricata-update returned non-zero." >&2
    fi

    # Integrate local SSLBL + JA3 rules if Suricata rules directory exists
    local suri_rules_file="/var/lib/suricata/rules/suricata.rules"
    if [[ -d /var/lib/suricata/rules ]]; then
        touch "$suri_rules_file"
        # Append only if SIDs are not already present or maintain a dedicated include copy
        cp -f "$SSLBL_RULES" /var/lib/suricata/rules/clamav-edr-sslbl.rules 2>/dev/null || true
        cp -f "$JA3_RULES" /var/lib/suricata/rules/clamav-edr-ja3.rules 2>/dev/null || true
        if [[ -f /etc/suricata/suricata.yaml ]] && ! grep -q "clamav-edr-sslbl.rules" /etc/suricata/suricata.yaml; then
            if grep -q "suricata.rules" /etc/suricata/suricata.yaml; then
                sed -i 's|suricata\.rules|suricata.rules\n      - clamav-edr-sslbl.rules\n      - clamav-edr-ja3.rules|' /etc/suricata/suricata.yaml || true
            fi
        fi
    fi

    local unit
    unit="$(suricata_unit_name)"
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
        systemctl reload-or-restart "$unit" || true
    fi
}

cmd_update_intel() {
    require_root
    mkdir -p "$CONF_DIR" "$DATA_DIR" "$RULES_DIR"

    if ! command -v curl >/dev/null 2>&1; then
        echo "Error: curl is required for Threat Intel updates." >&2
        exit 1
    fi

    echo "Downloading abuse.ch SSLBL certificate blacklist rules..."
    curl -fsSL --max-time 45 "$SSLBL_URL" -o "${SSLBL_RULES}.tmp" && mv "${SSLBL_RULES}.tmp" "$SSLBL_RULES" || rm -f "${SSLBL_RULES}.tmp"

    echo "Downloading abuse.ch SSLBL JA3 botnet fingerprints..."
    curl -fsSL --max-time 45 "$JA3_URL" -o "${JA3_RULES}.tmp" && mv "${JA3_RULES}.tmp" "$JA3_RULES" || rm -f "${JA3_RULES}.tmp"

    echo "Downloading Feodo Tracker C2 & Spamhaus DROP IP blocklists..."
    local tmp_ips
    tmp_ips="$(mktemp)"
    curl -fsSL --max-time 45 "$FEODO_URL" >> "$tmp_ips" 2>/dev/null || echo "Warning: Feodo Tracker fetch failed." >&2
    curl -fsSL --max-time 45 "$SPAMHAUS_URL" >> "$tmp_ips" 2>/dev/null || echo "Warning: Spamhaus DROP fetch failed." >&2

    awk '
        {
            sub(/\r$/, "");
            sub(/[;#].*/, "");
            gsub(/^[ \t]+|[ \t]+$/, "");
            if ($1 ~ /^([0-9]{1,3}\.){3}[0-9]{1,3}(\/([0-9]|[12][0-9]|3[0-2]))?$/) print $1;
        }
    ' "$tmp_ips" | sort -u > "$C2_IPS_FILE"
    rm -f "$tmp_ips"
    chmod 644 "$C2_IPS_FILE"

    apply_c2_ip_set
    sync_suricata_rules

    if [[ -r /var/lib/suricata/rules/suricata.rules ]]; then
        (grep -c '^alert ' /var/lib/suricata/rules/suricata.rules 2>/dev/null || true) > "$DATA_DIR/suricata-rules.count"
        chmod 644 "$DATA_DIR/suricata-rules.count"
    fi

    date '+%Y-%m-%d %H:%M:%S' > "$META_FILE"
    chmod 644 "$META_FILE"

    local c2_count ssl_count
    c2_count="$(wc -l < "$C2_IPS_FILE" 2>/dev/null || echo 0)"
    ssl_count="$(cat "$SSLBL_RULES" "$JA3_RULES" 2>/dev/null | grep -c '^alert ' || echo 0)"
    echo "Threat Intel updated: $c2_count C2/DROP IPs active in nftables, $ssl_count TLS/JA3 rules loaded."
}

install_autoupdate_timer() {
    local wf_bin="/usr/local/bin/clam-webfilter"
    local ids_bin="/usr/local/bin/clam-ids"
    cat > "$INTEL_SERVICE" <<EOF
[Unit]
Description=Linux ClamAV EDR Daily Threat Intel & Signature Updater
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/env bash -c 'if [ -x $wf_bin ]; then if $wf_bin status | grep -q "STATE=ENABLED"; then $wf_bin update; fi; $wf_bin renew-ca-if-needed; fi; if [ -x $ids_bin ]; then $ids_bin update-intel; fi'
EOF

    cat > "$INTEL_TIMER" <<'EOF'
[Unit]
Description=Daily Threat Intel & IDS Signature Auto-Update Timer for Linux ClamAV EDR

[Timer]
OnCalendar=daily
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now clam-intel-update.timer
    echo "Enabled daily IDS/IPS & Threat Intel auto-update timer (clam-intel-update.timer)."
}

disable_autoupdate_timer() {
    systemctl disable --now clam-intel-update.timer 2>/dev/null || true
    echo "Disabled daily IDS/IPS & Threat Intel auto-update timer."
}

configure_suricata_iface() {
    local iface="$1"
    if [[ -f /etc/sysconfig/suricata ]]; then
        sed -i "s|^OPTIONS=.*|OPTIONS=\"-i $iface --user suricata \"|" /etc/sysconfig/suricata || true
    elif [[ -f /etc/default/suricata ]]; then
        sed -i "s|^IFACE=.*|IFACE=$iface|" /etc/default/suricata || true
    fi
}

cmd_setup() {
    require_root
    local iface
    iface="$(detect_primary_iface)"
    mkdir -p "$CONF_DIR" "$DATA_DIR" "$RULES_DIR"
    echo "SURICATA_IFACE=$iface" > "$SURICATA_IFACE_ENV"

    local ostree_needs_reboot=0
    if ! command -v suricata >/dev/null 2>&1; then
        echo "Installing Suricata..."
        if command -v rpm-ostree >/dev/null 2>&1; then
            echo "Detected rpm-ostree; installing suricata..."
            if ! rpm-ostree install -y --idempotent --apply-live suricata 2>&1; then
                rpm-ostree install -y --idempotent suricata || true
                ostree_needs_reboot=1
            fi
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

    configure_suricata_iface "$iface"
    install_ips_watcher_files
    systemctl daemon-reload
    cmd_update_intel

    if (( ostree_needs_reboot == 1 )) && ! command -v suricata >/dev/null 2>&1; then
        echo "NOTE: Suricata package has been queued in rpm-ostree; reboot to activate Suricata engine (nftables C2 blocklist & IPS watcher are already configured)."
    else
        echo "Suricata + Hybrid TLS/JA3 & IPS Watcher setup complete on interface '$iface'."
    fi
}

cmd_start() {
    require_root
    local iface
    iface="$(detect_primary_iface)"
    mkdir -p "$CONF_DIR"
    echo "SURICATA_IFACE=$iface" > "$SURICATA_IFACE_ENV"
    configure_suricata_iface "$iface"

    install_ips_watcher_files
    ensure_nft_table_loaded
    apply_c2_ip_set
    systemctl daemon-reload
    systemctl enable --now clam-ips-watcher.service || true

    local unit
    unit="$(suricata_unit_name)"
    if command -v suricata >/dev/null 2>&1; then
        systemctl enable --now "$unit" || true
        echo "Started $unit (iface=$iface) and clam-ips-watcher.service."
    else
        echo "Started clam-ips-watcher.service + nftables C2 blocklist (Suricata binary awaiting reboot if newly layered)."
    fi
}

cmd_stop() {
    require_root
    local unit
    unit="$(suricata_unit_name)"
    systemctl stop clam-ips-watcher.service 2>/dev/null || true
    systemctl stop "$unit" 2>/dev/null || true
    echo "Stopped $unit and clam-ips-watcher.service."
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
    local c2_count=0 sslbl_count=0 suri_rules=0 auto_timer="inactive" last_updated="never"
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
    if [[ -f "$C2_IPS_FILE" ]]; then
        c2_count="$(wc -l < "$C2_IPS_FILE" 2>/dev/null || echo 0)"
    fi
    sslbl_count="$(cat "$SSLBL_RULES" "$JA3_RULES" 2>/dev/null | grep -c '^alert ' || echo 0)"
    if [[ -r /var/lib/suricata/rules/suricata.rules ]]; then
        suri_rules="$(grep -c '^alert ' /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo 0)"
    elif [[ -r "$DATA_DIR/suricata-rules.count" ]]; then
        suri_rules="$(cat "$DATA_DIR/suricata-rules.count" 2>/dev/null || echo 0)"
    fi
    if systemctl is-active --quiet clam-intel-update.timer 2>/dev/null; then
        auto_timer="active"
    fi
    if [[ -f "$META_FILE" ]]; then
        last_updated="$(cat "$META_FILE" 2>/dev/null || echo never)"
    fi

    echo "SURICATA_INSTALLED=$suri_installed"
    echo "SURICATA_STATE=$suri_state"
    echo "IPS_WATCHER_STATE=$ips_state"
    echo "PRIMARY_IFACE=$iface"
    echo "WARP_STATUS=$(warp_connection_state)"
    echo "SSL_INSPECT_MODE=Suricata-TLS-JA3-SSLBL"
    echo "C2_IP_COUNT=$c2_count"
    echo "SSLBL_RULES=$sslbl_count"
    echo "SURICATA_RULES=$suri_rules"
    echo "LAST_UPDATED=$last_updated"
    echo "AUTO_UPDATE_TIMER=$auto_timer"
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
  status            Show Suricata IDS, SSL/JA3, C2 blocklist, WARP, & IPS status
  alerts [N]        Show last N alerts from $EVE_LOG (default 50)
  setup             Install Suricata, configure iface, load C2/SSLBL & IPS watcher
  start             Start Suricata IDS & clam-ips-watcher.service (+ nftables C2 set)
  stop              Stop Suricata IDS & clam-ips-watcher.service
  update-intel       Update SSLBL/JA3 rules, Feodo/Spamhaus C2 IPs, and ET Open rules
  update-rules       Alias for update-intel
  enable-autoupdate  Enable daily IDS/IPS & Threat Intel auto-update timer
  disable-autoupdate Disable daily IDS/IPS & Threat Intel auto-update timer
  ban <ipv4>        Ban IPv4 for 24h in nftables '$NFT_SET'
  unban <ipv4>      Remove IPv4 from nftables '$NFT_SET'
  warp-connect      Connect Cloudflare WARP (if installed)
  warp-disconnect   Disconnect Cloudflare WARP (if installed)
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
        update-intel|update-rules) cmd_update_intel ;;
        enable-autoupdate)
            require_root
            install_autoupdate_timer
            ;;
        disable-autoupdate)
            require_root
            disable_autoupdate_timer
            ;;
        ban) cmd_ban "${1:-}" ;;
        unban) cmd_unban "${1:-}" ;;
        warp-connect)
            command -v warp-cli >/dev/null 2>&1 || { echo "warp-cli not installed" >&2; exit 1; }
            warp-cli connect
            ;;
        warp-disconnect)
            command -v warp-cli >/dev/null 2>&1 || { echo "warp-cli not installed" >&2; exit 1; }
            warp-cli disconnect
            ;;
        -h|--help|help) usage ;;
        *) echo "Unknown command: $subcmd" >&2; usage >&2; exit 1 ;;
    esac
}

main "$@"
