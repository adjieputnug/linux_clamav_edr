#!/usr/bin/env bash
# ==============================================================================
# clam-webfilter — CIS Controls v8 DNS & /etc/hosts Web Filter for Linux ClamAV EDR
# Feeds: abuse.ch URLhaus, Phishing Army, ThreatFox C2, CoinBlockerLists, StevenBlack
# ==============================================================================
set -euo pipefail

CONF_DIR="/etc/clamav-edr"
DATA_DIR="/var/lib/clamav-edr"
CAT_CONF="$CONF_DIR/webfilter-categories.conf"
BLACKLIST_FILE="$CONF_DIR/webfilter-blacklist.txt"
WHITELIST_FILE="$CONF_DIR/webfilter-whitelist.txt"
FEED_CACHE="$DATA_DIR/webfilter-domains.txt"
META_FILE="$DATA_DIR/webfilter.meta"
INTEL_SERVICE="/etc/systemd/system/clam-intel-update.service"
INTEL_TIMER="/etc/systemd/system/clam-intel-update.timer"
BLOCKPAGE_UNIT="clam-blockpage.service"
BLOCKPAGE_SERVICE="/etc/systemd/system/$BLOCKPAGE_UNIT"
SINKHOLE_IP="127.0.0.2"
HOSTS_FILE="/etc/hosts"
BEGIN_MARKER="# >>> CLAMAV-EDR-WEBFILTER BEGIN >>>"
END_MARKER="# <<< CLAMAV-EDR-WEBFILTER END <<<"

URLHAUS_HOSTFILE="https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt"
PHISHING_FILTER="https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt"
PHISHING_ARMY="https://phishing.army/download/phishing_army_blocklist.txt"
C2_MALWARE_HOSTS="https://v.firebog.net/hosts/RPiList-Malware.txt"
NOCOIN_HOSTS="https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt"
STEVENBLACK_ADS="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
STEVENBLACK_ADULT="https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-porn/hosts"

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        echo "Error: root privileges required. Run with sudo or pkexec." >&2
        exit 1
    fi
}

ensure_dirs() {
    mkdir -p "$CONF_DIR" "$DATA_DIR"
    touch "$BLACKLIST_FILE" "$WHITELIST_FILE"
    if [[ ! -f "$CAT_CONF" ]]; then
        cat > "$CAT_CONF" <<'EOF'
malware_phishing=1
c2_botnet=1
cryptomining=1
ads_trackers=0
adult_gambling=0
EOF
        chmod 644 "$CAT_CONF"
    fi
}

load_categories() {
    malware_phishing=1
    c2_botnet=1
    cryptomining=1
    ads_trackers=0
    adult_gambling=0
    if [[ -f "$CAT_CONF" ]]; then
        # shellcheck disable=SC1090
        source "$CAT_CONF"
    fi
}

save_categories() {
    mkdir -p "$CONF_DIR"
    cat > "$CAT_CONF" <<EOF
malware_phishing=${malware_phishing:-1}
c2_botnet=${c2_botnet:-1}
cryptomining=${cryptomining:-1}
ads_trackers=${ads_trackers:-0}
adult_gambling=${adult_gambling:-0}
EOF
    chmod 644 "$CAT_CONF"
}

validate_domain() {
    local d="${1,,}"
    d="${d#http://}"
    d="${d#https://}"
    d="${d%%/*}"
    d="${d%%:*}"
    if [[ ! "$d" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]; then
        echo "Error: invalid domain '$1'" >&2
        exit 1
    fi
    printf '%s\n' "$d"
}

flush_dns_cache() {
    if command -v resolvectl >/dev/null 2>&1; then
        resolvectl flush-caches >/dev/null 2>&1 || true
    fi
    if command -v systemd-resolve >/dev/null 2>&1; then
        systemd-resolve --flush-caches >/dev/null 2>&1 || true
    fi
    if command -v nscd >/dev/null 2>&1; then
        nscd -i hosts >/dev/null 2>&1 || true
    fi
}

strip_hosts_block() {
    if [[ -f "$HOSTS_FILE" ]] && grep -qF "$BEGIN_MARKER" "$HOSTS_FILE"; then
        local tmp
        tmp="$(mktemp)"
        awk -v b="$BEGIN_MARKER" -v e="$END_MARKER" '
            $0 == b { skip=1; next }
            $0 == e { skip=0; next }
            !skip { print }
        ' "$HOSTS_FILE" > "$tmp"
        cat "$tmp" > "$HOSTS_FILE"
        rm -f "$tmp"
    fi
}

download_url_into() {
    local label="$1" url="$2" out="$3"
    echo "Fetching $label..."
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --max-time 45 "$url" >> "$out" || echo "Warning: $label feed fetch failed." >&2
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- --timeout=45 "$url" >> "$out" || echo "Warning: $label feed fetch failed." >&2
    else
        echo "Error: neither curl nor wget is available." >&2
        return 1
    fi
}

normalize_feed_file() {
    local raw_in="$1" clean_out="$2"
    if [[ ! -s "$raw_in" ]]; then
        : > "$clean_out"
        chmod 644 "$clean_out"
        return 0
    fi
    awk '
        {
            sub(/\r$/, "");
            sub(/#.*/, "");
            gsub(/^[ \t]+|[ \t]+$/, "");
            if ($0 == "") next;
            if ($1 == "0.0.0.0" || $1 == "127.0.0.1" || $1 == "127.0.0.2") {
                if (NF >= 2) print tolower($2);
            } else if (NF == 1) {
                print tolower($1);
            }
        }
    ' "$raw_in" | grep -E '^[a-z0-9.-]+\.[a-z]{2,}$' | grep -vE '^(localhost|localhost\.localdomain|local|ip6-localhost|ip6-loopback)$' | LC_ALL=C sort -u > "$clean_out"
    chmod 644 "$clean_out"
}

fetch_category_into() {
    local enabled="$1" cat_key="$2"
    shift 2
    local out_file="$DATA_DIR/cat-${cat_key}.txt"
    if [[ "$enabled" != "1" ]]; then
        : > "$out_file"
        chmod 644 "$out_file"
        return 0
    fi

    local tmp_raw
    tmp_raw="$(mktemp)"
    while (( $# >= 2 )); do
        download_url_into "$1" "$2" "$tmp_raw"
        shift 2
    done
    normalize_feed_file "$tmp_raw" "$out_file"
    rm -f "$tmp_raw"
}

fetch_feeds() {
    ensure_dirs
    load_categories

    fetch_category_into "${malware_phishing}" "malware_phishing" \
        "URLhaus Mirror (Malware)" "$URLHAUS_HOSTFILE" \
        "Phishing Filter" "$PHISHING_FILTER" \
        "Phishing Army" "$PHISHING_ARMY"

    fetch_category_into "${c2_botnet}" "c2_botnet" \
        "Firebog RPiList Malware/C2" "$C2_MALWARE_HOSTS"

    fetch_category_into "${cryptomining}" "cryptomining" \
        "NoCoin (Cryptomining)" "$NOCOIN_HOSTS"

    fetch_category_into "${ads_trackers}" "ads_trackers" \
        "StevenBlack Unified (Ads & Trackers)" "$STEVENBLACK_ADS"

    fetch_category_into "${adult_gambling}" "adult_gambling" \
        "StevenBlack (Gambling & Adult)" "$STEVENBLACK_ADULT"

    LC_ALL=C sort -u "$DATA_DIR"/cat-*.txt > "$FEED_CACHE"
    chmod 644 "$FEED_CACHE"
    date '+%Y-%m-%d %H:%M:%S' > "$META_FILE"
    chmod 644 "$META_FILE"
    local count
    count="$(wc -l < "$FEED_CACHE" 2>/dev/null || echo 0)"
    echo "Updated feed cache: $count unique domains across enabled categories."
}

ensure_blockpage_service() {
    local ui_bin=""
    if [[ -x /usr/local/bin/clamav-edr-ui ]]; then
        ui_bin="/usr/local/bin/clamav-edr-ui"
    elif command -v clamav-edr-ui >/dev/null 2>&1; then
        ui_bin="$(command -v clamav-edr-ui)"
    fi
    [[ -n "$ui_bin" ]] || return 0

    cat > "$BLOCKPAGE_SERVICE" <<EOF
[Unit]
Description=Linux ClamAV EDR Local Web Filter Block Page Server (127.0.0.2:80)
After=network.target

[Service]
Type=simple
ExecStart=$ui_bin --blockpage
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now "$BLOCKPAGE_UNIT" >/dev/null 2>&1 || true
}

apply_hosts_block() {
    ensure_dirs
    if [[ ! -s "$FEED_CACHE" ]]; then
        fetch_feeds || touch "$FEED_CACHE"
    fi

    local tmp_combined tmp_hosts
    tmp_combined="$(mktemp)"
    tmp_hosts="$(mktemp)"

    {
        [[ -f "$FEED_CACHE" ]] && cat "$FEED_CACHE"
        [[ -f "$BLACKLIST_FILE" ]] && grep -vE '^[[:space:]]*(#|$)' "$BLACKLIST_FILE" | tr '[:upper:]' '[:lower:]' || true
    } | LC_ALL=C sort -u > "$tmp_combined"

    if [[ -s "$WHITELIST_FILE" ]]; then
        local tmp_wl
        tmp_wl="$(mktemp)"
        grep -vE '^[[:space:]]*(#|$)' "$WHITELIST_FILE" | tr '[:upper:]' '[:lower:]' | LC_ALL=C sort -u > "$tmp_wl" || true
        if [[ -s "$tmp_wl" ]]; then
            grep -vxFf "$tmp_wl" "$tmp_combined" > "${tmp_combined}.filtered" || true
            mv "${tmp_combined}.filtered" "$tmp_combined"
        fi
        rm -f "$tmp_wl"
    fi

    strip_hosts_block
    cp "$HOSTS_FILE" "$tmp_hosts"
    {
        echo "$BEGIN_MARKER"
        echo "# Managed by clam-webfilter (Linux ClamAV EDR)"
        awk -v ip="$SINKHOLE_IP" '{ print ip " " $0 }' "$tmp_combined"
        echo "$END_MARKER"
    } >> "$tmp_hosts"

    cat "$tmp_hosts" > "$HOSTS_FILE"
    chmod 644 "$HOSTS_FILE"
    local total
    total="$(wc -l < "$tmp_combined")"
    rm -f "$tmp_combined" "$tmp_hosts"
    ensure_blockpage_service
    flush_dns_cache
    echo "Web Filter enabled: blocking $total domains via $SINKHOLE_IP in $HOSTS_FILE."
}

is_enabled() {
    [[ -f "$HOSTS_FILE" ]] && grep -qF "$BEGIN_MARKER" "$HOSTS_FILE"
}

install_autoupdate_timer() {
    local wf_bin="/usr/local/bin/clam-webfilter"
    local ids_bin="/usr/local/bin/clam-ids"
    cat > "$INTEL_SERVICE" <<EOF
[Unit]
Description=Linux ClamAV EDR Daily Threat Intel & C2 Signature Updater
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/env bash -c 'if [ -x $wf_bin ] && ($wf_bin status | grep -q "STATE=ENABLED"); then $wf_bin update; fi; if [ -x $ids_bin ]; then $ids_bin update-intel; fi'
EOF

    cat > "$INTEL_TIMER" <<'EOF'
[Unit]
Description=Daily Threat Intel Auto-Update Timer for Linux ClamAV EDR

[Timer]
OnCalendar=daily
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now clam-intel-update.timer
    echo "Enabled daily Threat Intel auto-update timer (clam-intel-update.timer)."
}

disable_autoupdate_timer() {
    systemctl disable --now clam-intel-update.timer 2>/dev/null || true
    echo "Disabled daily Threat Intel auto-update timer."
}

bit_state() {
    if [[ "$1" == "1" ]]; then echo "on"; else echo "off"; fi
}

cmd_status() {
    load_categories
    local state="DISABLED" blocked=0 custom_bl=0 custom_wl=0 last_updated="never" auto_up="inactive"
    if is_enabled; then
        state="ENABLED"
        blocked="$(awk -v b="$BEGIN_MARKER" -v e="$END_MARKER" '
            $0 == b { inside=1; next }
            $0 == e { inside=0; next }
            inside && /^(0\.0\.0\.0|127\.0\.0\.2) / { c++ }
            END { print c+0 }
        ' "$HOSTS_FILE")"
    fi
    if [[ -f "$BLACKLIST_FILE" ]]; then
        custom_bl="$(grep -vcE '^[[:space:]]*(#|$)' "$BLACKLIST_FILE" 2>/dev/null || true)"
    fi
    if [[ -f "$WHITELIST_FILE" ]]; then
        custom_wl="$(grep -vcE '^[[:space:]]*(#|$)' "$WHITELIST_FILE" 2>/dev/null || true)"
    fi
    if [[ -f "$META_FILE" ]]; then
        last_updated="$(cat "$META_FILE" 2>/dev/null || echo never)"
    fi
    if systemctl is-active --quiet clam-intel-update.timer 2>/dev/null; then
        auto_up="active"
    fi

    echo "STATE=$state"
    echo "BLOCKED_DOMAINS=$blocked"
    echo "CUSTOM_BLACKLIST=$custom_bl"
    echo "CUSTOM_WHITELIST=$custom_wl"
    echo "LAST_UPDATED=$last_updated"
    echo "CATEGORIES=malware_phishing:$(bit_state "$malware_phishing"),c2_botnet:$(bit_state "$c2_botnet"),cryptomining:$(bit_state "$cryptomining"),ads_trackers:$(bit_state "$ads_trackers"),adult_gambling:$(bit_state "$adult_gambling")"
    echo "AUTO_UPDATE=$auto_up"
}

cmd_list_custom() {
    echo "=== BLACKLIST ==="
    if [[ -f "$BLACKLIST_FILE" ]]; then
        grep -vE '^[[:space:]]*(#|$)' "$BLACKLIST_FILE" || true
    fi
    echo "=== WHITELIST ==="
    if [[ -f "$WHITELIST_FILE" ]]; then
        grep -vE '^[[:space:]]*(#|$)' "$WHITELIST_FILE" || true
    fi
}

usage() {
    cat <<EOF
Usage: clam-webfilter <command> [args]

Commands:
  status                        Show Web Filter status, CIS categories, and timer state
  list-custom                   List custom blacklisted and whitelisted domains
  enable                        Enable Web Filter (/etc/hosts sinkhole)
  disable                       Disable Web Filter and clean /etc/hosts block
  update                        Download latest enabled CIS threat feeds and reload
  set-category <cat> <on|off>   Toggle category (malware_phishing|c2_botnet|cryptomining|ads_trackers|adult_gambling)
  enable-autoupdate             Install & enable daily Threat Intel systemd timer
  disable-autoupdate            Disable daily Threat Intel systemd timer
  block <domain>                Add domain to custom blacklist
  unblock <domain>              Remove domain from custom blacklist
  allow <domain>                Add domain to custom whitelist
EOF
}

main() {
    local subcmd="${1:-status}"
    shift || true
    case "$subcmd" in
        status) cmd_status ;;
        list-custom) cmd_list_custom ;;
        enable)
            require_root
            apply_hosts_block
            ;;
        disable)
            require_root
            strip_hosts_block
            systemctl disable --now "$BLOCKPAGE_UNIT" >/dev/null 2>&1 || true
            flush_dns_cache
            echo "Web Filter disabled."
            ;;
        update)
            require_root
            fetch_feeds
            if is_enabled; then
                apply_hosts_block
            fi
            ;;
        set-category)
            require_root
            ensure_dirs
            load_categories
            local cat_name="${1:-}" val="${2:-}" bit=""
            case "$val" in
                on|1|true) bit="1" ;;
                off|0|false) bit="0" ;;
                *) echo "Error: state must be on or off" >&2; exit 1 ;;
            esac
            case "$cat_name" in
                malware_phishing) malware_phishing="$bit" ;;
                c2_botnet) c2_botnet="$bit" ;;
                cryptomining) cryptomining="$bit" ;;
                ads_trackers) ads_trackers="$bit" ;;
                adult_gambling) adult_gambling="$bit" ;;
                *) echo "Error: unknown category '$cat_name'" >&2; exit 1 ;;
            esac
            save_categories
            fetch_feeds
            if is_enabled; then
                apply_hosts_block
            fi
            ;;
        enable-autoupdate)
            require_root
            install_autoupdate_timer
            ;;
        disable-autoupdate)
            require_root
            disable_autoupdate_timer
            ;;
        block)
            require_root
            ensure_dirs
            local dom
            dom="$(validate_domain "${1:-}")"
            if [[ -f "$WHITELIST_FILE" ]]; then
                grep -vxF "$dom" "$WHITELIST_FILE" > "${WHITELIST_FILE}.tmp" || true
                mv "${WHITELIST_FILE}.tmp" "$WHITELIST_FILE"
            fi
            if ! grep -qxF "$dom" "$BLACKLIST_FILE" 2>/dev/null; then
                echo "$dom" >> "$BLACKLIST_FILE"
            fi
            is_enabled && apply_hosts_block
            echo "Blacklisted domain: $dom"
            ;;
        unblock)
            require_root
            ensure_dirs
            local dom
            dom="$(validate_domain "${1:-}")"
            if [[ -f "$BLACKLIST_FILE" ]]; then
                grep -vxF "$dom" "$BLACKLIST_FILE" > "${BLACKLIST_FILE}.tmp" || true
                mv "${BLACKLIST_FILE}.tmp" "$BLACKLIST_FILE"
            fi
            is_enabled && apply_hosts_block
            echo "Removed domain from blacklist: $dom"
            ;;
        allow)
            require_root
            ensure_dirs
            local dom
            dom="$(validate_domain "${1:-}")"
            if [[ -f "$BLACKLIST_FILE" ]]; then
                grep -vxF "$dom" "$BLACKLIST_FILE" > "${BLACKLIST_FILE}.tmp" || true
                mv "${BLACKLIST_FILE}.tmp" "$BLACKLIST_FILE"
            fi
            if ! grep -qxF "$dom" "$WHITELIST_FILE" 2>/dev/null; then
                echo "$dom" >> "$WHITELIST_FILE"
            fi
            is_enabled && apply_hosts_block
            echo "Whitelisted domain: $dom"
            ;;
        -h|--help|help) usage ;;
        *) echo "Unknown command: $subcmd" >&2; usage >&2; exit 1 ;;
    esac
}

main "$@"
