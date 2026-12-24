#!/usr/bin/env bash
# ==============================================================================
# clam-webfilter — DNS & /etc/hosts Malicious/Phishing Web Filter for Linux ClamAV EDR
# Threat feeds: abuse.ch URLhaus (CC0) & Phishing Army (MPL-2.0)
# ==============================================================================
set -euo pipefail

CONF_DIR="/etc/clamav-edr"
DATA_DIR="/var/lib/clamav-edr"
BLACKLIST_FILE="$CONF_DIR/webfilter-blacklist.txt"
WHITELIST_FILE="$CONF_DIR/webfilter-whitelist.txt"
FEED_CACHE="$DATA_DIR/webfilter-domains.txt"
META_FILE="$DATA_DIR/webfilter.meta"
HOSTS_FILE="/etc/hosts"
BEGIN_MARKER="# >>> CLAMAV-EDR-WEBFILTER BEGIN >>>"
END_MARKER="# <<< CLAMAV-EDR-WEBFILTER END <<<"

URLHAUS_HOSTFILE="https://urlhaus.abuse.ch/downloads/hostfile/"
PHISHING_ARMY="https://phishing.army/download/phishing_army_blocklist.txt"

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        echo "Error: root privileges required. Run with sudo or pkexec." >&2
        exit 1
    fi
}

ensure_dirs() {
    mkdir -p "$CONF_DIR" "$DATA_DIR"
    touch "$BLACKLIST_FILE" "$WHITELIST_FILE"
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

fetch_feeds() {
    ensure_dirs
    local tmp_raw tmp_clean downloader=""
    tmp_raw="$(mktemp)"
    tmp_clean="$(mktemp)"
    trap 'rm -f "$tmp_raw" "$tmp_clean"' RETURN

    if command -v curl >/dev/null 2>&1; then
        downloader="curl"
    elif command -v wget >/dev/null 2>&1; then
        downloader="wget"
    else
        echo "Error: neither curl nor wget is available to fetch threat feeds." >&2
        return 1
    fi

    echo "Fetching URLhaus hostfile..."
    if [[ "$downloader" == "curl" ]]; then
        curl -fsSL --max-time 30 "$URLHAUS_HOSTFILE" >> "$tmp_raw" || echo "Warning: URLhaus feed fetch failed." >&2
        echo "Fetching Phishing Army blocklist..."
        curl -fsSL --max-time 30 "$PHISHING_ARMY" >> "$tmp_raw" || echo "Warning: Phishing Army feed fetch failed." >&2
    else
        wget -qO- --timeout=30 "$URLHAUS_HOSTFILE" >> "$tmp_raw" || echo "Warning: URLhaus feed fetch failed." >&2
        echo "Fetching Phishing Army blocklist..."
        wget -qO- --timeout=30 "$PHISHING_ARMY" >> "$tmp_raw" || echo "Warning: Phishing Army feed fetch failed." >&2
    fi

    # Normalize lines from hostfile ("0.0.0.0 domain" / "127.0.0.1 domain") or plain domain lists
    awk '
        {
            sub(/\r$/, "");
            sub(/#.*/, "");
            gsub(/^[ \t]+|[ \t]+$/, "");
            if ($0 == "") next;
            if ($1 == "0.0.0.0" || $1 == "127.0.0.1") {
                if (NF >= 2) print tolower($2);
            } else if (NF == 1) {
                print tolower($1);
            }
        }
    ' "$tmp_raw" | grep -E '^[a-z0-9.-]+\.[a-z]{2,}$' | grep -vE '^(localhost|localhost\.localdomain|local|ip6-localhost|ip6-loopback)$' | sort -u > "$tmp_clean"

    mv "$tmp_clean" "$FEED_CACHE"
    chmod 644 "$FEED_CACHE"
    date '+%Y-%m-%d %H:%M:%S' > "$META_FILE"
    chmod 644 "$META_FILE"
    local count
    count="$(wc -l < "$FEED_CACHE" 2>/dev/null || echo 0)"
    echo "Updated feed cache: $count unique malicious/phishing domains."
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
    } | sort -u > "$tmp_combined"

    if [[ -s "$WHITELIST_FILE" ]]; then
        local tmp_wl
        tmp_wl="$(mktemp)"
        grep -vE '^[[:space:]]*(#|$)' "$WHITELIST_FILE" | tr '[:upper:]' '[:lower:]' | sort -u > "$tmp_wl" || true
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
        echo "# Managed by clam-webfilter (Linux ClamAV EDR Ultimate Edition)"
        awk '{ print "0.0.0.0 " $0 }' "$tmp_combined"
        echo "$END_MARKER"
    } >> "$tmp_hosts"

    cat "$tmp_hosts" > "$HOSTS_FILE"
    chmod 644 "$HOSTS_FILE"
    local total
    total="$(wc -l < "$tmp_combined")"
    rm -f "$tmp_combined" "$tmp_hosts"
    flush_dns_cache
    echo "Web Filter enabled: blocking $total domains in $HOSTS_FILE."
}

is_enabled() {
    [[ -f "$HOSTS_FILE" ]] && grep -qF "$BEGIN_MARKER" "$HOSTS_FILE"
}

cmd_status() {
    local state="DISABLED" blocked=0 custom_bl=0 custom_wl=0 last_updated="never"
    if is_enabled; then
        state="ENABLED"
        blocked="$(awk -v b="$BEGIN_MARKER" -v e="$END_MARKER" '
            $0 == b { inside=1; next }
            $0 == e { inside=0; next }
            inside && /^0\.0\.0\.0 / { c++ }
            END { print c+0 }
        ' "$HOSTS_FILE")"
    fi
    if [[ -f "$BLACKLIST_FILE" ]]; then
        custom_bl="$(grep -vcE '^[[:space:]]*(#|$)' "$BLACKLIST_FILE" 2>/dev/null || echo 0)"
    fi
    if [[ -f "$WHITELIST_FILE" ]]; then
        custom_wl="$(grep -vcE '^[[:space:]]*(#|$)' "$WHITELIST_FILE" 2>/dev/null || echo 0)"
    fi
    if [[ -f "$META_FILE" ]]; then
        last_updated="$(cat "$META_FILE" 2>/dev/null || echo never)"
    fi

    echo "STATE=$state"
    echo "BLOCKED_DOMAINS=$blocked"
    echo "CUSTOM_BLACKLIST=$custom_bl"
    echo "CUSTOM_WHITELIST=$custom_wl"
    echo "LAST_UPDATED=$last_updated"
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
  status            Show Web Filter status and counts
  list-custom       List custom blacklisted and whitelisted domains
  enable            Enable Web Filter (/etc/hosts sinkhole)
  disable           Disable Web Filter and clean /etc/hosts block
  update            Download latest URLhaus & Phishing Army feeds and reload
  block <domain>    Add domain to custom blacklist (and remove from whitelist)
  unblock <domain>  Remove domain from custom blacklist
  allow <domain>    Add domain to custom whitelist (and remove from blacklist)
EOF
}

main() {
    local subcmd="${1:-status}"
    shift || true
    case "$subcmd" in
        status)
            cmd_status
            ;;
        list-custom)
            cmd_list_custom
            ;;
        enable)
            require_root
            apply_hosts_block
            ;;
        disable)
            require_root
            strip_hosts_block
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
