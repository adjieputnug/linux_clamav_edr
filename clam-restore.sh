#!/bin/bash
if [ "$EUID" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

GREEN='\033[1;32m'
RED='\033[1;31m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
NC='\033[0m'

# Deteksi user asli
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

RAW_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
USER_HOME=$(realpath "$RAW_HOME")
QUARANTINE_DIR="$USER_HOME/clamav_quarantine"
RESTORE_DIR="$USER_HOME/clamav_restored"

restore_one_file() {
    local selected_file="$1"
    local selected_name
    selected_name=$(basename "$selected_file")

    if [ ! -f "$selected_file" ]; then
        echo -e "${RED}❌ File tidak ditemukan: $selected_name${NC}"
        return 1
    fi

    mkdir -p "$RESTORE_DIR"
    chown "$REAL_USER:$REAL_USER" "$RESTORE_DIR"
    chmod 755 "$RESTORE_DIR"

    local tmp_dir
    tmp_dir=$(mktemp -d "$RESTORE_DIR/.restore_tmp_XXXXXX")

    if [[ "$selected_name" == *.zip ]]; then
        if ! unzip -q -o -P infected "$selected_file" -d "$tmp_dir"; then
            rm -rf "$tmp_dir"
            echo -e "${RED}❌ Gagal mengekstrak file ZIP karantina: $selected_name${NC}"
            return 1
        fi
    else
        cp -a -- "$selected_file" "$tmp_dir/"
    fi

    local restored_paths=()
    while IFS= read -r -d '' extracted_file; do
        local raw_base clean_base dest_path
        raw_base=$(basename "$extracted_file")
        clean_base=$(echo "$raw_base" | sed -E 's/_[0-9]{8}_[0-9]{6}$//')
        if [ -z "$clean_base" ]; then
            clean_base="$raw_base"
        fi

        dest_path="$RESTORE_DIR/$clean_base"
        if [ -e "$dest_path" ]; then
            dest_path="${RESTORE_DIR}/${clean_base}_restored_$(date +%Y%m%d_%H%M%S)"
        fi

        mv -f -- "$extracted_file" "$dest_path"
        chown "$REAL_USER:$REAL_USER" "$dest_path"
        chmod u+rw "$dest_path"
        restored_paths+=("$dest_path")
    done < <(find "$tmp_dir" -maxdepth 1 -type f -print0)

    rm -rf "$tmp_dir"
    rm -f -- "$selected_file"

    for rpath in "${restored_paths[@]}"; do
        echo -e "✅ File berhasil di-restore ke: ${GREEN}$rpath${NC}"
    done
}

# Mode CLI non-interaktif (untuk integrasi GUI)
case "${1:-}" in
    --list)
        if [ ! -d "$QUARANTINE_DIR" ]; then
            exit 0
        fi
        while IFS= read -r -d '' fpath; do
            fname=$(basename "$fpath")
            fsize=$(du -h "$fpath" 2>/dev/null | awk '{print $1}')
            fmtime=$(date -r "$fpath" "+%Y-%m-%d %H:%M:%S" 2>/dev/null || echo "-")
            printf "%s\t%s\t%s\n" "$fname" "$fsize" "$fmtime"
        done < <(find "$QUARANTINE_DIR" -maxdepth 1 -type f ! -name ".*" -print0 | sort -z)
        exit 0
        ;;
    --restore)
        target_name="${2:-}"
        if [ -z "$target_name" ] || [[ "$target_name" == */* ]] || [[ "$target_name" == ".." ]]; then
            echo "❌ Nama file tidak valid." >&2
            exit 1
        fi
        restore_one_file "$QUARANTINE_DIR/$target_name"
        exit $?
        ;;
    --delete)
        target_name="${2:-}"
        if [ -z "$target_name" ] || [[ "$target_name" == */* ]] || [[ "$target_name" == ".." ]]; then
            echo "❌ Nama file tidak valid." >&2
            exit 1
        fi
        if [ ! -f "$QUARANTINE_DIR/$target_name" ]; then
            echo "❌ File tidak ditemukan: $target_name" >&2
            exit 1
        fi
        rm -f -- "$QUARANTINE_DIR/$target_name"
        echo "✅ File karantina dihapus permanen: $target_name"
        exit 0
        ;;
esac

echo "=========================================================="
echo "  Linux ClamAV EDR - Quarantine File Restore              "
echo "=========================================================="

if [ ! -d "$QUARANTINE_DIR" ]; then
    echo -e "${YELLOW}📂 Folder karantina ($QUARANTINE_DIR) belum ada.${NC}"
    exit 0
fi

mapfile -t FILES < <(find "$QUARANTINE_DIR" -maxdepth 1 -type f ! -name ".*" | sort)

if [ "${#FILES[@]}" -eq 0 ]; then
    echo -e "${GREEN}📂 Folder karantina kosong. Tidak ada file untuk di-restore.${NC}"
    echo "=========================================================="
    exit 0
fi

echo "Daftar file di dalam karantina ($QUARANTINE_DIR):"
echo "----------------------------------------------------------"
for i in "${!FILES[@]}"; do
    idx=$((i + 1))
    fpath="${FILES[$i]}"
    fname=$(basename "$fpath")
    fsize=$(du -h "$fpath" 2>/dev/null | awk '{print $1}')
    printf "  ${CYAN}[%d]${NC} %s ${YELLOW}(%s)${NC}\n" "$idx" "$fname" "$fsize"
done
echo "----------------------------------------------------------"
printf "  ${RED}[0]${NC} Batal / Keluar\n"
echo "=========================================================="

while true; do
    read -r -p "Pilih nomor file yang ingin di-restore [0-${#FILES[@]}]: " CHOICE
    if [[ "$CHOICE" =~ ^[0-9]+$ ]] && [ "$CHOICE" -ge 0 ] && [ "$CHOICE" -le "${#FILES[@]}" ]; then
        break
    fi
    echo -e "${RED}❌ Pilihan tidak valid. Masukkan angka antara 0 hingga ${#FILES[@]}.${NC}"
done

if [ "$CHOICE" -eq 0 ]; then
    echo "Proses restore dibatalkan."
    exit 0
fi

restore_one_file "${FILES[$((CHOICE - 1))]}"
echo -e "${YELLOW}⚠️  Catatan: Folder $RESTORE_DIR dikecualikan dari scan real-time.${NC}"
echo -e "${YELLOW}   Jika file dipindahkan ke folder lain, ClamAV akan memindainya kembali.${NC}"
echo "=========================================================="
