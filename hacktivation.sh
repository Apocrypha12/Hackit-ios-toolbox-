#!/bin/bash
# ====================================================================
# iOS Hacktivation Toolkit / tr4mpass
# Complete All-in-One iOS Research & Activation Lock Bypass Suite
# ====================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BINARY="$SCRIPT_DIR/tr4mpass"
HELPERS="$SCRIPT_DIR/start-helpers.sh"

# Colors
RED="\033[1;31m"
GREEN="\033[1;32m"
YELLOW="\033[1;33m"
CYAN="\033[0;36m"
BOLD="\033[1m"
NC="\033[0m"

export TERMINFO=/usr/share/terminfo

# If CLI arguments were passed, forward directly to tr4mpass (allow --help and --version without root)
if [ $# -gt 0 ]; then
    case "$1" in
        --help|-h|--version)
            exec "$BINARY" "$@"
            ;;
    esac
fi

# Root check (required for USB/device access)
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[-] You don't have root privileges. Please run as root: sudo $0${NC}"
    exit 1
fi

# Ensure helper library is available
PKGCONFIG_DEPS=(
    "libimobiledevice-1.0"
    "libirecovery-1.0"
    "libusb-1.0"
    "libplist-2.0"
    "openssl"
    "libcurl"
    "libssh2"
)

if [ -f "$HELPERS" ]; then
    # shellcheck source=start-helpers.sh
    . "$HELPERS"
fi

# Ensure binary is built and ready
ensure_built() {
    if [ ! -x "$BINARY" ]; then
        echo -e "${CYAN}[*] Building tr4mpass core engine...${NC}"
        (cd "$SCRIPT_DIR" && make)
    fi
}

# All other CLI arguments: forward directly to tr4mpass CLI engine
if [ $# -gt 0 ]; then
    ensure_built
    exec "$BINARY" "$@"
fi

# --------------------------------------------------------------------
# Interactive Menu Helpers
# --------------------------------------------------------------------

continue_or_exit() {
    echo ""
    while IFS= read -r -s -t 0.1 -n 1 _k 2>/dev/null; do :; done
    read -r -p "Action completed. Return to main menu? [Y/n]: " choice
    case "$choice" in
        [nN]|[nN][oO])
            echo -e "${RED}[*] Exiting iOS Hacktivation Toolkit.${NC}"
            exit 0
            ;;
        *)
            exec "$0"
            ;;
    esac
}

show_device_header() {
    local normal_info dfu_info
    normal_info=$(ideviceinfo 2>/dev/null || true)
    
    if [ -n "$normal_info" ]; then
        local prod_type prod_ver serial udid act_state
        prod_type=$(echo "$normal_info" | grep "^ProductType:" | awk '{print $NF}')
        prod_ver=$(echo "$normal_info" | grep "^ProductVersion:" | awk '{print $NF}')
        serial=$(echo "$normal_info" | grep "^SerialNumber:" | awk '{print $NF}')
        udid=$(echo "$normal_info" | grep "^UniqueDeviceID:" | awk '{print $NF}')
        act_state=$(echo "$normal_info" | grep "^ActivationState:" | awk '{print $NF}')
        
        echo -e " ${GREEN}● Device Connected (Normal Mode)${NC}"
        echo -e "   Model: ${BOLD}${prod_type:-Unknown}${NC} | iOS: ${BOLD}${prod_ver:-Unknown}${NC} | Activation: ${YELLOW}${act_state:-Unknown}${NC}"
        echo -e "   Serial: ${serial:-Unknown} | UDID: ${udid:-Unknown}"
    else
        dfu_info=$(irecovery -q 2>/dev/null || true)
        if [ -n "$dfu_info" ]; then
            local mode prod name ecid cpid
            mode=$(echo "$dfu_info" | grep "^MODE:" | cut -d: -f2 | xargs)
            prod=$(echo "$dfu_info" | grep "^PRODUCT:" | cut -d: -f2 | xargs)
            name=$(echo "$dfu_info" | grep "^NAME:" | cut -d: -f2 | xargs)
            ecid=$(echo "$dfu_info" | grep "^ECID:" | cut -d: -f2 | xargs)
            cpid=$(echo "$dfu_info" | grep "^CPID:" | cut -d: -f2 | xargs)
            
            echo -e " ${YELLOW}● Device Connected (DFU / Recovery Mode: [${mode}])${NC}"
            echo -e "   Product: ${BOLD}${prod} (${name})${NC} | CPID: ${BOLD}${cpid}${NC} | ECID: ${ecid}"
        else
            echo -e " ${RED}○ No iOS device detected via USB (Connect device or put in DFU)${NC}"
        fi
    fi
}

# ------------------------------------------------------------------
# CPID:BDID -> Apple device identifier
# ------------------------------------------------------------------
cpid_bdid_to_device() {
    local cpid="${1^^}" bdid="${2^^}"
    case "${cpid}:${bdid}" in
        "8001:04") echo "iPad6,7"   ;; # iPad Pro 12.9" 1st gen Wi-Fi
        "8001:06") echo "iPad6,8"   ;; # iPad Pro 12.9" 1st gen Cell
        "8001:10") echo "iPad6,3"   ;; # iPad Pro 9.7" Wi-Fi
        "8001:12") echo "iPad6,4"   ;; # iPad Pro 9.7" Cell
        "8010:03") echo "iPhone9,1" ;;
        "8010:05") echo "iPhone9,2" ;;
        "8010:04") echo "iPhone9,3" ;;
        "8010:06") echo "iPhone9,4" ;;
        "8011:08") echo "iPad7,1"   ;;
        "8011:0A") echo "iPad7,2"   ;;
        "8015:02") echo "iPhone10,6" ;;
        "8015:04") echo "iPhone10,4" ;;
        "8015:06") echo "iPhone10,5" ;;
        *) echo "" ;;
    esac
}

# ------------------------------------------------------------------
# Firmware setup wizard -- downloads IPSW and extracts components
# ------------------------------------------------------------------
setup_firmware_files() {
    echo -e "\n${BOLD}${CYAN}=== Firmware Setup Wizard ===${NC}"
    echo -e "${YELLOW}[*] Will download iBSS / iBEC / DeviceTree and an SSH ramdisk.${NC}\n"

    local dfu_info cpid bdid ecid device_id
    dfu_info=$(irecovery -q 2>/dev/null || true)
    if [ -z "$dfu_info" ]; then
        echo -e "${RED}[-] No device in DFU/Recovery mode detected.${NC}"; return 1
    fi

    cpid=$(echo "$dfu_info" | grep -oP 'CPID:[0-9A-Fa-f]+' | head -1 | cut -d: -f2)
    bdid=$(echo "$dfu_info" | grep -oP 'BDID:[0-9A-Fa-f]+' | head -1 | cut -d: -f2)
    ecid=$(echo "$dfu_info" | grep -oP 'ECID:[0-9A-Fa-f]+' | head -1 | cut -d: -f2)
    device_id=$(cpid_bdid_to_device "$cpid" "$bdid")

    if [ -z "$device_id" ]; then
        echo -e "${YELLOW}[!] Unknown CPID=$cpid BDID=$bdid.${NC}"
        while IFS= read -r -s -t 0.1 -n 1 _k 2>/dev/null; do :; done
        read -r -p "    Enter device identifier (e.g. iPad6,7): " device_id
    else
        echo -e " ${GREEN}[+] Detected: ${BOLD}${device_id}${NC} (CPID $cpid BDID $bdid ECID $ecid)"
    fi

    local ios_version
    while IFS= read -r -s -t 0.1 -n 1 _k 2>/dev/null; do :; done
    read -r -p "    iOS version installed (e.g. 16.7.8): " ios_version
    [ -z "$ios_version" ] && { echo -e "${RED}[-] No version entered.${NC}"; return 1; }

    local fw_dir="/home/kali/tr4mpass-fw/${device_id}_${ios_version//\//_}"
    mkdir -p "$fw_dir"
    echo -e " ${CYAN}[*] Firmware cache: $fw_dir${NC}"

    # Download IPSW
    local ipsw_file="$fw_dir/firmware.ipsw"
    if [ ! -f "$ipsw_file" ]; then
        echo -e " ${CYAN}[*] Querying ipsw.me for download URL...${NC}"
        local ipsw_url
        ipsw_url=$(curl -sf "https://api.ipsw.me/v4/device/${device_id}?type=ipsw" \
            | python3 -c "
import sys, json
d = json.load(sys.stdin)
v = '${ios_version}'
m = [f for f in d.get('firmwares', []) if f.get('version') == v]
print(m[0]['url'] if m else '')
" 2>/dev/null || true)
        if [ -z "$ipsw_url" ]; then
            echo -e "${RED}[-] No IPSW found for $device_id / iOS $ios_version on ipsw.me.${NC}"
            echo -e "    Download manually from https://ipsw.me and place at:"
            echo -e "    ${BOLD}$ipsw_file${NC}"
            while IFS= read -r -s -t 0.1 -n 1 _k 2>/dev/null; do :; done
            read -r -p "    Press Enter when file is in place: "
            [ ! -f "$ipsw_file" ] && { echo -e "${RED}[-] IPSW not found.${NC}"; return 1; }
        else
            echo -e " ${CYAN}[*] Downloading IPSW (~3-8 GB, please wait)...${NC}"
            curl -L --progress-bar -o "$ipsw_file" "$ipsw_url" \
                || { echo -e "${RED}[-] Download failed.${NC}"; return 1; }
        fi
    else
        echo -e " ${GREEN}[+] IPSW already cached.${NC}"
    fi

    # Extract iBSS, iBEC, DeviceTree
    echo -e " ${CYAN}[*] Extracting firmware components from IPSW...${NC}"
    local ibss_zip ibec_zip dt_zip
    ibss_zip=$(unzip -l "$ipsw_file" 2>/dev/null | grep -iE 'iBSS.*\.im4p$'              | awk '{print $NF}' | head -1)
    ibec_zip=$(unzip -l "$ipsw_file" 2>/dev/null | grep -iE 'iBEC.*\.im4p$'              | awk '{print $NF}' | head -1)
    dt_zip=$(  unzip -l "$ipsw_file" 2>/dev/null | grep -iE 'DeviceTree.*\.(im4p|img4)$' | awk '{print $NF}' | head -1)

    for pair in "iBSS:$ibss_zip" "iBEC:$ibec_zip" "DeviceTree:$dt_zip"; do
        local lbl="${pair%%:*}" zp="${pair#*:}"
        [ -z "$zp" ] && { echo -e "${RED}[-] $lbl not found in IPSW.${NC}"; return 1; }
        unzip -o -j "$ipsw_file" "$zp" -d "$fw_dir" 2>/dev/null \
            || { echo -e "${RED}[-] Failed to extract $lbl.${NC}"; return 1; }
        echo -e " ${GREEN}[+] $lbl -> $(basename "$zp")${NC}"
    done

    export TR4MPASS_IBSS_PATH="$fw_dir/$(basename "$ibss_zip")"
    export TR4MPASS_IBEC_PATH="$fw_dir/$(basename "$ibec_zip")"
    export TR4MPASS_DEVICETREE_PATH="$fw_dir/$(basename "$dt_zip")"

    # SSH ramdisk
    local rd_file="$fw_dir/ramdisk.dmg"
    if [ ! -f "$rd_file" ]; then
        echo -e " ${CYAN}[*] Downloading SSH jailbreak ramdisk...${NC}"
        local cpid_lc="${cpid,,}"
        curl -L --progress-bar --fail \
                -o "$rd_file" \
                "https://github.com/hack-different/ssh-rd/releases/latest/download/ramdisk-${cpid_lc}.dmg" \
                2>/dev/null \
            || curl -L --progress-bar --fail \
                -o "$rd_file" \
                "https://github.com/hack-different/ssh-rd/releases/latest/download/ramdisk.dmg" \
                2>/dev/null \
            || {
                echo -e "${YELLOW}[!] Auto-download failed. Place SSH ramdisk at:${NC}"
                echo -e "    ${BOLD}$rd_file${NC}"
                while IFS= read -r -s -t 0.1 -n 1 _k 2>/dev/null; do :; done
                read -r -p "    Press Enter when ready: "
                [ ! -f "$rd_file" ] && { echo -e "${RED}[-] Ramdisk missing.${NC}"; return 1; }
            }
        echo -e " ${GREEN}[+] SSH ramdisk ready.${NC}"
    else
        echo -e " ${GREEN}[+] Ramdisk already cached.${NC}"
    fi
    export TR4MPASS_RAMDISK_PATH="$rd_file"

    echo -e "\n ${GREEN}${BOLD}[+] Firmware setup complete!${NC}"
    printf "    iBSS:       %s\n" "$TR4MPASS_IBSS_PATH"
    printf "    iBEC:       %s\n" "$TR4MPASS_IBEC_PATH"
    printf "    DeviceTree: %s\n" "$TR4MPASS_DEVICETREE_PATH"
    printf "    Ramdisk:    %s\n\n" "$TR4MPASS_RAMDISK_PATH"

    # ── Signing key ──
    local key_file="/opt/tr4mpass/firmware/signing_key.pem"
    if [ ! -f "$key_file" ]; then
        echo -e " ${CYAN}[*] Generating ECDSA signing key...${NC}"
        openssl ecparam -name prime256v1 -genkey -noout -out "$key_file" 2>/dev/null \
            && echo -e " ${GREEN}[+] Signing key generated: $key_file${NC}" \
            || echo -e "${YELLOW}[!] Could not generate signing key (openssl missing?).${NC}"
    else
        echo -e " ${GREEN}[+] Signing key already exists.${NC}"
    fi
    [ -f "$key_file" ] && export TR4MPASS_SIGNING_KEY="$key_file"
}

run_automated_bypass() {
    echo -e "\n${BOLD}${CYAN}=== Automated Activation Lock Bypass (tr4mpass) ===${NC}\n"
    ensure_built

    # Run guided flow using start-helpers if present
    if command -v detect_os > /dev/null 2>&1; then
        detect_os
        install_deps
    fi

    if command -v wait_for_device > /dev/null 2>&1; then
        if wait_for_device; then
            if [ "$DEVICE_MODE" = "normal" ]; then
                msg_info "Querying device information..."
                parse_device_info
                display_device_info
                gate_support
            else
                msg_info "Device in DFU mode. Querying chip info..."
                parse_device_info
                display_device_info
            fi
        fi
    fi

    # Auto-prompt firmware wizard when files aren't configured
    if [ -z "$TR4MPASS_IBSS_PATH" ] || [ -z "$TR4MPASS_IBEC_PATH" ] || \
       [ -z "$TR4MPASS_DEVICETREE_PATH" ] || [ -z "$TR4MPASS_RAMDISK_PATH" ]; then
        echo -e "${YELLOW}[!] Firmware files not configured (iBSS / iBEC / DeviceTree / Ramdisk).${NC}"
        echo -e "    These are required for the checkm8 ramdisk bypass.\n"
        while IFS= read -r -s -t 0.1 -n 1 _k 2>/dev/null; do :; done
        read -r -p "    Run firmware setup wizard now? [Y/n]: " _fw
        case "$_fw" in
            [nN]*) echo -e "${YELLOW}[!] Skipping -- bypass will likely fail at ramdisk step.${NC}" ;;
            *)     setup_firmware_files || echo -e "${YELLOW}[!] Firmware setup incomplete.${NC}" ;;
        esac
    fi

    echo -e "${CYAN}[*] Starting tr4mpass bypass pipeline...${NC}"

    # Ensure ramdisk is present; download if missing
    if [ -z "$TR4MPASS_RAMDISK_PATH" ] || [ ! -f "$TR4MPASS_RAMDISK_PATH" ]; then
        echo -e "${YELLOW}[!] Ramdisk missing – attempting automatic download...${NC}"
        "${SCRIPT_DIR}/scripts/download_ramdisk.sh" "${SCRIPT_DIR}/firmware" "${CPID:-unknown}"
        if [ -z "$TR4MPASS_RAMDISK_PATH" ] || [ ! -f "$TR4MPASS_RAMDISK_PATH" ]; then
            # Offer custom URL fallback
            read -rp "Enter a custom ramdisk URL (or leave empty to abort): " custom_url
            if [ -n "$custom_url" ]; then
                export CUSTOM_RAMDISK_URL="$custom_url"
                "${SCRIPT_DIR}/scripts/download_ramdisk.sh" "${SCRIPT_DIR}/firmware" "${CPID:-unknown}"
            fi
            if [ -z "$TR4MPASS_RAMDISK_PATH" ] || [ ! -f "$TR4MPASS_RAMDISK_PATH" ]; then
                echo -e "${RED}[-] Failed to obtain ramdisk. Aborting bypass.${NC}"
                continue_or_exit
            fi
        fi
    fi

    # Show supported activation paths via tr4mpass doctor
    if command -v "$BINARY" >/dev/null 2>&1; then
        SUPPORTED=$("$BINARY" --doctor 2>/dev/null | grep -E "A[5-9]|A1[0-7]")
        if [ -z "$SUPPORTED" ]; then
            echo -e "${YELLOW}[!] No A5‑A17 activation paths detected for this device. Bypass may fail.${NC}"
            # Offer legacy tethered bypass as fallback
            read -rp "Would you like to try the legacy tethered bypass (iOS 12/13) instead? [y/N]: " ans
            if [[ "$ans" =~ ^[Yy]$ ]]; then
                run_legacy_bypass
                continue_or_exit
            fi
        else
            echo -e "${GREEN}[+] Supported activation paths: $SUPPORTED${NC}"
        fi
    fi

    # Run tr4mpass with retry on rate‑limit errors (up to 5 attempts)
    MAX_ATTEMPTS=5
    attempt=1
    while [ $attempt -le $MAX_ATTEMPTS ]; do
        OUTPUT=$("$BINARY" 2>&1) || true
        EXIT_CODE=$?
        if [ $EXIT_CODE -eq 0 ]; then
            break
        fi
        if echo "$OUTPUT" | grep -i "429" >/dev/null 2>&1 || echo "$OUTPUT" | grep -i "rate limit" >/dev/null 2>&1; then
            echo -e "${YELLOW}[!] Rate limit encountered, retry $attempt/$MAX_ATTEMPTS after backoff...${NC}"
            sleep $((attempt * 10))
        else
            echo -e "${RED}[-] Activation attempt $attempt failed (code $EXIT_CODE).${NC}"
            break
        fi
        attempt=$((attempt + 1))
    done

    continue_or_exit
}

run_jailbreak() {
    echo -e "\n${BOLD}${CYAN}=== Jailbreak (checkra1n) ===${NC}\n"
    if ! command -v checkra1n >/dev/null 2>&1; then
        echo -e "${YELLOW}[!] checkra1n binary not found in PATH. Attempting to install...${NC}"
        if [ ! -f /etc/apt/sources.list.d/checkra1n.list ]; then
            echo "deb https://assets.checkra.in/debian /" | tee /etc/apt/sources.list.d/checkra1n.list
            apt-key adv --fetch-keys https://assets.checkra.in/debian/archive.key 2>/dev/null || true
            apt-get update -qq
            apt-get install -y checkra1n || true
        fi
    fi

    echo -e "${YELLOW}[*] Temporarily pausing usbmuxd to prevent USB contention...${NC}"
    systemctl stop usbmuxd >/dev/null 2>&1 || pkill -9 usbmuxd >/dev/null 2>&1
    TERM=xterm checkra1n -c -v || true
    systemctl start usbmuxd >/dev/null 2>&1 || true
    continue_or_exit
}

run_restore() {
    echo -e "\n${BOLD}${CYAN}=== Factory Reset / Restore (idevicerestore) ===${NC}\n"
    if ! command -v idevicerestore >/dev/null 2>&1; then
        echo -e "${RED}[-] idevicerestore not found. Installing...${NC}"
        apt-get install -y idevicerestore || true
    fi
    idevicerestore -e -l || true
    continue_or_exit
}

run_ssh_shell() {
    echo -e "\n${BOLD}${CYAN}=== Interactive Device SSH Shell ===${NC}\n"
    rm -f ~/.ssh/known_hosts >/dev/null 2>&1 || true
    pgrep -f 'tcprelay.py' | xargs kill >/dev/null 2>&1 || true
    
    if [ -f "iphonessh/python-client/tcprelay.py" ]; then
        (python3 iphonessh/python-client/tcprelay.py -t 44:2222 2>/dev/null || python iphonessh/python-client/tcprelay.py -t 44:2222 2>/dev/null || python2 iphonessh/python-client/tcprelay.py -t 44:2222) >/dev/null 2>&1 &
    fi
    sleep 2
    
    echo -e "${CYAN}[*] Attempting root SSH connection to device on port 2222 (password: alpine)...${NC}"
    sshpass -p 'alpine' ssh -o StrictHostKeyChecking=no root@localhost -p 2222 mount -o rw,union,update / 2>/dev/null || true
    sshpass -p 'alpine' ssh -o StrictHostKeyChecking=no root@localhost -p 2222 || true
    pgrep -f 'tcprelay.py' | xargs kill >/dev/null 2>&1 || true
    continue_or_exit
}

run_albert_probe() {
    echo -e "\n${BOLD}${CYAN}=== Albert Activation Server Probe / Activation ===${NC}\n"
    ensure_built
    echo "1) Online Activation via Albert (--activate-only)"
    echo "2) Probe Albert & Dump IngestBody Handshake (--probe-albert)"
    read -r -p "Select option [1-2]: " a_opt
    if [ "$a_opt" = "1" ]; then
        "$BINARY" --activate-only || true
    elif [ "$a_opt" = "2" ]; then
        "$BINARY" --probe-albert || true
    fi
    continue_or_exit
}

run_legacy_bypass() {
    echo -e "\n${BOLD}${CYAN}=== Legacy Tethered Bypass Scripts ===${NC}\n"
    echo "1) iOS 13.x Tethered Bypass (patched mobileactivationd)"
    echo "2) iOS 12.4.7 Tethered Bypass (patched mobileactivationd)"
    echo "0) Back"
    read -r -p "Select option: " leg_opt
    if [ "$leg_opt" = "1" ]; then
        if [ -f "bypass_scripts/mobileactivationd_13_x/run.sh" ]; then
            bash "bypass_scripts/mobileactivationd_13_x/run.sh"
        fi
    elif [ "$leg_opt" = "2" ]; then
        if [ -f "bypass_scripts/mobileactivationd_12_4_7/run.sh" ]; then
            bash "bypass_scripts/mobileactivationd_12_4_7/run.sh"
        fi
    fi
    continue_or_exit
}

run_aerduino_valorant_cheat() {
    echo -e "\n${BOLD}${CYAN}=== Aerduino Valorant Cheat ===${NC}"
    # Ensure repository exists
    if [ -d "$SCRIPT_DIR/../aerduino-valorant-cheat" ]; then
        cd "$SCRIPT_DIR/../aerduino-valorant-cheat"
        if command -v python3 >/dev/null 2>&1; then
            python3 main.py || echo -e "${RED}[-] Cheat script exited with error.${NC}"
        else
            echo -e "${RED}[-] python3 not found. Install Python 3 to run the cheat.${NC}"
        fi
    else
        echo -e "${RED}[-] Aerduino Valorant cheat not found. Clone the repo first.${NC}"
    fi
    continue_or_exit
}
run_anyunlock() {
    echo -e "\n${BOLD}${CYAN}=== AnyUnlock Placeholder ===${NC}"
    echo -e "${YELLOW}[-] AnyUnlock integration not yet implemented. Placeholder function.${NC}"
    continue_or_exit
}

run_system_diagnostics() {
    echo -e "\n${BOLD}${CYAN}=== System Diagnostics & Dependency Setup ===${NC}\n"
    if command -v detect_os > /dev/null 2>&1; then
        detect_os
        install_deps
    fi
    (cd "$SCRIPT_DIR" && make clean && make)
    echo -e "\n${GREEN}[+] Engine rebuilt successfully.${NC}"
    echo -e "${CYAN}[*] Run 'make test' in the project directory to run the full test suite.${NC}"
    continue_or_exit
}

# --------------------------------------------------------------------
# Main Interactive Menu
# --------------------------------------------------------------------

clear
echo -e "${GREEN}======================================================================${NC}"
echo -e "${BOLD}${GREEN}               iOS Hacktivation Toolkit / tr4mpass                    ${NC}"
echo -e "${GREEN}======================================================================${NC}"
show_device_header
echo -e "${GREEN}----------------------------------------------------------------------${NC}"
echo -e "${BOLD}Select an operation:${NC}"
echo -e " ${CYAN}1)${NC} ${BOLD}Automated Activation Bypass${NC} (tr4mpass - A5 through A17)"
echo -e " ${CYAN}2)${NC} Jailbreak iDevice (checkra1n)"
echo -e " ${CYAN}3)${NC} Factory Reset / Firmware Restore (idevicerestore)"
echo -e " ${CYAN}4)${NC} Interactive SSH Shell (root@localhost:2222)"
echo -e " ${CYAN}5)${NC} Albert Server Activation / Handshake Probe"
echo -e " ${CYAN}6)${NC} Legacy Tethered Bypass (iOS 12.4.x / 13.x scripts)"
echo -e " ${CYAN}7)${NC} Run Diagnostics & Rebuild Engine"
echo -e " ${CYAN}8)${NC} Run Aerduino Valorant Cheat"
echo -e " ${CYAN}9)${NC} Run AnyUnlock (placeholder)"
echo -e " ${CYAN}0)${NC} Exit"
echo -e "${GREEN}----------------------------------------------------------------------${NC}"

# Drain any queued keystrokes (arrow keys etc.) before prompting
read_clean_choice() {
    local raw cleaned
    # Flush any pending input (non-blocking, up to 0.1s)
    while IFS= read -r -s -t 0.1 -n 1 raw 2>/dev/null; do :; done
    # Now do the real prompt, suppress escape sequences from the read
    IFS= read -r -p "Enter choice [0-9]: " raw
    # Strip everything that isn't a digit (removes ^[[A etc.)
    cleaned="${raw//[^0-9]/}"
    # Keep only the first character
    menu_choice="${cleaned:0:1}"
}
read_clean_choice

case "$menu_choice" in
    1) run_automated_bypass ;;
    2) run_jailbreak ;;
    3) run_restore ;;
    4) run_ssh_shell ;;
    5) run_albert_probe ;;
    6) run_legacy_bypass ;;
    7) run_system_diagnostics ;;
    8) run_aerduino_valorant_cheat ;;
    9) run_anyunlock ;;
    0) echo -e "${RED}[*] Exiting.${NC}"; exit 0 ;;
    *) echo -e "${RED}[!] Invalid option.${NC}"; sleep 1; exec "$0" ;;
esac
