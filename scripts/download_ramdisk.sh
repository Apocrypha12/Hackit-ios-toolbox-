#!/usr/bin/env bash
# download_ramdisk.sh – robust SSH ramdisk downloader
# Usage: download_ramdisk.sh <target_dir> <cpid>
# Sets environment variable TR4MPASS_RAMDISK_PATH on success.

set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <target_dir> <cpid>"
  exit 1
fi

target_dir="$1"
cpid="${2,,}"   # lower‑case CPID for URL naming
rd_file="${target_dir}/ramdisk.dmg"

# Allow user override via env var
if [[ -n "${CUSTOM_RAMDISK_URL:-}" ]]; then
  url="$CUSTOM_RAMDISK_URL"
else
  # Default to latest release on hack-different/ssh-rd
  # First try CPID‑specific asset, then generic
  base="https://github.com/hack-different/ssh-rd/releases/latest/download"
  url="${base}/ramdisk-${cpid}.dmg"
  fallback_url="${base}/ramdisk.dmg"
fi

# If file already exists, keep it
if [[ -f "$rd_file" ]]; then
  echo "[+] Ramdisk already cached at $rd_file"
  export TR4MPASS_RAMDISK_PATH="$rd_file"
  exit 0
fi

# Try download primary URL, then fallback
download() {
  local u="$1"
  echo "[*] Downloading ramdisk from $u"
  curl -L --progress-bar --fail -o "$rd_file" "$u"
}

set +e
download "$url"
status=$?
if [[ $status -ne 0 && -n "${fallback_url:-}" ]]; then
  echo "[!] Primary URL failed, trying fallback"
  download "$fallback_url"
  status=$?
fi
set -e

if [[ $status -ne 0 ]]; then
  echo "[!] Automatic download failed. Please place a ramdisk.dmg at $rd_file manually."
  read -rp "Press Enter when the file is in place... "
  if [[ ! -f "$rd_file" ]]; then
    echo "[-] Ramdisk still missing. Abort."
    exit 1
  fi
fi

echo "[+] SSH ramdisk ready at $rd_file"
export TR4MPASS_RAMDISK_PATH="$rd_file"
