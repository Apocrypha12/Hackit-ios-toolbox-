#!/bin/bash
set -euo pipefail
IPSW=${1:?path to IPSW}; ECID=${2:?decimal ECID}; PRODUCT=${3:?e.g. iPad8,10}
TSS=${TR4MPASS_TSS_URL:-http://127.0.0.1:8080}

ARGS=(
    -i "$IPSW" -e "$ECID" -y
    --no-input --no-color
    --restore-mode
)
ARGS+=( --hactivation )

[ -n "${TR4MPASS_NONCE:-}" ] && ARGS+=( -g "$TR4MPASS_NONCE" )
[ -n "${TR4MPASS_EXTRA_ARGS:-}" ] && ARGS+=( $TR4MPASS_EXTRA_ARGS )

echo "TSS=$TSS PRODUCT=$PRODUCT ECID=$ECID"
echo "idevicerestore ${ARGS[*]}"
TR4MPASS_TSS_URL="$TSS" idevicerestore "${ARGS[@]}" 2>&1 | tee "restore-$(date +%s).log"
