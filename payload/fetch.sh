#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p .cache

if [ ! -f .cache/checkm8_arm64.bin ]; then
    if [ -n "${TR4MPASS_CHECKM8_BIN:-}" ] && [ -f "$TR4MPASS_CHECKM8_BIN" ]; then
        cp "$TR4MPASS_CHECKM8_BIN" .cache/checkm8_arm64.bin
    elif [ -f ../tools/ipwndfu/bin/checkm8_arm64.bin ]; then
        cp ../tools/ipwndfu/bin/checkm8_arm64.bin .cache/checkm8_arm64.bin
    else
        echo "fetching checkm8_arm64.bin..."
        curl -fsSL --retry 3 -o .cache/checkm8_arm64.bin \
            "https://raw.githubusercontent.com/axi0mX/ipwndfu/master/bin/checkm8_arm64.bin" || {
            echo "Error: checkm8_arm64.bin download failed" >&2
            exit 1
        }
    fi
fi

EXPECT="abad6198943ad6b277ff9dca84e97ee43f0183de27ad35a12f7dac06e7cdc75a"
GOT=$(sha256sum .cache/checkm8_arm64.bin | cut -d' ' -f1)
[ "$GOT" = "$EXPECT" ] || { echo "payload hash mismatch: $GOT" >&2; exit 1; }

mkdir -p ../build
{
    echo '#include <stddef.h>'
    echo '#include <stdint.h>'
    echo 'static const uint8_t k_payload[] = {'
    od -An -tx1 -v .cache/checkm8_arm64.bin | tr -s ' ' | sed 's/^ //; s/ /,0x/g; s/^/0x/; s/$/,/'
    echo '};'
    echo 'const uint8_t *c8_payload_bytes(void){return k_payload;}'
    echo 'size_t c8_payload_len(void){return sizeof(k_payload);}'
} > ../build/payload.c
echo "wrote build/payload.c"
