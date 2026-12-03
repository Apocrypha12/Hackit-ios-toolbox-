#!/bin/bash
# Diff mobileactivationd between two iOS builds and locate the nonce check.
set -euo pipefail
OLD=${1:?old build, e.g. 26.1}; NEW=${2:?new build, e.g. 26.3}; PRODUCT=${3:?e.g. iPad8,10}
OUT=${TR4MPASS_DIFF_DIR:-./diff}; mkdir -p "$OUT"

url_for() {
    curl -fsS "https://api.ipsw.me/v4/device/${PRODUCT}?type=ipsw" \
      | python3 -c 'import json,sys
d=json.load(sys.stdin); b=sys.argv[1]
print(next((f["url"] for f in d["firmwares"] if f.get("buildid")==b or f.get("version")==b), ""))' "$1"
}

fetch() {
    local build=$1 tag=$2 work="$OUT/work-$2"
    local url; url=$(url_for "$build")
    [ -n "$url" ] || { echo "no download URL for $build; place it at $OUT/$tag.bin" >&2; return 1; }
    mkdir -p "$work"

    if command -v ipsw >/dev/null; then
        ipsw extract --remote --files --ranged \
            --pattern '^/usr/libexec/mobileactivationd$' "$url" -o "$work"
        local bin
        bin=$(find "$work" -name mobileactivationd -type f | head -1)
        [ -n "$bin" ] || { echo "mobileactivationd not extracted for $build" >&2; return 1; }
        cp "$bin" "$OUT/$tag.bin"
        rm -rf "$work"
        return 0
    fi

    curl -fL --progress-bar "$url" -o "$OUT/$tag.ipsw"
    unzip -o -q "$OUT/$tag.ipsw" -d "$work"
    local dmg; dmg=$(find "$work" -maxdepth 1 -name '*.dmg' | head -1)
    [ -n "$dmg" ] || { echo "no rootfs dmg in $build (install blacktop/ipsw for .dmg.aea)" >&2; return 1; }
    mkdir -p "$work/mnt"
    sudo mount -o loop,ro "$dmg" "$work/mnt"
    sudo cp "$work/mnt/usr/libexec/mobileactivationd" "$OUT/$tag.bin"
    sudo umount "$work/mnt"; rm -rf "$work"
}

[ -f "$OUT/$OLD.bin" ] || fetch "$OLD" "$OLD"
[ -f "$OUT/$NEW.bin" ] || fetch "$NEW" "$NEW"
chmod +x "$OUT"/*.bin

command -v radiff2 >/dev/null || { echo "install radare2" >&2; exit 1; }

radiff2 -C "$OUT/$OLD.bin" "$OUT/$NEW.bin" > "$OUT/code.diff" 2>/dev/null || true
for b in "$OLD" "$NEW"; do
    llvm-nm --arch=arm64e -a "$OUT/$b.bin" 2>/dev/null | sort > "$OUT/$b.sym" || true
done
diff -u "$OUT/$OLD.sym" "$OUT/$NEW.sym" > "$OUT/symbols.diff" 2>/dev/null || true
strings -a "$OUT/$NEW.bin" | grep -Ei 'nonce|activation' | sort -u > "$OUT/new_strings.txt"
strings -a "$OUT/$OLD.bin" | grep -Ei 'nonce|activation' | sort -u > "$OUT/old_strings.txt"
comm -13 "$OUT/old_strings.txt" "$OUT/new_strings.txt" > "$OUT/new_only.txt" || true

echo "artifacts in $OUT — next: ./tools/find_nonce_check.py $OUT/$NEW.bin"
