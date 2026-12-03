#!/bin/bash
set -euo pipefail
OLD=${1:?old build, e.g. 26.1}; NEW=${2:?new build, e.g. 26.3}; PRODUCT=${3:?e.g. iPad8,10}
OUT=${TR4MPASS_DIFF_DIR:-./diff}; mkdir -p "$OUT"

fetch() {
    local build=$1 tag=$2
    local url
    url=$(curl -fsS "https://api.ipsw.me/v4/device/${PRODUCT}?type=ipsw" \
          | python3 -c 'import json,sys
d=json.load(sys.stdin)
b=sys.argv[1]
print(next((f["url"] for f in d["firmwares"] if f["buildid"]==b or f["version"]==b), ""))' "$build")
    [ -n "$url" ] || { echo "no URL for $build" >&2; return 1; }
    curl -fL --progress-bar "$url" -o "$OUT/$tag.ipsw"

    local work="$OUT/work-$tag"
    mkdir -p "$work"
    unzip -o -q "$OUT/$tag.ipsw" -d "$work"
    local dmg
    dmg=$(find "$work" -maxdepth 1 -name '*.dmg' | head -1)
    [ -n "$dmg" ] || { echo "no rootfs dmg in $build" >&2; return 1; }
    mkdir -p "$work/mnt"
    sudo mount -o loop,ro "$dmg" "$work/mnt"
    sudo cp "$work/mnt/usr/libexec/mobileactivationd" "$OUT/$build.bin"
    sudo umount "$work/mnt"
    rm -rf "$work"
}

[ -f "$OUT/$OLD.bin" ] || fetch "$OLD" old
[ -f "$OUT/$NEW.bin" ] || fetch "$NEW" new

echo "== symbol diff =="
for b in "$OLD" "$NEW"; do
    if command -v llvm-nm >/dev/null; then
        llvm-nm --arch=arm64e -a "$OUT/$b.bin" 2>/dev/null | sort > "$OUT/$b.sym" || true
    fi
done
if [ -s "$OUT/$OLD.sym" ] && [ -s "$OUT/$NEW.sym" ]; then
    diff -u "$OUT/$OLD.sym" "$OUT/$NEW.sym" > "$OUT/symbols.diff" || true
    grep -E '^[-+].*(onnce|nonce|Activation|Factory|Session)' "$OUT/symbols.diff" || true
fi

echo "== code diff =="
if command -v radiff2 >/dev/null; then
    radiff2 -C "$OUT/$OLD.bin" "$OUT/$NEW.bin" > "$OUT/code.diff" 2>/dev/null || true
else
    cmp -l "$OUT/$OLD.bin" "$OUT/$NEW.bin" | wc -l > "$OUT/code.diff"
fi

echo "== new strings (nonce/factory/activation) =="
strings -a "$OUT/$NEW.bin" | grep -Ei 'nonce|factory|activation' | sort -u > "$OUT/new_strings.txt"
strings -a "$OUT/$OLD.bin" | grep -Ei 'nonce|factory|activation' | sort -u > "$OUT/old_strings.txt"
comm -13 "$OUT/old_strings.txt" "$OUT/new_strings.txt" || true

echo "artifacts in $OUT"
