#!/bin/sh
# Apple Root CA G3 — used only to validate records, never to sign.
set -eu
cd "$(dirname "$0")"
[ -f AppleRootCA-G3.pem ] && exit 0
URL="https://www.apple.com/certificateauthority/AppleRootCA-G3.cer"
curl -fsSL "$URL" -o AppleRootCA-G3.cer || curl -fsSL "https://www.apple.com/appleca/AppleRootCA-G3.cer" -o AppleRootCA-G3.cer
EXPECT="63:34:3A:BF:B8:9A:6A:03:EB:B5:7E:9B:3F:5F:A7:BE:7C:4F:5C:75:6F:30:17:B3:A8:C4:88:C3:65:3E:91:79"
openssl x509 -inform DER -in AppleRootCA-G3.cer -noout -fingerprint -sha256 \
  | grep -qi "$EXPECT" || { echo "root CA fingerprint mismatch" >&2; rm -f AppleRootCA-G3.cer; exit 1; }
openssl x509 -inform DER -in AppleRootCA-G3.cer -out AppleRootCA-G3.pem
rm -f AppleRootCA-G3.cer
openssl x509 -in AppleRootCA-G3.pem -noout -subject -fingerprint -sha256
