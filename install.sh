#!/bin/sh
# Local install. Not a distro package; no versioning, no uninstall registry.
set -eu
PREFIX=${PREFIX:-/usr/local}

command -v pkg-config >/dev/null || { echo "install pkg-config" >&2; exit 1; }
for p in libirecovery-1.0 libimobiledevice-1.0 libplist-2.0 libcurl openssl libssh2; do
    pkg-config --exists "$p" || { echo "warning: $p not found via standard pkg-config" >&2; }
done

make clean && make payloads && make build/tr4mpass

install -d "$PREFIX/bin" "$PREFIX/share/man/man1" "$PREFIX/share/applications" \
           "$PREFIX/share/hackit/patches" "$PREFIX/share/hackit/certs"
install -m 0755 build/tr4mpass "$PREFIX/bin/"
install -m 0755 bin/hackit bin/hackit-gui bin/hackit-bypass-hello "$PREFIX/bin/"
install -m 0644 packaging/tr4mpass.1 packaging/hackit-gui.1 "$PREFIX/share/man/man1/"
install -m 0644 packaging/hackit.desktop "$PREFIX/share/applications/"
install -m 0644 patches/*.plist "$PREFIX/share/hackit/patches/" 2>/dev/null || true
install -m 0644 certs/AppleRootCA-G3.pem "$PREFIX/share/hackit/certs/" 2>/dev/null || true

install -m 0644 etc/udev/99-dfu.rules /etc/udev/rules.d/ 2>/dev/null || true
udevadm control --reload-rules && udevadm trigger 2>/dev/null || true

install -m 0644 completions/tr4mpass.bash /etc/bash_completion.d/tr4mpass 2>/dev/null || true
command -v mandb >/dev/null && mandb -q || true

echo "installed to $PREFIX. Add yourself to plugdev if you have not:"
echo "  sudo usermod -aG plugdev $USER"
