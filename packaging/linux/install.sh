#!/bin/bash
set -e
AUTO_YES=0
for arg in "$@"; do
    case $arg in -y|--yes) AUTO_YES=1 ;; esac
done
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Install the app
echo "Installing PrivacyMesh..."
if [ ! -f "$SCRIPT_DIR/../bin/privacymesh" ]; then
    echo "ERROR: privacymesh binary not found at $SCRIPT_DIR/../bin/privacymesh"
    echo "Download a release package from https://github.com/privacymesh/privacy-mesh-kmp/releases"
    exit 1
fi
cp "$SCRIPT_DIR/../bin/privacymesh" /usr/local/bin/privacymesh

# Build and install TUN helper (requires gcc)
if command -v gcc &>/dev/null; then
    # SECURITY NOTE: tun-helper.c is compiled and installed setuid root.
    # Verify the source matches the upstream release before running this script.
    # SHA256 of tun-helper.c: (computed at release time and listed in CHECKSUMS.txt)
    echo "WARNING: Building setuid TUN helper from source. Verify tun-helper.c integrity before proceeding."
    echo "See CHECKSUMS.txt for expected SHA256 of tun-helper.c"
    TUN_HELPER_SHA=$(sha256sum "$SCRIPT_DIR/tun-helper.c" | awk '{print $1}')
    echo "tun-helper.c SHA256: $TUN_HELPER_SHA"
    echo "Verify this matches the value in CHECKSUMS.txt before continuing."
    if [[ "$AUTO_YES" != "1" ]] && [ -t 0 ]; then
        read -r -p "Continue? [y/N] " confirm
        if [[ ! $confirm =~ ^[Yy]$ ]]; then echo "Aborted."; exit 1; fi
    fi
    echo "Building TUN helper..."
    gcc -O2 -o /usr/local/bin/privacymesh-tun-helper "$SCRIPT_DIR/tun-helper.c"
    chown root:root /usr/local/bin/privacymesh-tun-helper
    chmod 4755 /usr/local/bin/privacymesh-tun-helper
    echo "TUN helper installed (setuid root)"
else
    echo "WARNING: gcc not found. TUN device requires root or manual helper install."
    echo "See: packaging/linux/tun-helper.c"
fi

# Install systemd service
if [ -d /etc/systemd/system ]; then
    cp "$SCRIPT_DIR/privacymesh.service" /etc/systemd/system/
    echo "Systemd service installed. Enable with: sudo systemctl enable --now privacymesh"
fi

echo "Done. Run: privacymesh"
