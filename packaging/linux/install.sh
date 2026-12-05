#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Install the app
echo "Installing PrivacyMesh..."
cp "$SCRIPT_DIR/../bin/privacymesh" /usr/local/bin/privacymesh 2>/dev/null || true

# Build and install TUN helper (requires gcc)
if command -v gcc &>/dev/null; then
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
